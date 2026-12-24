/**
 * Audit logging for hall-pass.
 *
 * Appends JSON Lines entries to a log file. Two kinds of entries:
 *   - decisions (event: "decision")     — one per PreToolUse evaluation
 *   - outcomes  (event: "completed")    — PostToolUse fired, i.e. the call ran
 *   - outcomes  (event: "native-prompt") — Claude Code showed a permission prompt
 *
 * Decisions and completions share a tool_use_id, so joining them tells you
 * whether a prompted command was approved (ran) or not (see stats.ts).
 *
 * A key typed into a command is blanked to `[redacted]` before its line is
 * written (redact.ts).
 *
 * Writes are synchronous: the hook process calls process.exit() right after
 * emitting its decision, which would kill an in-flight async write.
 *
 * Past ~5MB the live log rotates to `<path>.<timestamp>`, and readAuditLog()
 * reads archives + live as one corpus. Each rotation also deletes archives
 * dated more than `audit.keep_days` back (pruneAuditArchives); the live log
 * is never deleted.
 */

import type { HallPassConfig } from "./config.ts"
import { createDiag, type DiagFn } from "./diag.ts"
import { redactSecrets } from "./redact.ts"
import { appendFileSync, mkdirSync, readFileSync, readdirSync, renameSync, statSync, unlinkSync } from "fs"
import { basename, dirname, resolve } from "path"

export const AUDIT_MAX_BYTES = 5_000_000

/** Per-invocation context from the hook's stdin, stamped onto every entry. */
export interface AuditContext {
  session?: string
  tool_use_id?: string
  mode?: string
  /** Which agent the hook ran under. Absent means Claude Code (entries predate the field). */
  host?: "codex"
}

export interface AuditEntry extends AuditContext {
  ts: string
  event: "decision" | "completed" | "native-prompt"
  tool?: string
  input?: string
  decision?: "allow" | "prompt" | "block" | "feedback" | "pass"
  reason?: string
  layer?: string
  message?: string
}

export interface DecisionEntry {
  tool: string
  input: string
  decision: "allow" | "prompt" | "block" | "feedback" | "pass"
  reason: string
  layer: string
}

/** The fields that hold what was typed; ids, names and verdicts are never blanked. */
const FREE_TEXT = ["input", "reason", "message"] as const

export interface AuditLogger {
  /** Record a PreToolUse decision. Context is stamped automatically. */
  log(entry: DecisionEntry): void
  /** Record an outcome event (tool call completed, native prompt shown). */
  event(event: "completed" | "native-prompt", fields?: Partial<AuditEntry>): void
}

/**
 * Read every audit entry: rotated archives (oldest first — timestamp
 * suffixes sort lexically) followed by the live log. Missing files and
 * malformed lines are skipped.
 */
export function readAuditLog(path: string): AuditEntry[] {
  const files = [...auditArchives(path), path]

  const entries: AuditEntry[] = []
  for (const file of files) {
    let text: string
    try {
      text = readFileSync(file, "utf8")
    } catch {
      continue
    }
    for (const line of text.split("\n")) {
      if (!line) continue
      try {
        entries.push(JSON.parse(line))
      } catch {}
    }
  }
  return entries
}

/** Rotated archives beside the live log, oldest first. */
export function auditArchives(path: string): string[] {
  const base = basename(path)
  try {
    return readdirSync(dirname(path))
      .filter((f) => f.startsWith(`${base}.`))
      .sort()
      .map((f) => resolve(dirname(path), f))
  } catch {
    return []
  }
}

/** The rotation stamp after `<basename>.`: an ISO time with `:` and `.` as `-`. */
const ARCHIVE_STAMP = /^(\d{4}-\d{2}-\d{2})T(\d{2})-(\d{2})-(\d{2})-(\d{3})Z$/

/** When an archive was rotated, read from its name; null for any other file. */
export function archiveRotatedAt(path: string, file: string): number | null {
  const prefix = `${basename(path)}.`
  if (!file.startsWith(prefix)) return null
  const m = file.slice(prefix.length).match(ARCHIVE_STAMP)
  if (!m) return null
  const t = Date.parse(`${m[1]}T${m[2]}:${m[3]}:${m[4]}.${m[5]}Z`)
  return Number.isNaN(t) ? null : t
}

export interface PruneResult {
  /** Archives deleted, by file name. */
  deleted: string[]
  /** Archives that were due but could not be deleted, other than ones already gone. */
  failed: { file: string; error: string }[]
}

/**
 * Delete the rotated archives beside `path` whose rotation stamp is more
 * than `keepDays` days before `now`. Only names that are exactly
 * `<basename>.<stamp>` qualify, so the live log, the config and any other
 * file in the folder are never touched. keepDays 0 keeps everything. An
 * archive another process deleted first is skipped; any other failure is
 * returned, never thrown.
 */
export function pruneAuditArchives(path: string, keepDays: number, now: number = Date.now()): PruneResult {
  const result: PruneResult = { deleted: [], failed: [] }
  if (!(keepDays > 0)) return result
  const cutoff = now - keepDays * 86_400_000
  const dir = dirname(path)
  let files: string[]
  try {
    files = readdirSync(dir)
  } catch {
    return result
  }
  for (const file of files.sort()) {
    const rotatedAt = archiveRotatedAt(path, file)
    if (rotatedAt === null || rotatedAt >= cutoff) continue
    try {
      unlinkSync(resolve(dir, file))
      result.deleted.push(file)
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") continue
      result.failed.push({ file, error: String(err) })
    }
  }
  return result
}

export interface FoundDecision {
  decision: string
  layer: string | null
  reason: string | null
}

/**
 * The decision hall-pass made for one tool call, for `hall-pass decision`
 * (cli.ts): what other programs ask instead of reading this log themselves.
 *
 * The LAST decision line for the id wins: the hook judges a call at
 * PreToolUse and, under Codex, again at PermissionRequest, and the later
 * verdict is the one that settled it. Only the live log and the newest
 * archive are read — that covers a rotation between the decision and the
 * question, while a miss (a common answer) stays one file read rather than
 * the whole history.
 */
export function findDecision(path: string, toolUseId: string): FoundDecision | null {
  const newestArchive = auditArchives(path).at(-1)
  const needle = `"tool_use_id":${JSON.stringify(toolUseId)}`
  for (const file of newestArchive ? [path, newestArchive] : [path]) {
    let text: string
    try {
      text = readFileSync(file, "utf8")
    } catch {
      continue
    }
    const lines = text.split("\n")
    for (let i = lines.length - 1; i >= 0; i--) {
      const line = lines[i]!
      if (!line.includes(needle)) continue
      try {
        const entry = JSON.parse(line) as AuditEntry
        if (entry.event !== "decision" || entry.tool_use_id !== toolUseId || typeof entry.decision !== "string") continue
        return { decision: entry.decision, layer: entry.layer ?? null, reason: entry.reason ?? null }
      } catch {}
    }
  }
  return null
}

export function createAudit(config: HallPassConfig, ctx: AuditContext = {}, diag: DiagFn = createDiag("[audit]")): AuditLogger {
  if (!config.audit.enabled) {
    return { log() {}, event() {} }
  }

  let prepared = false

  function write(entry: Omit<AuditEntry, "ts">) {
    // Audit failure should never block the hook.
    try {
      if (!prepared) {
        prepared = true
        mkdirSync(dirname(config.audit.path), { recursive: true })
        try {
          // Rotate rather than trim: the log is the eval corpus (see
          // eval.ts), so history archives instead of evaporating. Rename
          // is atomic; a concurrent writer just starts the fresh file.
          if (statSync(config.audit.path).size > AUDIT_MAX_BYTES) {
            const stamp = new Date().toISOString().replace(/[:.]/g, "-")
            renameSync(config.audit.path, `${config.audit.path}.${stamp}`)
            // Keep the folder from growing without bound: archives past
            // keep_days go. Each deletion and failure goes to the diag log.
            const pruned = pruneAuditArchives(config.audit.path, config.audit.keep_days)
            if (pruned.deleted.length || pruned.failed.length) {
              for (const file of pruned.deleted) diag(`deleted archive ${file}: older than keep_days ${config.audit.keep_days}`)
              for (const f of pruned.failed) diag(`could not delete archive ${f.file}: ${f.error}`)
            }
          }
        } catch {}
      }
      const full: AuditEntry = { ts: new Date().toISOString(), ...ctx, ...entry }
      for (const field of FREE_TEXT) {
        // A hook's input is whatever the agent sent: Codex can send a command
        // as a list of words, which is kept as text rather than unblanked.
        const text: unknown = full[field]
        if (text !== undefined && text !== null) full[field] = redactSecrets(String(text))
      }
      appendFileSync(config.audit.path, JSON.stringify(full) + "\n")
    } catch {}
  }

  return {
    log(entry: DecisionEntry) {
      write({ event: "decision", ...entry })
    },
    event(event, fields = {}) {
      write({ event, ...fields })
    },
  }
}
