#!/usr/bin/env bun

/**
 * hall-pass: Codex hook entry point
 *
 * Registered in ~/.codex/hooks.json for PreToolUse, PermissionRequest and
 * PostToolUse on the Bash and apply_patch tools (see install.ts --codex).
 *
 * Reads the tool invocation from stdin (same field names as Claude Code:
 * tool_name, tool_input, session_id, tool_use_id, permission_mode), runs the
 * shared decide() pipeline, and emits whatever Codex's protocol can carry
 * for the event — see codex.ts for the mapping and why it differs from the
 * Claude Code entry point in hook.ts.
 *
 * Events:
 *   PreToolUse        decide; deny hard stops, nudge, or step aside
 *   PermissionRequest decide again (cheap); allow skips Codex's prompt,
 *                     deny blocks, nothing leaves the prompt to the user
 *   PostToolUse       observe-only: the call ran (audit "completed")
 *
 * Only PreToolUse writes a "decision" audit entry. PermissionRequest runs
 * decide() with a silent audit logger so the same tool_use_id is not
 * counted twice, and records a "native-prompt" event when it leaves the
 * prompt to the user — the signal stats.ts joins against.
 */

import { DEFAULT_CONFIG, loadConfig, withRunningCopy } from "./config.ts"
import { createDebug } from "./debug.ts"
import { createAudit, type AuditContext, type AuditLogger } from "./audit.ts"
import { decide, failed, findShfmt, reasonOf, type HookDecision } from "./decide.ts"
import { codexOutput, CODEX_TOOLS, type CodexEvent } from "./codex.ts"
import { createDiag } from "./diag.ts"
import { redactedStart } from "./redact.ts"

const diag = createDiag("[codex]")
const silentAudit: AuditLogger = { log() {}, event() {} }

diag("start")

if (process.env.HALL_PASS === "off") {
  diag("off (HALL_PASS=off)")
  process.exit(0)
}

let toolName: string
let toolInput: Record<string, unknown>
let hookEvent: string
let cwd: string | undefined
let ctx: AuditContext
try {
  const parsed = JSON.parse(await Bun.stdin.text())
  toolName = parsed?.tool_name ?? ""
  toolInput = (parsed?.tool_input ?? {}) as Record<string, unknown>
  hookEvent = parsed?.hook_event_name ?? "PreToolUse"
  cwd = typeof parsed?.cwd === "string" && parsed.cwd ? parsed.cwd : process.cwd()
  ctx = {
    session: parsed?.session_id,
    tool_use_id: parsed?.tool_use_id,
    mode: parsed?.permission_mode,
    host: "codex",
  }
} catch (e) {
  diag(`stdin-error: ${e}`)
  process.stdout.write(JSON.stringify(codexOutput("PreToolUse", failed(e), DEFAULT_CONFIG)))
  process.exit(0)
}

const command = (toolInput.command as string) ?? ""
diag(`event=${hookEvent} tool=${toolName} cmd=${redactedStart(command, 80)} mode=${ctx.mode ?? "?"} id=${ctx.tool_use_id ?? "?"}`)

if (hookEvent === "PostToolUse") {
  createAudit(await loadConfig(), ctx).event("completed", { tool: toolName })
  process.exit(0)
}

if ((hookEvent !== "PreToolUse" && hookEvent !== "PermissionRequest") || !CODEX_TOOLS.has(toolName)) {
  diag(`ignored event=${hookEvent} tool=${toolName}`)
  process.exit(0)
}

const event = hookEvent as CodexEvent
// Codex runs the command when a hook fails, so a fault in here is answered as a hard stop.
let config = DEFAULT_CONFIG
let audit = silentAudit
let decision: HookDecision
try {
  config = withRunningCopy(await loadConfig())
  audit = createAudit(config, ctx)
  decision = await decide(toolName, toolInput, {
    config,
    shfmtBin: findShfmt(),
    debug: createDebug(config),
    audit: event === "PreToolUse" ? audit : silentAudit,
    mode: ctx.mode,
    cwd,
    metamaxHome: process.env.METAMAX_HOME,
    landingScripts: process.env.LANDING_SCRIPTS,
    metamaxPort: process.env.METAMAX_PORT,
  })
} catch (e) {
  decision = failed(e)
}

const output = codexOutput(event, decision, config)

if (event === "PermissionRequest" && output === null) {
  audit.event("native-prompt", { message: `codex ${toolName}: ${reasonOf(decision)}` })
}

const summary = output === null ? "NO-OUTPUT" : redactedStart(JSON.stringify(output), 160)
diag(`${event} ${decision.decision.toUpperCase()} ${reasonOf(decision)} -> ${summary}`)

if (output !== null) process.stdout.write(JSON.stringify(output))
process.exit(0)
