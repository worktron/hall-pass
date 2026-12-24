import { describe, test, expect, beforeEach, afterEach } from "bun:test"
import { createAudit, findDecision, pruneAuditArchives, readAuditLog, AUDIT_MAX_BYTES } from "./audit.ts"
import { mkdirSync, readdirSync, writeFileSync } from "fs"
import { loadConfig, type HallPassConfig } from "./config.ts"
import { decide, findShfmt } from "./decide.ts"
import { resolve } from "path"
import { mkdtemp, rm } from "fs/promises"
import { tmpdir } from "os"

function makeConfig(enabled: boolean, path: string, keep_days = 60): HallPassConfig {
  return {
    commands: { safe: [], db_clients: [], safe_scripts: [] },
    git: { protected_branches: [], safe_subcommands: [] },
    paths: { protected: [], read_only: [], no_delete: [] },
    audit: { enabled, path, keep_days },
    debug: { enabled: false },
    classifier: { defer: true },
    codex: { deny_hard_stops: true },
    op: { readable_references: [], readable_vaults: [] },
  }
}

describe("audit", () => {
  let tmpDir: string

  beforeEach(async () => {
    tmpDir = await mkdtemp(resolve(tmpdir(), "hall-pass-audit-"))
  })

  afterEach(async () => {
    await rm(tmpDir, { recursive: true, force: true })
  })

  test("no file created when disabled", async () => {
    const auditPath = resolve(tmpDir, "audit.jsonl")
    const audit = createAudit(makeConfig(false, auditPath))
    audit.log({
      tool: "Bash",
      input: "echo hello",
      decision: "allow",
      reason: "safelist",
      layer: "safelist",
    })

    // Give fire-and-forget a moment
    await Bun.sleep(50)

    const file = Bun.file(auditPath)
    expect(await file.exists()).toBe(false)
  })

  test("writes valid JSON Lines when enabled", async () => {
    const auditPath = resolve(tmpDir, "audit.jsonl")
    const audit = createAudit(makeConfig(true, auditPath))

    audit.log({
      tool: "Bash",
      input: "git status",
      decision: "allow",
      reason: "safelist match",
      layer: "safelist",
    })

    audit.log({
      tool: "Bash",
      input: "rm -rf /",
      decision: "prompt",
      reason: "unknown command",
      layer: "unknown",
    })

    // Wait for fire-and-forget writes
    await Bun.sleep(200)

    const file = Bun.file(auditPath)
    expect(await file.exists()).toBe(true)

    const content = await file.text()
    const lines = content.trim().split("\n")
    expect(lines.length).toBe(2)

    for (const line of lines) {
      const entry = JSON.parse(line)
      expect(entry).toHaveProperty("ts")
      expect(entry).toHaveProperty("tool")
      expect(entry).toHaveProperty("input")
      expect(entry).toHaveProperty("decision")
      expect(entry).toHaveProperty("reason")
      expect(entry).toHaveProperty("layer")

      // ts should be a valid ISO 8601 date
      expect(new Date(entry.ts).toISOString()).toBe(entry.ts)
    }
  })

  test("each entry has required fields", async () => {
    const auditPath = resolve(tmpDir, "audit.jsonl")
    const audit = createAudit(makeConfig(true, auditPath))

    audit.log({
      tool: "Write",
      input: "/path/to/file.ts",
      decision: "prompt",
      reason: "matches protected path **/.env",
      layer: "paths",
    })

    await Bun.sleep(100)

    const content = await Bun.file(auditPath).text()
    const entry = JSON.parse(content.trim())

    expect(entry.tool).toBe("Write")
    expect(entry.input).toBe("/path/to/file.ts")
    expect(entry.decision).toBe("prompt")
    expect(entry.reason).toBe("matches protected path **/.env")
    expect(entry.layer).toBe("paths")
    expect(typeof entry.ts).toBe("string")
  })

  test("writes are synchronous — entry on disk immediately (survives process.exit)", async () => {
    const auditPath = resolve(tmpDir, "audit.jsonl")
    const audit = createAudit(makeConfig(true, auditPath))

    audit.log({
      tool: "Bash",
      input: "git status",
      decision: "allow",
      reason: "safelist",
      layer: "safelist",
    })

    // No sleep: the hook calls process.exit() right after deciding, so the
    // entry must already be on disk here.
    const entry = JSON.parse((await Bun.file(auditPath).text()).trim())
    expect(entry.decision).toBe("allow")
  })

  test("stamps context (session, tool_use_id, mode) onto decision entries", async () => {
    const auditPath = resolve(tmpDir, "audit.jsonl")
    const audit = createAudit(makeConfig(true, auditPath), {
      session: "sess_1",
      tool_use_id: "toolu_1",
      mode: "acceptEdits",
    })

    audit.log({
      tool: "Bash",
      input: "rm -rf build",
      decision: "prompt",
      reason: "dangerous: rm",
      layer: "evaluate",
    })

    const entry = JSON.parse((await Bun.file(auditPath).text()).trim())
    expect(entry.event).toBe("decision")
    expect(entry.session).toBe("sess_1")
    expect(entry.tool_use_id).toBe("toolu_1")
    expect(entry.mode).toBe("acceptEdits")
  })

  test("event() writes completed and native-prompt entries", async () => {
    const auditPath = resolve(tmpDir, "audit.jsonl")
    const audit = createAudit(makeConfig(true, auditPath), { tool_use_id: "toolu_2" })

    audit.event("completed", { tool: "Bash" })
    audit.event("native-prompt", { message: "Permission needed to run: Bash(npm test)" })

    const lines = (await Bun.file(auditPath).text()).trim().split("\n")
    expect(lines.length).toBe(2)

    const completed = JSON.parse(lines[0]!)
    expect(completed.event).toBe("completed")
    expect(completed.tool).toBe("Bash")
    expect(completed.tool_use_id).toBe("toolu_2")

    const prompt = JSON.parse(lines[1]!)
    expect(prompt.event).toBe("native-prompt")
    expect(prompt.message).toContain("npm test")
  })

  test("event() is a no-op when disabled", async () => {
    const auditPath = resolve(tmpDir, "audit.jsonl")
    const audit = createAudit(makeConfig(false, auditPath))
    audit.event("completed", { tool: "Bash" })
    expect(await Bun.file(auditPath).exists()).toBe(false)
  })

  test("rotates an oversized log to a timestamped archive instead of trimming", async () => {
    const auditPath = resolve(tmpDir, "audit.jsonl")
    const oldLine = JSON.stringify({ ts: "2026-01-01T00:00:00.000Z", event: "decision" }) + "\n"
    writeFileSync(auditPath, oldLine + "x".repeat(AUDIT_MAX_BYTES + 1024) + "\n")

    const audit = createAudit(makeConfig(true, auditPath))
    audit.log({
      tool: "Bash",
      input: "echo fresh",
      decision: "allow",
      reason: "safelist",
      layer: "safelist",
    })

    const archives = readdirSync(tmpDir).filter((f) => f.startsWith("audit.jsonl."))
    expect(archives.length).toBe(1)

    // Fresh live log holds only the new entry; the old content is archived intact.
    const live = (await Bun.file(auditPath).text()).trim().split("\n")
    expect(live.length).toBe(1)
    expect(JSON.parse(live[0]!).input).toBe("echo fresh")
    const archived = await Bun.file(resolve(tmpDir, archives[0]!)).text()
    expect(archived.startsWith(oldLine)).toBe(true)
  })

  /** An archive name for a rotation `daysAgo` days before `now`. */
  const archiveName = (now: number, daysAgo: number) =>
    `audit.jsonl.${new Date(now - daysAgo * 86_400_000).toISOString().replace(/[:.]/g, "-")}`

  test("pruning deletes archives older than keep_days and keeps newer ones, the live log and other files", () => {
    const auditPath = resolve(tmpDir, "audit.jsonl")
    const now = Date.parse("2026-12-22T12:00:00.000Z")
    const old = [archiveName(now, 90), archiveName(now, 61)]
    const recent = [archiveName(now, 59), archiveName(now, 1)]
    const others = [
      "audit.jsonl",
      "audit.jsonl.bak",
      "config.toml",
      // A lookalike: an old stamp behind a name that only matches if the
      // log's own name were read as a pattern ("." as any character).
      `auditXjsonl.${archiveName(now, 90).slice("audit.jsonl.".length)}`,
      `audit.jsonl.${archiveName(now, 90).slice("audit.jsonl.".length)}.gz`,
    ]
    for (const f of [...old, ...recent, ...others]) writeFileSync(resolve(tmpDir, f), "x\n")

    const result = pruneAuditArchives(auditPath, 60, now)

    expect(result).toEqual({ deleted: [...old].sort(), failed: [] })
    expect(readdirSync(tmpDir).sort()).toEqual([...recent, ...others].sort())
  })

  test("an archive that cannot be deleted is written to the diag log and the rest still go", async () => {
    const auditPath = resolve(tmpDir, "audit.jsonl")
    const now = Date.now()
    // A non-empty directory under an archive's name: unlink fails with
    // something other than "already gone".
    const stuck = archiveName(now, 90)
    mkdirSync(resolve(tmpDir, stuck))
    writeFileSync(resolve(tmpDir, stuck, "inside"), "x\n")
    const old = archiveName(now, 61)
    writeFileSync(resolve(tmpDir, old), "old\n")
    writeFileSync(auditPath, "x".repeat(AUDIT_MAX_BYTES + 1024) + "\n")

    const diag: string[] = []
    createAudit(makeConfig(true, auditPath, 60), {}, (msg) => diag.push(msg)).log({
      tool: "Bash",
      input: "echo fresh",
      decision: "allow",
      reason: "safelist",
      layer: "safelist",
    })

    expect(readdirSync(tmpDir)).not.toContain(old)
    expect(readdirSync(tmpDir)).toContain(stuck)
    expect(diag[0]).toBe(`deleted archive ${old}: older than keep_days 60`)
    expect(diag[1]).toStartWith(`could not delete archive ${stuck}: `)
    expect(diag.length).toBe(2)
    // The entry is still written: a failed deletion never blocks the hook.
    expect(JSON.parse((await Bun.file(auditPath).text()).trim()).input).toBe("echo fresh")
  })

  test("keep_days 0 deletes nothing", () => {
    const auditPath = resolve(tmpDir, "audit.jsonl")
    const now = Date.parse("2026-12-22T12:00:00.000Z")
    writeFileSync(resolve(tmpDir, archiveName(now, 400)), "x\n")
    expect(pruneAuditArchives(auditPath, 0, now)).toEqual({ deleted: [], failed: [] })
    expect(readdirSync(tmpDir)).toEqual([archiveName(now, 400)])
  })

  test("rotation deletes archives past keep_days and keeps the rest", async () => {
    const auditPath = resolve(tmpDir, "audit.jsonl")
    const now = Date.now()
    const old = archiveName(now, 61)
    const recent = archiveName(now, 59)
    writeFileSync(resolve(tmpDir, old), "old\n")
    writeFileSync(resolve(tmpDir, recent), "recent\n")
    writeFileSync(auditPath, "x".repeat(AUDIT_MAX_BYTES + 1024) + "\n")

    const diag: string[] = []
    createAudit(makeConfig(true, auditPath, 60), {}, (msg) => diag.push(msg)).log({
      tool: "Bash",
      input: "echo fresh",
      decision: "allow",
      reason: "safelist",
      layer: "safelist",
    })

    const files = readdirSync(tmpDir)
    expect(files).not.toContain(old)
    expect(files).toContain(recent)
    expect(files).toContain("audit.jsonl")
    // The archive this rotation made is new, so it stays.
    expect(files.filter((f) => f.startsWith("audit.jsonl.")).length).toBe(2)
    expect(JSON.parse((await Bun.file(auditPath).text()).trim()).input).toBe("echo fresh")
    expect(diag).toEqual([`deleted archive ${old}: older than keep_days 60`])
  })

  test("readAuditLog merges archives (oldest first) with the live log", async () => {
    const auditPath = resolve(tmpDir, "audit.jsonl")
    const line = (input: string) =>
      JSON.stringify({ ts: "2026-01-01T00:00:00.000Z", event: "decision", tool: "Bash", input }) + "\n"

    writeFileSync(resolve(tmpDir, "audit.jsonl.2026-06-01T00-00-00-000Z"), line("oldest"))
    writeFileSync(resolve(tmpDir, "audit.jsonl.2026-07-01T00-00-00-000Z"), line("middle") + "not json\n")
    writeFileSync(auditPath, line("live"))

    const entries = readAuditLog(auditPath)
    expect(entries.map((e) => e.input)).toEqual(["oldest", "middle", "live"])
  })

  test("readAuditLog returns empty for a missing log", () => {
    expect(readAuditLog(resolve(tmpDir, "nope", "audit.jsonl"))).toEqual([])
  })

  test("handles missing directory (creates it)", async () => {
    const auditPath = resolve(tmpDir, "nested", "dir", "audit.jsonl")
    const audit = createAudit(makeConfig(true, auditPath))

    audit.log({
      tool: "Bash",
      input: "echo test",
      decision: "allow",
      reason: "safelist",
      layer: "safelist",
    })

    await Bun.sleep(200)

    const file = Bun.file(auditPath)
    expect(await file.exists()).toBe(true)
  })
})

describe("findDecision", () => {
  let tmpDir: string

  beforeEach(async () => {
    tmpDir = await mkdtemp(resolve(tmpdir(), "hall-pass-find-"))
  })

  afterEach(async () => {
    await rm(tmpDir, { recursive: true, force: true })
  })

  const line = (fields: Record<string, unknown>) =>
    JSON.stringify({ ts: "2026-10-21T00:00:00.000Z", event: "decision", tool: "Bash", input: "x", ...fields }) + "\n"

  test("prints the last decision for a tool_use_id, with its layer and reason", () => {
    const auditPath = resolve(tmpDir, "audit.jsonl")
    writeFileSync(
      auditPath,
      line({ tool_use_id: "toolu_a", decision: "allow", reason: "all commands safe", layer: "evaluate" }) +
        line({ tool_use_id: "toolu_b", decision: "allow", reason: "other call", layer: "evaluate" }) +
        JSON.stringify({ ts: "2026-10-21T00:00:01.000Z", event: "completed", tool_use_id: "toolu_a" }) + "\n" +
        line({ tool_use_id: "toolu_a", decision: "prompt", reason: "push to protected branch main", layer: "git" }),
    )
    expect(findDecision(auditPath, "toolu_a")).toEqual({ decision: "prompt", layer: "git", reason: "push to protected branch main" })
  })

  test("finds an id in the newest archive, but not in older ones", () => {
    const auditPath = resolve(tmpDir, "audit.jsonl")
    writeFileSync(resolve(tmpDir, "audit.jsonl.2026-10-01T00-00-00-000Z"), line({ tool_use_id: "toolu_old", decision: "allow", reason: "r", layer: "l" }))
    writeFileSync(resolve(tmpDir, "audit.jsonl.2026-10-20T00-00-00-000Z"), line({ tool_use_id: "toolu_rotated", decision: "block", reason: "secret", layer: "secrets" }))
    writeFileSync(auditPath, line({ tool_use_id: "toolu_live", decision: "allow", reason: "r", layer: "l" }))
    expect(findDecision(auditPath, "toolu_rotated")).toEqual({ decision: "block", layer: "secrets", reason: "secret" })
    expect(findDecision(auditPath, "toolu_old")).toBeNull()
  })

  test("an unknown id, a non-decision line, or a missing log finds nothing", () => {
    const auditPath = resolve(tmpDir, "audit.jsonl")
    writeFileSync(auditPath, JSON.stringify({ ts: "t", event: "native-prompt", tool_use_id: "toolu_n" }) + "\nnot json\n")
    expect(findDecision(auditPath, "toolu_n")).toBeNull()
    expect(findDecision(auditPath, "toolu_missing")).toBeNull()
    expect(findDecision(resolve(tmpDir, "nope", "audit.jsonl"), "toolu_n")).toBeNull()
  })

  test("a line without a layer or reason reads as null for them", () => {
    const auditPath = resolve(tmpDir, "audit.jsonl")
    writeFileSync(auditPath, JSON.stringify({ ts: "t", event: "decision", tool_use_id: "toolu_p", decision: "pass" }) + "\n")
    expect(findDecision(auditPath, "toolu_p")).toEqual({ decision: "pass", layer: null, reason: null })
  })
})

describe("a key typed into a command", () => {
  let tmpDir: string
  let auditPath: string
  // Made up and assembled at run time, so no key-shaped string sits in the repository.
  const key = ["sk", "ant", "api03", "Ab1_".repeat(23) + "AA"].join("-")

  beforeEach(async () => {
    tmpDir = await mkdtemp(resolve(tmpdir(), "hall-pass-audit-key-"))
    auditPath = resolve(tmpDir, "audit.jsonl")
  })

  afterEach(async () => {
    await rm(tmpDir, { recursive: true })
  })

  async function judge(tool: string, command: string) {
    const base = await loadConfig()
    const config = { ...base, audit: { enabled: true, path: auditPath, keep_days: 60 } }
    const decision = await decide(tool, { command }, { config, shfmtBin: findShfmt(), debug: () => {}, audit: createAudit(config, { tool_use_id: "toolu_key" }) })
    const text = await Bun.file(auditPath).text()
    expect(text.includes(key.slice(0, 14))).toBe(false)
    return { decision, entry: JSON.parse(text.trim().split("\n").at(-1)!) }
  }

  test("is judged as typed and kept as [redacted] when it stops the command", async () => {
    const { decision, entry } = await judge("Bash", `curl -H "x-api-key: ${key}" https://api.anthropic.com/v1/models`)
    expect(decision.decision).toBe("ask")
    expect(entry).toMatchObject({
      input: 'curl -H "x-api-key: [redacted]" https://api.anthropic.com/v1/models',
      decision: "prompt",
      reason: "secret: Anthropic API key",
      layer: "secrets",
      tool_use_id: "toolu_key",
    })
  })

  test("is kept as [redacted] when the command is allowed", async () => {
    const { decision, entry } = await judge("Bash", "echo TWILIO_AUTH_TOKEN=0123456789abcdef0123456789abcdef")
    expect(decision.decision).toBe("allow")
    expect(entry.input).toBe("echo TWILIO_AUTH_TOKEN=[redacted]")
  })

  test("is kept as [redacted] when Codex sends the command as a list of words", async () => {
    const config = makeConfig(true, auditPath)
    createAudit(config).log({ tool: "Bash", input: ["bash", "-lc", `echo ${key}`] as unknown as string, decision: "prompt", reason: `redirect ${key}`, layer: "secrets" })
    expect(JSON.parse(await Bun.file(auditPath).text())).toMatchObject({ input: "bash,-lc,echo [redacted]", reason: "redirect [redacted]" })
  })

  test("is kept as [redacted] in a patch that cannot be read", async () => {
    const { entry } = await judge("apply_patch", `not a patch ${key}`)
    expect(entry.input).toBe("not a patch [redacted]")
  })

  test("is kept as [redacted] in a native prompt's message", async () => {
    createAudit(makeConfig(true, auditPath)).event("native-prompt", { message: `Permission needed to run: Bash(echo ${key})` })
    // The key runs to the closing bracket, which stays.
    expect(JSON.parse(await Bun.file(auditPath).text()).message).toBe("Permission needed to run: Bash(echo [redacted])")
  })
})
