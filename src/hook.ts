#!/usr/bin/env bun

/**
 * hall-pass: Claude Code hook entry point
 *
 * PreToolUse (the main path): read the tool invocation from stdin, delegate
 * the decision to decide() (src/decide.ts), then emit the permissionDecision
 * JSON and exit. The decision logic lives in decide.ts so it can be tested
 * in-process.
 *
 * Decision protocol (all exit 0 + JSON on stdout):
 *   { permissionDecision: "allow" }                     = auto-approve
 *   { permissionDecision: "allow", additionalContext }  = auto-approve + nudge Claude
 *   { permissionDecision: "ask" }                       = prompt user for permission
 *   { permissionDecision: "deny" }                      = refused; the reason goes to Claude
 *   (no output)                                         = step aside, let Claude Code decide
 *
 * Also handles two observe-only events for outcome monitoring (no decision,
 * just an audit entry — see audit.ts / stats.ts):
 *   PostToolUse  = the tool call ran; joined to its decision via tool_use_id
 *   Notification = a native permission prompt was shown (permission_prompt)
 */

import { loadConfig, withRunningCopy } from "./config.ts"
import { createDebug } from "./debug.ts"
import { createAudit, type AuditContext } from "./audit.ts"
import { decide, failed, findShfmt, type HookDecision } from "./decide.ts"
import { createDiag } from "./diag.ts"
import { redactedStart } from "./redact.ts"

// Diagnostic log — ~/.config/hall-pass/diag.log, capped; see diag.ts.
const diag = createDiag()

/** Emit the permissionDecision JSON to stdout, log the diagnostic line, and exit. */
function emit(decision: HookDecision): never {
  switch (decision.decision) {
    case "allow":
      diag(`ALLOW ${decision.reason}`)
      process.stdout.write(JSON.stringify({
        hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: "allow", permissionDecisionReason: decision.reason },
      }))
      process.exit(0)
    case "feedback":
      diag(`FEEDBACK ${decision.suggestion}`)
      process.stdout.write(JSON.stringify({
        hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: "allow", additionalContext: decision.suggestion },
      }))
      process.exit(0)
    case "ask":
      diag(`PROMPT ${decision.reason}`)
      process.stdout.write(JSON.stringify({
        hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: "ask", permissionDecisionReason: decision.message, ...(decision.advice && { additionalContext: decision.advice }) },
      }))
      process.exit(0)
    case "deny":
      diag(`DENY ${decision.reason}`)
      process.stdout.write(JSON.stringify({
        hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: "deny", permissionDecisionReason: decision.message },
      }))
      process.exit(0)
    case "pass":
      diag(`PASS ${decision.reason}`)
      // Advice with no decision: Claude Code still judges the command itself.
      if (decision.advice) process.stdout.write(JSON.stringify({ hookSpecificOutput: { hookEventName: "PreToolUse", additionalContext: decision.advice } }))
      process.exit(0)
  }
}

// -- Read hook input from stdin --

diag("start")

// HALL_PASS=off: stand down for this session — no decision, no audit entry,
// on every event. The hook stays installed globally in ~/.claude/settings.json;
// a launcher that wants Claude Code's own review alone (a control plane running
// many hands-off sessions, say) sets this in the session's environment.
if (process.env.HALL_PASS === "off") {
  diag("off (HALL_PASS=off)")
  process.exit(0)
}
let toolName: string
let toolInput: Record<string, unknown>
let hookEvent = ""
let cwd: string | undefined
let ctx: AuditContext
try {
  const input = await Bun.stdin.text()
  const parsed = JSON.parse(input)
  toolName = parsed?.tool_name ?? ""
  toolInput = parsed?.tool_input ?? {}
  hookEvent = parsed?.hook_event_name ?? "PreToolUse"
  cwd = typeof parsed?.cwd === "string" && parsed.cwd ? parsed.cwd : process.cwd()
  ctx = {
    session: parsed?.session_id,
    tool_use_id: parsed?.tool_use_id,
    mode: parsed?.permission_mode,
  }
  // Observe-only events: log the outcome and step aside.
  if (hookEvent === "PostToolUse") {
    diag(`COMPLETED tool=${toolName} id=${ctx.tool_use_id ?? "?"}`)
    createAudit(await loadConfig(), ctx).event("completed", { tool: toolName })
    process.exit(0)
  }
  if (hookEvent === "Notification") {
    const message = (parsed?.message as string) ?? ""
    diag(`NATIVE-PROMPT ${redactedStart(message, 120)}`)
    createAudit(await loadConfig(), ctx).event("native-prompt", { message })
    process.exit(0)
  }
} catch (e) {
  diag(`stdin-error: ${e}`)
  // PostToolUse and Notification only record; anything else was asking for a decision.
  if (hookEvent === "PostToolUse" || hookEvent === "Notification") process.exit(1)
  emit(failed(e))
}

const command = (toolInput.command as string) ?? ""
diag(`tool=${toolName} cmd=${redactedStart(command, 80)} fields=${Object.keys(toolInput).join(",")} mode=${ctx.mode ?? "?"} id=${ctx.tool_use_id ?? "?"}`)

// -- Load config, wire up debug/audit, decide, emit --

// Claude Code runs the command when a hook fails, so a fault in here is
// answered with a question instead.
let decision: HookDecision
try {
  const config = withRunningCopy(await loadConfig())
  const debug = createDebug(config)
  const audit = createAudit(config, ctx)
  decision = await decide(toolName, toolInput, { config, shfmtBin: findShfmt(), debug, audit, mode: ctx.mode, cwd, metamaxHome: process.env.METAMAX_HOME, landingScripts: process.env.LANDING_SCRIPTS, metamaxPort: process.env.METAMAX_PORT })
} catch (e) {
  decision = failed(e)
}
emit(decision)
