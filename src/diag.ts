/**
 * Diagnostic log shared by the hook entry points.
 *
 * Always writes to /tmp so a hook that fails before it can load config still
 * leaves a trace. Each entry point appends a few lines per tool call, so the
 * file's growth is capped: once per process, if it exceeds DIAG_MAX_BYTES,
 * only the recent tail is kept. Every line is blanked of secrets and cut to
 * DIAG_MAX_LINE as it is written; a line that cuts a command short blanks it
 * before the cut.
 */

import { redactedStart } from "./redact.ts"

const DIAG = "/tmp/hall-pass-diag.log"
const DIAG_MAX_BYTES = 1_000_000
const DIAG_KEEP_LINES = 2000
const DIAG_MAX_LINE = 2000

export type DiagFn = (msg: string) => void

/** Build a logger. `prefix` tags every line, e.g. "[codex]". */
export function createDiag(prefix = "", path = DIAG): DiagFn {
  let trimChecked = false
  const tag = prefix ? `${prefix} ` : ""
  return (msg: string) => {
    try {
      const fs = require("fs")
      if (!trimChecked) {
        trimChecked = true
        try {
          if (fs.statSync(path).size > DIAG_MAX_BYTES) {
            const tail = fs.readFileSync(path, "utf8").split("\n").slice(-DIAG_KEEP_LINES).join("\n")
            fs.writeFileSync(path, tail)
          }
        } catch {}
      }
      fs.appendFileSync(path, `${new Date().toISOString()} ${tag}${redactedStart(msg, DIAG_MAX_LINE)}\n`)
    } catch {}
  }
}
