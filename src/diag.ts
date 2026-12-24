/**
 * Diagnostic log shared by the hook entry points: ~/.config/hall-pass/diag.log.
 *
 * Written to a fixed place, not one the config names, so a hook that fails
 * before it can load config still leaves a trace. Each line holds the start of
 * a command, so only this user can read the file, and a link in its place is
 * refused rather than followed. Its growth is capped: once per process, if it
 * exceeds DIAG_MAX_BYTES, only the recent tail is kept. Every line is blanked
 * of secrets and cut to DIAG_MAX_LINE as it is written; a line that cuts a
 * command short blanks it before the cut.
 */

import { appendFileSync, closeSync, constants, fchmodSync, fstatSync, ftruncateSync, mkdirSync, openSync, readFileSync } from "fs"
import { homedir } from "os"
import { dirname, resolve } from "path"
import { redactedStart } from "./redact.ts"

const DIAG = resolve(homedir(), ".config", "hall-pass", "diag.log")
const DIAG_MAX_BYTES = 1_000_000
const DIAG_KEEP_LINES = 2000
const DIAG_MAX_LINE = 2000

export type DiagFn = (msg: string) => void

/** Build a logger. `prefix` tags every line, e.g. "[codex]". */
export function createDiag(prefix = "", path = DIAG): DiagFn {
  let file: number | null = null
  const tag = prefix ? `${prefix} ` : ""
  return (msg: string) => {
    try {
      file ??= open(path)
      appendFileSync(file, `${new Date().toISOString()} ${tag}${redactedStart(msg, DIAG_MAX_LINE)}\n`)
    } catch {}
  }
}

function open(path: string): number {
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 })
  const file = openSync(path, constants.O_RDWR | constants.O_APPEND | constants.O_CREAT | constants.O_NOFOLLOW, 0o600)
  try {
    fchmodSync(file, 0o600)
    if (fstatSync(file).size > DIAG_MAX_BYTES) {
      const tail = readFileSync(path, "utf8").split("\n").slice(-DIAG_KEEP_LINES).join("\n")
      ftruncateSync(file, 0)
      appendFileSync(file, tail)
    }
    return file
  } catch (e) {
    closeSync(file)
    throw e
  }
}
