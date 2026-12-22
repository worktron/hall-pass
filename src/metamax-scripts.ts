/**
 * What hall-pass knows of metamax's own scripts: its landing line, the
 * scripts that publish, and the ones that run their arguments as a command.
 *
 * metamax's /land, /stage and /receive skills begin each shell call with
 *
 *   eval "$(bun "$METAMAX_HOME/scripts/landing-skills/landing.ts" --land)"
 *
 * landing.ts prints shell assignments (landingLines in metamax), and the
 * eval runs them: BASE, MERGE_FLAG, LINKED_WORKTREE, LANDING_SCRIPTS,
 * SUBTHREAD_OF and TRAILER. Any other eval can set any variable, so vars.ts
 * and places.ts stop reading every variable on its line; this one sets
 * those six names and nothing else, and LANDING_SCRIPTS is always the
 * landing.ts's own folder. Trusting that is trusting metamax's tracked code
 * as far as running its scripts already does (heavy-run.sh, wrappers.ts, is
 * the precedent).
 *
 * It counts only in the exact form the skills write, with `--land` or no
 * flag (`--branch` prints a bare branch name, which eval would run), with
 * `$METAMAX_HOME` read as the hook's own value, and only when landing.ts is
 * the regular file metamax's repository tracks. The caller also makes sure
 * nothing on the line writes METAMAX_HOME (vars.ts scanWriters, places.ts).
 *
 * metamax's scripts that push, merge or open a pull request are named here
 * too: they stay with auto mode's reviewer (evaluate.ts), since publishing
 * waits for the user's yes and the reviewer reads the conversation.
 */

import { lstatSync } from "fs"
import { resolve } from "path"
import { gitTracksFile } from "./repo.ts"
import { isPlainRead } from "./vars.ts"
import { extractWordValue } from "./parser.ts"

type Node = Record<string, unknown>

/** Where landing.ts and the scripts it names live, from the top of metamax's checkout. */
export const LANDING_FOLDER = "scripts/landing-skills"

/** The variables the landing eval sets (metamax's scripts/landing-skills/landing.ts, landingLines). */
export const LANDING_EVAL_WRITES: ReadonlySet<string> = new Set([
  "BASE", "MERGE_FLAG", "LINKED_WORKTREE", "LANDING_SCRIPTS", "SUBTHREAD_OF", "TRAILER",
])

/**
 * metamax's scripts that push a branch, merge one or open a pull request:
 * the landing scripts in scripts/landing-skills, and land-main.sh,
 * land-slot.sh and release.sh beside them, which push main.
 */
const PUBLISHING_SCRIPTS: ReadonlySet<string> = new Set([
  "push-branch.sh", "merge-pr.sh", "run-land-main.sh", "land-and-wait.sh", "land-local.sh", "land-remote.sh",
  "push-staging.sh", "open-pr.ts", "land-main.sh", "land-slot.sh", "release.sh",
])

/**
 * metamax's scripts that run their arguments as a command: `heavy-run.sh
 * <command…>` (looked through in wrappers.ts when recognized),
 * `gate-slot.sh <command…>` and `no-screen.sh '<command>'`. That such a
 * file is tracked says nothing about what it will run, so the tracked-script
 * rule never allows one, in any repository.
 */
const ARGUMENT_RUNNERS: ReadonlySet<string> = new Set(["heavy-run.sh", "gate-slot.sh", "no-screen.sh"])

/** True when `path`, a file a shell runs, is one of metamax's scripts that run their arguments, by its file name. */
export function runsItsArguments(path: string): boolean {
  return ARGUMENT_RUNNERS.has(path.split("/").pop() ?? "")
}

/**
 * True when `path`, a file a shell or bun runs, is one of those scripts.
 * Judged by the file's name, so no spelling of its folder (`./`, `//`, a
 * `cd` into it, a symlinked folder) gets one through; another repository's
 * file of the same name is handed over too, which costs only a review.
 */
export function isPublishingScript(path: string): boolean {
  return PUBLISHING_SCRIPTS.has(path.split("/").pop() ?? "")
}

/** Builtins that change which program a name runs: `hash -p /x bun`, an alias, a builtin switched off. */
const NAME_CHANGERS = new Set(["hash", "alias", "enable"])

/**
 * The landing evals in a script (`text`, parsed as `ast`): the CallExpr
 * nodes that are exactly
 * `eval "$(bun "$METAMAX_HOME/scripts/landing-skills/landing.ts" [--land])"`,
 * found anywhere in the AST. Empty without a METAMAX_HOME, when landing.ts
 * there is not the file metamax's repository tracks, or when the script can
 * change what `bun` or `eval` runs: it defines a function, mentions PATH,
 * or runs hash, alias or enable.
 */
export function findLandingEvals(ast: unknown, metamaxHome: string | null, text: string): ReadonlySet<object> {
  const found = new Set<object>()
  if (!metamaxHome) return found
  let renames = /PATH/.test(text)
  const walk = (node: unknown): void => {
    if (Array.isArray(node)) return node.forEach(walk)
    if (!node || typeof node !== "object") return
    const n = node as Node
    if (n.Type === "FuncDecl") renames = true
    // A word as the shell reads it, quoting gone: `read -r PA\TH` writes PATH.
    if (Array.isArray(n.Parts) && extractWordValue(n)?.includes("PATH")) renames = true
    // A brace in a command's or a declaration's unquoted words can spell it
    // too (`read P{A,}TH`, `export P{A,}TH=x`); quoted text and heredoc
    // bodies are not expanded, so they do not count.
    if (n.Type === "CallExpr" && ((n.Args as Node[] | undefined) ?? []).some(hasBraceExpansion)) renames = true
    if (n.Type === "DeclClause" && ((n.Args as Node[] | undefined) ?? []).some((a) => a.Value !== undefined && hasBraceExpansion(a.Value as Node))) renames = true
    if (n.Type === "CallExpr") {
      if (NAME_CHANGERS.has(commandWord(n))) renames = true
      if (isLandingEvalShape(n)) found.add(node)
    }
    for (const value of Object.values(n)) if (value && typeof value === "object") walk(value)
  }
  walk(ast)
  if (renames || (found.size > 0 && !isTrackedLandingScript(metamaxHome))) found.clear()
  return found
}

function isTrackedLandingScript(home: string): boolean {
  const path = `${LANDING_FOLDER}/landing.ts`
  try {
    return gitTracksFile(home, path) && lstatSync(resolve(home, path)).isFile()
  } catch {
    return false
  }
}

/** `eval "$(…)"` with the one command inside that the skills write, and nothing else. */
function isLandingEvalShape(call: Node): boolean {
  if (call.Type !== "CallExpr" || (call.Assigns as unknown[] | undefined)?.length) return false
  const args = call.Args as Node[] | undefined
  if (args?.length !== 2 || !isLit(args[0]!, "eval")) return false
  const quoted = only(args[1]!.Parts)
  if (quoted?.Type !== "DblQuoted") return false
  const subst = only(quoted.Parts)
  if (subst?.Type !== "CmdSubst") return false
  const stmt = only(subst.Stmts)
  if (!stmt || stmt.Negated || stmt.Background || stmt.Coprocess || (stmt.Redirs as unknown[] | undefined)?.length) return false
  const inner = stmt.Cmd as Node | undefined
  if (inner?.Type !== "CallExpr" || (inner.Assigns as unknown[] | undefined)?.length) return false
  const words = inner.Args as Node[] | undefined
  if (!words || words.length < 2 || words.length > 3 || !isLit(words[0]!, "bun")) return false
  if (words.length === 3 && !isLit(words[2]!, "--land")) return false
  return isLandingScriptWord(words[1]!)
}

/** `"$METAMAX_HOME/scripts/landing-skills/landing.ts"` or `"${METAMAX_HOME}/…"`. */
function isLandingScriptWord(word: Node): boolean {
  const quoted = only(word.Parts)
  if (quoted?.Type !== "DblQuoted") return false
  const parts = quoted.Parts as Node[] | undefined
  if (parts?.length !== 2) return false
  const [read, rest] = parts as [Node, Node]
  return isPlainRead(read) && (read.Param as Node | undefined)?.Value === "METAMAX_HOME" &&
    rest.Type === "Lit" && rest.Value === `/${LANDING_FOLDER}/landing.ts`
}

/** The literal command a CallExpr runs, looking past `command` and `builtin`; "" when it is not literal. */
function commandWord(call: Node): string {
  for (const word of (call.Args as Node[] | undefined) ?? []) {
    const part = only(word.Parts)
    const text = part?.Type === "Lit" ? String(part.Value) : ""
    if (text !== "command" && text !== "builtin") return text
  }
  return ""
}

/** True when a word's unquoted text holds a brace expansion (`{a,b}`, `{1..3}`). */
function hasBraceExpansion(word: Node): boolean {
  const unquoted = ((word.Parts as Node[] | undefined) ?? []).map((p) => (p.Type === "Lit" ? String(p.Value ?? "") : "_")).join("")
  return /\{[^}]*(,|\.\.)[^}]*\}/.test(unquoted)
}

function isLit(word: Node, text: string): boolean {
  const part = only(word.Parts)
  return part?.Type === "Lit" && part.Value === text
}

function only(list: unknown): Node | undefined {
  return Array.isArray(list) && list.length === 1 ? (list[0] as Node) : undefined
}
