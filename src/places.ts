/**
 * Where a script's relative paths land, and whether its `$TMPDIR` is the
 * hook's own.
 *
 * Two rules in evaluate.ts judge a command by a path: throwawayRm (is every
 * target inside a throwaway directory?) and repositoryScript (does the
 * repository track the script a shell runs?). Both used to resolve a
 * relative path against the hook's cwd and `$TMPDIR` against the hook's own
 * environment, so a line that moved first was judged in the wrong place:
 *
 *   cd ~/Workspace/proj && rm -rf src          (hook cwd: a scratchpad)
 *   cd /tmp/evil && bash bin/run-hook.sh       (the repository tracks bin/run-hook.sh)
 *   TMPDIR=$HOME; rm -rf $TMPDIR/Documents
 *
 * A Scope answers both questions for one script, without tracking which
 * command runs after which `cd` (`;`, `||`, subshells and loops make that a
 * control-flow question). A relative path has to pass in every directory the
 * script could be standing in: the one it starts in plus every `cd`/`pushd`
 * target. One shape is read more closely, because agents write it all the
 * time: a script that is a single `cd /dir && …` chain never runs anything
 * after a failed cd, so the starting directory drops out.
 */

import { lstatSync } from "fs"
import { basename, dirname, isAbsolute, resolve } from "path"
import { BINARY, extractCommandInfos, extractWordValue, type CommandInfo } from "./parser.ts"
import { expandTilde } from "./config.ts"
import { realPath } from "./repo.ts"
import { unwrapCommand } from "./wrappers.ts"
import { scanWriters, writesUnnamed } from "./vars.ts"

export interface Scope {
  /** Every directory a relative path may be resolved against; null when a directory change cannot be placed. */
  places: string[] | null
  /** True when `$TMPDIR` is the hook's own TMPDIR: nothing in the script, or around it, can have set it. */
  tmpdirTrusted: boolean
  /** Folders the line may have moved to when `places` cannot say: only for adding a stop, never for allowing. */
  perhaps?: string[]
  /** True when nothing in the script, or around it, can have set the program `man` pages with (MANPAGER, PAGER), other than to `cat`. */
  pagerTrusted: boolean
  /** True when nothing in the script, or around it, mentions IFS other than in front of `read`: an unquoted value then splits at spaces and nowhere else. */
  splitsOnSpaces: boolean
  /**
   * Where metamax lives (the hook's own METAMAX_HOME), when nothing in the
   * script, or around it, can have changed the variable; null otherwise or
   * outside metamax. wrappers.ts reads it to know metamax's heavy-run script.
   */
  metamaxHome: string | null
  /** True when something in the script, or around it, may make a link or bring one along, so a path judged now could lead elsewhere once the line runs. */
  mayMakeLinks: boolean
  /** Every path at which something in the script, or around it, may put a link; null when one cannot be named. */
  madeLinks: string[] | null
  /** True when nothing in the script, or around it, can put another repository in the place of one that is there: every word is typed out and none is git's own folder, and no command deletes one, makes a link or makes a checkout elsewhere. */
  repositoriesStay: boolean
  /** True when the script, or one around it, may hold a file pattern with a group (`*(N)`, `?(a)`): its word is read without the pattern, so it can name other files than it seems to. */
  groupedPatterns: boolean
}

/** A script with nothing around it: it starts in the hook's cwd, with the hook's environment. */
export function rootScope(cwd?: string, metamaxHome?: string): Scope {
  return { places: cwd ? [cwd] : null, tmpdirTrusted: true, pagerTrusted: true, splitsOnSpaces: true, metamaxHome: metamaxHome?.replace(/(.)\/+$/, "$1") || null, mayMakeLinks: false, madeLinks: [], repositoriesStay: true, groupedPatterns: false }
}

/**
 * Where a literal path lands from every directory the script could be in, its
 * folder's symlinks followed; null when it cannot be placed: a `..`, a
 * variable other than a trusted `$TMPDIR`, a wildcard, a brace.
 */
export function landingsIn(raw: string, scope: Scope): string[] | null {
  let path = raw
  if (path.startsWith("$TMPDIR/")) {
    const tmp = process.env.TMPDIR
    if (!tmp || !scope.tmpdirTrusted) return null
    path = tmp.replace(/\/+$/, "") + path.slice("$TMPDIR".length)
  }
  if (/[*?\[\]{}$`]/.test(path) || path.split("/").includes("..")) return null
  path = expandTilde(path)
  const landings = isAbsolute(path) ? [resolve(path)] : scope.places?.map((place) => resolve(place, path)) ?? null
  return landings?.flatMap((landing) => [landing, realPath(landing)]) ?? null
}

type Node = Record<string, unknown>

/**
 * The scope of a script that starts in `outer`. `ast` is the script's shfmt
 * AST, `commands` its commands as extractCommandInfos returned them (in
 * source order), `text` the script itself, and `typed` its commands before
 * functions.ts put a body at each call, which count as often as `text` says them.
 */
export function scopeOf(outer: Scope, ast: unknown, commands: CommandInfo[], text: string, landingEvals?: ReadonlySet<object>, typed: CommandInfo[] = commands): Scope {
  const scope: Scope = {
    places: placesOf(outer.places, ast, commands),
    perhaps: foldersReached(outer.places ?? outer.perhaps, commands),
    tmpdirTrusted: outer.tmpdirTrusted && !writesVariable("TMPDIR", ast, text, undefined, landingEvals),
    pagerTrusted: outer.pagerTrusted && !writesVariable("PAGER", ast, text.replace(/\b(?:MAN)?PAGER=cat(?=[\s;]|$)/g, ""), undefined, landingEvals),
    splitsOnSpaces: outer.splitsOnSpaces && !changesIfs(ast, typed, text, landingEvals),
    metamaxHome: metamaxHomeOf(outer.metamaxHome, ast, text, landingEvals),
    madeLinks: outer.madeLinks,
    mayMakeLinks: outer.mayMakeLinks || commands.some((c) => mayMakeLink(c, GIT_CHECKS_NOTHING_OUT)),
    repositoriesStay: outer.repositoriesStay && !mayNameGitFolder(text) && !commands.some((c) => mayMakeLink(c, GIT_STAYS_IN_PLACE) || unwrapCommand(c).name === "rm"),
    groupedPatterns: outer.groupedPatterns || /[*?+@!]\(/.test(text),
  }
  const made = linksMade(scope, commands)
  scope.madeLinks = made && outer.madeLinks && [...outer.madeLinks, ...made]
  return scope
}

/** Options of ln and mv that take no value and do not say where the link goes. */
const PLAIN_LINK_OPTIONS = /^-[sfhinvuFLPTwbr]+$/

/** A command inside another one's words that may put a link somewhere: `env ln …`, `bash -c 'mv …'`, `find -exec cp -R …`. */
const NAMES_LINKER = /(?:^|[\s;&|(/])(?:ln|mv|rsync|cp(?:\s+-[finpvX]+)*\s+-(?![finpvX]+(?:\s|$))\S+)(?:\s|$)/

/** An option of rsync whose value is a pattern, never a file it copies. */
const RSYNC_PATTERN = /^(?:--(?:exclude|include|filter)|-f)$/

/** `dir/`, `.` and `dir/.`: what is in a folder. */
const CONTENTS = /(?:^|\/)\.?$/

/** What the shell still fills in. */
const UNREAD = /[*?\[\]{}$`]/

/**
 * Every path at which these commands may put a link: one `ln` makes, or one
 * `mv`, `cp` or `rsync` moves or copies as the link it is. A `*` in one stands
 * for any name. Null when a path cannot be named, as for a link another
 * command makes. A folder that arrives with a link inside it does not count.
 */
function linksMade(scope: Scope, commands: CommandInfo[]): string[] | null {
  const made: string[] = []
  for (const raw of commands) {
    const { name, args } = unwrapCommand(raw)
    let words = args.slice(1)
    if (name === "git" || !mayMakeLink(raw, GIT_CHECKS_NOTHING_OUT)) continue
    if (name === "rsync") {
      const files = words.filter((w, i) => !w.startsWith("-") && !RSYNC_PATTERN.test(words[i - 1] ?? ""))
      if (files.slice(0, -1).some((w) => mayBeLink(w, scope, made))) return null
      continue
    }
    if (name !== "ln" && name !== "mv" && name !== "cp") {
      if (NAMES_LINKER.test(words.join(" "))) return null
      continue
    }
    const makes = name === "ln" || (name === "cp" && words.some((w) => /^-[a-zA-Z]*s|^--symbolic-link$/.test(w)))
    const plain = (w: string) => (name === "cp" ? /^-(?![a-zA-Z]*t)[a-zA-Z]+$/ : PLAIN_LINK_OPTIONS).test(w)
    words = words.filter((w) => !plain(w))
    if (words.some((w) => w.startsWith("-"))) return null
    const sources = (words.length > 1 ? words.slice(0, -1) : words).filter((w) => makes || mayBeLink(w, scope, made))
    if (sources.length === 0) continue
    // With one word the link goes in the working folder; else at the last word, or inside it when it is a folder.
    const last = words.length > 1 ? words.at(-1)! : "."
    const target = last === "." ? scope.places : landingsIn(last, scope)
    if (!target) return null
    // `cp -R dir/. into/` puts what is in the folder, its links too, straight into the target.
    const spills = !makes && sources.some((w) => CONTENTS.test(w))
    if (spills || (last !== "." && !last.endsWith("/"))) made.push(...target)
    const names = sources.map((w) => basename(w)).filter((n) => !/^\.{0,2}$/.test(n)).map((n) => (UNREAD.test(n) ? "*" : n))
    made.push(...target.flatMap((folder) => names.map((n) => resolve(folder, n))))
  }
  return made
}

/**
 * Whether a word names a link, there now or made by the line so far, or a
 * folder the line put one in, or cannot be read. `dir/`, `.` and `dir/.`
 * name what is in a folder, so the folder being a link does not count.
 */
function mayBeLink(word: string, scope: Scope, made: string[]): boolean {
  const path = expandTilde(word)
  const inside = CONTENTS.test(word)
  let landings = landingsIn(word, scope)
  if (!landings) {
    if (UNREAD.test(path) || (!isAbsolute(path) && !scope.places)) return !inside || made.length > 0
    landings = isAbsolute(path) ? [resolve(path)] : scope.places!.map((place) => resolve(place, path))
  }
  return landings.some((landing) => made.some((link) => isAt(link, landing) || isAt(landing, link)) || (!inside && isLink(landing)))
}

function isLink(path: string): boolean {
  try { return lstatSync(path).isSymbolicLink() } catch { return false }
}

/** A path's names, as two spellings of it compare: /private is where macOS keeps /tmp, and its disk ignores case. */
const namesOf = (path: string): string[] => path.replace(/^\/private\//, "/").toLowerCase().split("/").filter(Boolean)

/** Whether `path` is `link`, or below it. */
function isAt(path: string, link: string): boolean {
  const names = namesOf(path)
  return namesOf(link).every((name, i) => names[i] !== undefined && (name === "*" || names[i] === "*" || name === names[i]))
}

/**
 * Whether deleting `target` may go through a link the line makes: it sits below
 * one, or names one with a slash after it. Deleting the link itself does not.
 */
export function throughMadeLink(target: string, scope: Scope): boolean {
  if (scope.madeLinks?.length === 0) return false
  const landings = landingsIn(target, scope)
  if (!scope.madeLinks || !landings) return true
  // Below a link means its folder is the link or below it.
  const inside = /\/\.?$/.test(target)
  return landings.some((path) => scope.madeLinks!.some((link) => isAt(inside ? path : dirname(path), link)))
}

/**
 * The METAMAX_HOME a script reads: `outer` (the value it starts with) when
 * nothing in it can change the variable, else null. `landingEvals` are
 * metamax's landing evals on the line (metamax-scripts.ts), which write only
 * their own six names.
 */
export function metamaxHomeOf(outer: string | null, ast: unknown, text: string, landingEvals?: ReadonlySet<object>): string | null {
  return outer !== null && !writesVariable("METAMAX_HOME", ast, text, outer, landingEvals) ? outer : null
}

/** Commands that never leave a link where a file is looked for. Any other command may (`ln`, `mv`, `tar -x`, `rsync`, a script). */
const MAKES_NO_LINK = new Set([
  "cd", "chdir", "pushd", "popd", "pwd", "mkdir", "touch", "rm", "rmdir", "chmod", "tee", "sed", "echo", "printf", "cat", "head", "tail", "wc", "ls", "stat", "file",
  "grep", "egrep", "fgrep", "rg", "awk", "jq", "cut", "tr", "sort", "uniq", "diff", "basename", "dirname", "date", "sleep", "test", "[", "true", "false", ":",
  "export", "set", "setopt", "unset", "exit", "return",
])
/** git commands that check nothing out: a link the repository tracks would arrive with its files. */
const GIT_CHECKS_NOTHING_OUT = /^(?:init|config|add|commit|status|log|diff|show|rev-parse|check-ignore|ls-files|branch)$/

/** git commands that change files and history in the repository they stand in, never which repository that is. */
const GIT_STAYS_IN_PLACE = /^(?:init|config|add|commit|status|log|diff|show|rev-parse|check-ignore|ls-files|branch|checkout|switch|restore|reset|merge|rebase|cherry-pick|stash|fetch|push)$/

/**
 * Whether a script could name git's own folder. A word the shell still fills
 * in (`$A$B`, `.g*`, `{.,}git`, `$'\x2egit'`) could be it, so only a script typed
 * out in full, with no `.git` and none of git's variables in it, surely does not.
 * `core.worktree` and `--work-tree` point a repository at files elsewhere, and
 * a section git config renames can bring such a key along.
 */
const mayNameGitFolder = (text: string): boolean => /[$`*?[{]|\.git(?![\w-])|GIT_|\w\.worktree\b|--work-tree|--ren|rename-section/i.test(text.replace(/\\\n|['"\\]/g, ""))

/** `plainGit`: the git commands that do not count. */
function mayMakeLink(raw: CommandInfo, plainGit: RegExp): boolean {
  if (raw.expanded) return false   // its body is among the commands
  const { name, args, path } = unwrapCommand(raw)
  if (path !== undefined && !/^\/(?:usr\/)?bin\/[\w[]+$/.test(path)) return true
  // A plain cp follows a link; with -R, -P or -a it copies the link itself.
  if (name === "cp") return args.slice(1).some((a) => a.startsWith("-") && !/^-[finpvX]+$/.test(a))
  if (name === "git") {
    const words = args.slice(1)
    while (words[0]?.startsWith("-")) words.splice(0, /^-[Cc]$/.test(words[0]) ? 2 : 1)
    return !plainGit.test(words[0] ?? "")
  }
  return name !== "" && !MAKES_NO_LINK.has(name)
}

function placesOf(start: string[] | null, ast: unknown, commands: CommandInfo[]): string[] | null {
  const targets: string[] = []
  for (const cmd of commands) {
    // An eval that names cd may move the line anywhere.
    if (cmd.name === "eval" && !cmd.landingEval && cmd.args.some((a) => /\b(?:cd|pushd|popd)\b/.test(a))) return null
    const target = dirChange(cmd)
    if (target === undefined) continue
    if (target === null) return null
    targets.push(target)
  }
  if (targets.length === 0) return start
  const base = leadsWithCd(ast) ? [] : start
  if (base === null) return null
  return [...new Set([...base, ...targets])]
}

/** Every folder the script's `cd`s could lead to, relative ones included, from `start`. */
function foldersReached(start: string[] | undefined, commands: CommandInfo[]): string[] | undefined {
  let reached = start
  for (const cmd of commands) {
    const { name, args } = unwrapCommand(cmd)
    const to = MOVES_TO.test(name) ? args.slice(1).find((a) => !a.startsWith("-")) : undefined
    if (to === undefined || !reached || /[*?\[\]{}$`]/.test(to)) continue
    reached = [...new Set([...reached, ...reached.map((from) => resolve(from, expandTilde(to)))])].slice(0, 64)
  }
  return reached
}

/** `chdir` is zsh's own word for cd. */
const MOVES_TO = /^(?:cd|chdir|pushd)$/
const DIR_CHANGERS = new Set(["cd", "chdir", "pushd", "popd"])

/** Options of cd and pushd that still take the directory operand as given. */
const PLAIN_CD_OPTIONS = /^-[LPe@]+$/

/**
 * The directory a command moves to: undefined when it does not change
 * directory, null when it does and the place cannot be named (a variable,
 * a relative path, `-`, a bare `cd`, `popd`, `pushd +1`, `cd old new`).
 * A variable the line set to a literal path arrives as that path (vars.ts).
 */
function dirChange(raw: CommandInfo): string | null | undefined {
  const cmd = unwrapCommand(raw)
  let args = cmd.args
  // `builtin cd`, `command cd`
  while (args[0] === "builtin" || args[0] === "command") {
    let i = 1
    while (i < args.length && args[i]!.startsWith("-")) i++
    args = args.slice(i)
  }
  const name = args[0]?.split("/").pop()
  if (!name || !DIR_CHANGERS.has(name)) return undefined
  if (name === "popd") return null

  const operands: string[] = []
  let optionsDone = false
  for (const arg of args.slice(1)) {
    if (!optionsDone && arg === "--") { optionsDone = true; continue }
    if (!optionsDone && PLAIN_CD_OPTIONS.test(arg)) continue
    if (!optionsDone && (arg.startsWith("-") || arg.startsWith("+"))) return null
    operands.push(arg)
  }
  if (operands.length !== 1) return null

  const target = expandTilde(operands[0]!)
  if (!isAbsolute(target) || /[*?\[\]{}$`]/.test(target) || target.split("/").includes("..")) return null
  return target.replace(/(.)\/+$/, "$1")
}

/**
 * True when the whole script is one `cd /dir && …` chain, with nothing but
 * plain assignments (`S=/dir; cd $S && …`) before it: `&&` all the way from a
 * plain `cd` or `pushd`, with nothing negated or backgrounded on the way.
 * Nothing in it runs unless the cd succeeded. The caller has already checked
 * the cd's target.
 */
function leadsWithCd(ast: unknown): boolean {
  const stmts = (ast as Node | null)?.Stmts
  if (!Array.isArray(stmts)) return false
  const chain = andChain(stmts as Node[])
  const at = chain?.findIndex((s) => !isAssignment(s)) ?? -1
  if (!chain || at < 0) return false
  const cmd = chain[at]!.Cmd as Node | undefined
  // `! cd` goes on when the cd failed, and a `$(…)` before the cd or in it runs where the line started.
  if (cmd?.Type !== "CallExpr" || !isPlain(chain[at]!) || substitutions([...stmts.slice(0, -1), ...chain.slice(0, at + 1)]).length > 0) return false
  const first = ((cmd.Args as Node[] | undefined)?.[0]?.Parts as Node[] | undefined)?.[0]
  return first?.Type === "Lit" && MOVES_TO.test(String(first.Value))
}

const isPlain = (stmt: Node): boolean => !stmt.Negated && !stmt.Background && !stmt.Coprocess

/** The commands that run inside these words: each `$(…)` and `<(…)`. */
function substitutions(node: unknown): Node[] {
  if (!node || typeof node !== "object") return []
  const type = (node as Node).Type
  return type === "CmdSubst" || type === "ProcSubst" ? [node as Node] : Object.values(node).flatMap(substitutions)
}

/** The statements of a script that is one `a && b && c`, after plain assignments; null for any other. */
function andChain(stmts: Node[]): Node[] | null {
  const last = stmts.findIndex((stmt) => !isAssignment(stmt))
  if (last < 0 || last !== stmts.length - 1) return null
  let stmt = stmts[last]!
  const chain: Node[] = []
  for (;;) {
    if (!isPlain(stmt)) return null
    const cmd = stmt.Cmd as Node | undefined
    if (cmd?.Type !== "BinaryCmd" || cmd.Op === BINARY.pipe || cmd.Op === BINARY.pipeAll) return [stmt, ...chain]
    if (cmd.Op !== BINARY.and) return null
    chain.unshift(cmd.Y as Node)
    stmt = cmd.X as Node
  }
}

/** True when each command of the script runs only once every one before it has worked. */
export function stopsAtFailure(ast: unknown): boolean {
  const stmts = (ast as Node | null)?.Stmts
  const chain = Array.isArray(stmts) ? andChain(stmts as Node[]) : null
  if (!chain) return false
  // The last may be a pipe (`git push | tail`). What git is piped into, and
  // what runs inside a word, may fail unseen, so it only prints and reads.
  const [first, ...piped] = pipeline(chain.at(-1)!)
  return [...chain.slice(0, -1), first!].every((s) => isPlain(s) && (s.Cmd as Node | undefined)?.Type === "CallExpr") &&
    [...piped, ...substitutions(stmts)].every((node) => extractCommandInfos(node).every((c) => c.path === undefined && PRINTS.has(c.name)))
}

/** Commands that change nothing about where a line stands. */
const PRINTS = new Set(["cat", "echo", "printf", "date", "pwd", "head", "tail", "grep", "wc", "cut", "tr", "sort", "uniq", "basename", "dirname", "mktemp", "tee"])

function pipeline(stmt: Node): Node[] {
  const cmd = stmt.Cmd as Node | undefined
  return cmd?.Type === "BinaryCmd" && cmd.Op !== BINARY.and && cmd.Op !== BINARY.or ? [...pipeline(cmd.X as Node), ...pipeline(cmd.Y as Node)] : [stmt]
}

/** A statement that only sets variables. Not HOME, which `cd ~/x` reads. */
function isAssignment(stmt: Node): boolean {
  const cmd = stmt.Cmd as Node | undefined
  if (cmd?.Type !== "CallExpr" || (cmd.Args as unknown[] | undefined)?.length || stmt.Negated || stmt.Background || stmt.Coprocess) return false
  const assigns = (cmd.Assigns as Array<{ Name?: { Value?: string } }> | undefined) ?? []
  return assigns.length > 0 && assigns.every((a) => a.Name?.Value !== "HOME")
}

/**
 * True when the script may set the variable `name` (TMPDIR, METAMAX_HOME).
 * Any mention of the name other than a plain `$NAME` or `${NAME}` counts
 * (`NAME=x`, `NAME=x rm …`, `export`, `read`, `for … in`, `unset`,
 * `${NAME:=x}`), and so does a script that can write a variable its text
 * does not name (writesUnnamed: `eval`, `declare $V=…`, arithmetic). A false
 * positive costs only a prompt. The script's words are read without their
 * quoting too (spellsOtherwise). `inherited` is the value the script starts
 * with, when the hook knows it: an unquoted `$METAMAX_HOME/scripts/x.sh` then
 * runs a file rather than a command name that could split into `eval`.
 */
function writesVariable(name: string, ast: unknown, text: string, inherited?: string, landingEvals?: ReadonlySet<object>): boolean {
  const reads = new RegExp(`\\$${name}(?!\\w)|\\$\\{${name}\\}`, "g")
  if (spellsOtherwise(name, reads, ast)) return true
  return text.replace(reads, "").includes(name) || writesUnnamed(ast, inherited ? new Map([[name, inherited]]) : undefined, landingEvals)
}

/**
 * True when the script may change IFS for more than one `read`: it names the
 * variable more often than `IFS=… read` commands do, or may write a variable
 * its text does not name.
 */
function changesIfs(ast: unknown, commands: CommandInfo[], text: string, landingEvals?: ReadonlySet<object>): boolean {
  const forRead = commands.filter((c) => c.name === "read" && c.path === undefined).flatMap((c) => c.assigns).filter((a) => a.name === "IFS").length
  return text.split("IFS").length - 1 !== forRead || spellsOtherwise("IFS", /(?!)/g, ast) || scanWriters(ast, undefined, landingEvals).unbounded
}

/**
 * True when a word means something else once its quoting is gone than the
 * script's text shows: it holds the name outside a read (`export TMP"DIR"=x`,
 * `read TMPD\IR`, `env TMPD\IR=x …`), or it renders as if it started with a
 * read of `NAME` while the shell reads a plain `$` there (`'$TMPDIR'/x`,
 * `\$TMPDIR/x`) or another variable (`$TMP"DIR"/x`). The rules that expand
 * `$TMPDIR` and `$METAMAX_HOME` see only the rendered word.
 */
function spellsOtherwise(name: string, reads: RegExp, node: unknown): boolean {
  if (!node || typeof node !== "object") return false
  if (Array.isArray(node)) return node.some((item) => spellsOtherwise(name, reads, item))
  const n = node as Node
  const parts = n.Parts as Node[] | undefined
  if (parts?.length) {
    const word = extractWordValue(n) ?? ""
    if (word.replace(reads, "").includes(name)) return true
    const first = parts[0]!.Type === "DblQuoted" ? (parts[0]!.Parts as Node[] | undefined)?.[0] : parts[0]
    const readsName = first?.Type === "ParamExp" && (first.Param as Node | undefined)?.Value === name
    if (!readsName && word.search(reads) === 0) return true
  }
  return Object.values(n).some((value) => spellsOtherwise(name, reads, value))
}
