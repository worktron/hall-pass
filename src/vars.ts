/**
 * Variables a command line sets to a literal path, read back where the
 * line uses them.
 *
 *   S=/tmp/claude-501/…/scratchpad/mt2; rm -rf $S; mkdir -p $S
 *
 * The parser renders `$S` as a placeholder, so a rule that judges paths
 * (throwawayRm, sed -i, a protected-path check) cannot see that `$S` is a
 * scratch directory, and `$PSQL …` names no command at all. literalVariables
 * finds the variables whose value at every later read is known from the text
 * alone; extractCommandInfos and extractRedirects render them as that value,
 * so every rule judges the line as if the value were typed out.
 *
 * The rule is strict, and any doubt drops the variable:
 *   - set by a bare assignment that is its own top-level statement, or
 *     starts a top-level `&&` chain (`f=x && sed -i … $f`, and
 *     `f=x && g=y && …` while every assignment before it is literal, so it
 *     cannot fail), not `S=x cmd`, not later in a chain, not after `||`, not
 *     inside `if`, a loop, a subshell or a function, not backgrounded, to a
 *     literal absolute path with no whitespace, backslash, tilde or glob
 *     character;
 *   - assigned exactly once anywhere in the script;
 *   - never named by anything else that can write it: `for S in`, `read`,
 *     `printf -v`, `unset`, `export`/`declare`/`local`, `${S:=x}`,
 *     `coproc S`, `exec {S}>file`;
 *   - not a variable the shell maintains itself (`PWD`, `_`, `REPLY`…).
 * And nothing resolves at all when the script can write a variable whose
 * name its text does not show: it runs a string as code (`eval`, `source`,
 * `trap`, a command whose name is an expansion, unless the shell can only
 * run it as a file: `$S/loop.sh`, `./$X`), names a writer's target
 * with an expansion (`read $V`), declares a nameref or integer variable,
 * does any arithmetic (bash evaluates a variable's value as an expression,
 * so `X='S=5'; (( X ))` assigns S), or touches IFS.
 * Only a plain read (`$S`, `${S}`) that comes after the assignment in the
 * text resolves; `${S:-x}` and other expansions keep their placeholder.
 */

import { BINARY, unquote } from "./parser.ts"
import { LANDING_EVAL_WRITES } from "./metamax-scripts.ts"

export interface LiteralVar {
  /** The value the assignment gives the variable. */
  value: string
  /** Offset where the assigning statement ends: a read before it sees the inherited value. */
  after: number
  /** The value comes from the hook's own environment, and the script must never write the variable (writesUnnamed). */
  inherited?: boolean
}

export type LiteralVars = ReadonlyMap<string, LiteralVar>

type Node = Record<string, unknown>

/** Variables the shell sets on its own (cd, read, getopts, every command for `_`). */
const SHELL_MANAGED = new Set([
  "_", "PWD", "OLDPWD", "REPLY", "OPTARG", "OPTIND", "RANDOM", "SRANDOM", "SECONDS",
  "LINENO", "BASHPID", "PPID", "UID", "EUID", "GROUPS", "PIPESTATUS", "FUNCNAME",
  "HISTCMD", "EPOCHSECONDS", "EPOCHREALTIME", "COLUMNS", "LINES", "MAPFILE", "COPROC",
  "IFS", "HOSTNAME", "SHLVL", "DIRSTACK",
])

const isShellManaged = (name: string): boolean => SHELL_MANAGED.has(name) || name.startsWith("BASH")

/** Builtins that run a string or a file as shell code: anything could be assigned. */
const EVALUATORS = new Set(["eval", "source", ".", "trap", "alias", "enable", "fc", "let"])

/** Builtins that write a variable named by an argument (printf only with -v: writesWithV). */
const VARIABLE_WRITERS = new Set(["read", "mapfile", "readarray", "getopts", "unset", "wait"])

/** Builtins that declare, when run as plain commands (`\export S=x`, `command export S=x`); typed bare, shfmt gives a DeclClause. */
const DECLARATIONS = new Set(["export", "declare", "typeset", "local", "readonly"])

/** Arithmetic evaluates variables' values as expressions, which can assign anything. */
const ARITHMETIC_NODES = new Set(["ArithmCmd", "ArithmExp", "LetClause", "CStyleLoop"])

/** `[[ ]]` operators that compare as arithmetic. */
export const ARITHMETIC_TESTS: ReadonlySet<unknown> = new Set(["-eq", "-ne", "-le", "-ge", "-lt", "-gt"])

/** `[[ -v name ]]` */
export const VARIABLE_SET_TEST = "-v"

/** The `@` of `${X@P}`, which runs X as a prompt string: `$(...)` and arithmetic in it too. */
export const TRANSFORM = "@"

/** A variable's name with a subscript, which is arithmetic unless it is a plain number, @ or *; `-va[X]` is printf's. */
const ARITHMETIC_SUBSCRIPT = /^(?:-\w)?[A-Za-z_]\w*\[(?!(?:\d+|@|\*)\])/

/**
 * A declaration's word that makes its values more than text: -n (a value
 * names a variable), -i (arithmetic), -a and -A (a quoted `([X]=1)` is an
 * array), or a subscript anywhere in it, in quotes too.
 */
const DECLARED_CODE = /^[-+]\w*[niaA]|\[(?!(?:\d+|@|\*)\])/

/** ParamExp fields that make it more than a read of the value. */
const EXPANSION_FIELDS = ["Excl", "Length", "Width", "Index", "Slice", "Repl", "Names", "Exp", "NestedParam"]

/** True for `$S` and `${S}`: a read of the value with nothing applied to it. */
export function isPlainRead(part: Node): boolean {
  return part.Type === "ParamExp" && EXPANSION_FIELDS.every((f) => part[f] === undefined || part[f] === false)
}

/** The value a plain read of a known variable expands to here, or null. */
export function resolveRead(part: Node, vars: LiteralVars): string | null {
  if (!isPlainRead(part)) return null
  const name = (part.Param as Node | undefined)?.Value
  const known = typeof name === "string" ? vars.get(name) : undefined
  if (!known) return null
  const offset = (part.Pos as Node | undefined)?.Offset
  return typeof offset === "number" && offset > known.after ? known.value : null
}

/**
 * metamax's landing evals on the line (metamax-scripts.ts), when the hook
 * knows where metamax lives and nothing on the line can change that.
 */
export interface LandingVars {
  /** The landing eval CallExpr nodes (findLandingEvals). */
  evals: ReadonlySet<object>
  /** The folder the eval sets LANDING_SCRIPTS to: `<METAMAX_HOME>/scripts/landing-skills`. */
  folder: string
  /** The hook's own LANDING_SCRIPTS, which a read sees when the eval set nothing. */
  inherited?: string
}

const NO_EVALS: ReadonlySet<object> = new Set()

/**
 * A landing eval writes only its six names (LANDING_EVAL_WRITES), so it
 * leaves the line's other variables readable, and LANDING_SCRIPTS reads as
 * its folder after the first one. That read is trusted only when the hook's
 * own LANDING_SCRIPTS is unset or the same folder: an eval that runs and
 * sets nothing (landing.ts failing to load prints nothing) or never runs (a
 * failed `cd` before it) leaves the inherited value, and an empty one turns
 * `"$LANDING_SCRIPTS/x.sh"` into `/x.sh`, which does not exist.
 */
export function literalVariables(ast: unknown, landing?: LandingVars): Map<string, LiteralVar> {
  const vars = candidates(ast)
  const evals = landing?.evals ?? NO_EVALS
  if (vars.size === 0 && evals.size === 0) return vars

  const scan = scanWriters(ast, vars, evals)
  // With another IFS, the values split elsewhere than they read.
  if (scan.unbounded || scan.assigns.has("IFS")) return new Map()
  for (const name of vars.keys()) if (dropped(scan, name)) vars.delete(name)

  if (landing && scan.landingEnds.length > 0) {
    const { folder, inherited } = landing
    const only = scan.assigns.get("LANDING_SCRIPTS") === undefined && !scan.doubted.has("LANDING_SCRIPTS") &&
      !scan.writerText.some((text) => text.includes("LANDING_SCRIPTS"))
    if (only && (!inherited || inherited === folder) && folder.startsWith("/") && !/[\s\\~*?[]/.test(folder)) {
      vars.set("LANDING_SCRIPTS", { value: folder, after: Math.min(...scan.landingEnds) })
    }
  }
  return vars
}

/** Variables set the way literalVariables needs, before anything that could change them is ruled out. */
function candidates(ast: unknown): Map<string, LiteralVar> {
  const vars = new Map<string, LiteralVar>()
  const stmts = (ast as Node | null)?.Stmts
  if (!Array.isArray(stmts)) return vars

  for (const stmt of (stmts as Node[]).flatMap((s) => leadingAssignments(s).stmts)) {
    const cmd = stmt.Cmd as Node
    const end = (stmt.End as Node | undefined)?.Offset
    if (typeof end !== "number") continue
    for (const assign of (cmd.Assigns as Node[] | undefined) ?? []) {
      const name = (assign.Name as Node | undefined)?.Value
      if (typeof name !== "string" || isShellManaged(name)) continue
      if (assign.Append || assign.Naked || assign.Array || assign.Index || !assign.Value) continue
      const value = literalText(assign.Value as Node)
      // An unquoted read would split on whitespace and glob on * ? [.
      if (value === null || !value.startsWith("/") || /[\s\\~*?[]/.test(value)) continue
      vars.set(name, { value, after: end })
    }
  }
  return vars
}

/**
 * The bare assignments a top-level statement runs before anything else:
 * the statement itself, or the leading elements of an `&&` chain (also
 * when the chain is the left side of `||`, which runs first). A later
 * element runs only after every one before it succeeded, so it counts only
 * when those are all literal assignments, which cannot fail. `whole` says
 * every element of `stmt` was one.
 */
function leadingAssignments(stmt: Node): { stmts: Node[]; whole: boolean } {
  const none = { stmts: [], whole: false }
  if (stmt.Background || stmt.Coprocess || stmt.Negated || (stmt.Redirs as unknown[] | undefined)?.length) return none
  const cmd = stmt.Cmd as Node | undefined
  // `a || b` runs a first, then b only when a failed.
  if (cmd?.Type === "BinaryCmd" && cmd.Op === BINARY.or) return { stmts: leadingAssignments(cmd.X as Node).stmts, whole: false }
  if (cmd?.Type === "BinaryCmd" && cmd.Op === BINARY.and) {
    const left = leadingAssignments(cmd.X as Node)
    if (!left.whole) return { stmts: left.stmts, whole: false }
    const right = leadingAssignments(cmd.Y as Node)
    return { stmts: [...left.stmts, ...right.stmts], whole: right.whole }
  }
  if (cmd?.Type !== "CallExpr" || (cmd.Args as unknown[] | undefined)?.length) return none
  const literal = ((cmd.Assigns as Node[] | undefined) ?? []).every((a) => !a.Value || literalText(a.Value as Node) !== null)
  return { stmts: [stmt], whole: literal }
}

/** True when the scan shows a way the variable can be written other than its one assignment. */
function dropped(scan: WriterScan, name: string, inherited = false): boolean {
  return scan.assigns.get(name) !== (inherited ? undefined : 1) || scan.doubted.has(name) || scan.writerText.some((text) => text.includes(name)) ||
    (scan.landingEnds.length > 0 && LANDING_EVAL_WRITES.has(name))
}

/**
 * True when the script can write a variable its text does not name (the
 * scanWriters question), given variables it inherits from the hook's own
 * environment with a known value. A command word that reads one
 * (`$METAMAX_HOME/scripts/heavy-run.sh`) is then a path, as `$S/loop.sh` is
 * for a literal S, instead of a name that could split into `eval`. A value
 * that would split or glob unquoted is not known, and an inherited variable
 * the script assigns or writes anywhere makes the answer true.
 */
export function writesUnnamed(ast: unknown, inherited: ReadonlyMap<string, string> = new Map(), landingEvals: ReadonlySet<object> = NO_EVALS): boolean {
  const known = candidates(ast)
  for (const [name, value] of inherited) {
    if (known.has(name) || !value.startsWith("/") || /[\s\\~*?[]/.test(value)) continue
    known.set(name, { value, after: -1, inherited: true })
  }
  const scan = scanWriters(ast, known, landingEvals)
  return scan.unbounded || scan.assigns.has("IFS")
}

interface WriterScan {
  /** How many assignments name each variable, anywhere in the script. */
  assigns: Map<string, number>
  /** Variables written some other way (`for S in`) or expanded with an operator. */
  doubted: Set<string>
  /** Literal text in the arguments of a builtin that writes a variable it names. */
  writerText: string[]
  /** The script can write a variable its text does not name. */
  unbounded: boolean
  /** Where each of metamax's landing evals ends (metamax-scripts.ts): writers of LANDING_EVAL_WRITES only. */
  landingEnds: number[]
}

/**
 * `known` are the variables a command word may read and still be judged a
 * path (`$S/loop.sh`); the scan counts on each one it uses, and is unbounded
 * when that variable turns out not to be known after all. A landing eval
 * (one of `landingEvals`) writes only LANDING_EVAL_WRITES, provided the
 * script never writes the METAMAX_HOME it reads.
 */
export function scanWriters(ast: unknown, known: LiteralVars = candidates(ast), landingEvals: ReadonlySet<object> = NO_EVALS): WriterScan {
  const scan: WriterScan = { assigns: new Map(), doubted: new Set(), writerText: [], unbounded: false, landingEnds: [] }
  const reliedOn = new Set<string>()
  const isPath = (word: Node) => pathWord(word, known, reliedOn)
  // `a=(); declare a="$V"`: a declaration may give an array a value that is code.
  const arrays = new Set<string>()
  const givenExpanded = new Set<string>()

  const countAssign = (assign: Node) => {
    const name = (assign.Name as Node | undefined)?.Value
    if (typeof name !== "string") return
    scan.assigns.set(name, (scan.assigns.get(name) ?? 0) + 1)
    if (assign.Array || assign.Index) arrays.add(name)
  }

  /**
   * A writer's arguments: their text names what it writes, and an expansion
   * could name anything, a brace or glob too (`read METAMAX_{HOME,}` writes
   * METAMAX_HOME).
   */
  const writerArgs = (words: Node[]) => {
    for (const word of words) {
      const text = literalText(word)
      if (text === null || NAME_EXPANSION.test(unquotedText(word)) || ARITHMETIC_SUBSCRIPT.test(text)) scan.unbounded = true
      else scan.writerText.push(text)
    }
  }

  /** A name a `-v` test looks up: its subscript is evaluated. */
  const testsName = (word: Node | undefined) => {
    const text = word ? literalText(word) : ""
    if (text === null || ARITHMETIC_SUBSCRIPT.test(text)) scan.unbounded = true
  }

  const walk = (node: unknown): void => {
    if (Array.isArray(node)) {
      for (const item of node) walk(item)
      return
    }
    if (!node || typeof node !== "object") return
    const n = node as Node
    if (ARITHMETIC_NODES.has(n.Type as string)) scan.unbounded = true
    // `${a[X]}`, `a[X]=1`, `a=([X]=1)`
    const index = n.Index as Node | undefined
    const indexText = index ? literalText(index) : ""
    if (indexText === null || (indexText !== "" && !/^(\d+|@|\*)$/.test(indexText))) scan.unbounded = true

    switch (n.Type) {
      case "CallExpr": {
        if (landingEvals.has(n)) {
          scan.landingEnds.push(Number((n.End as Node | undefined)?.Offset ?? Number.MAX_SAFE_INTEGER))
          break
        }
        for (const assign of (n.Assigns as Node[] | undefined) ?? []) countAssign(assign)
        const name = commandName(n, isPath)
        const args = ((n.Args as Node[] | undefined) ?? []).slice(1)
        if (name === null || EVALUATORS.has(name)) scan.unbounded = true
        else if (VARIABLE_WRITERS.has(name) || (name === "printf" && writesWithV(n))) writerArgs(args)
        else if (name === "test" || name === "[") args.forEach((arg, i) => { if (literalText(arg) === "-v") testsName(args[i + 1]) })
        else if (DECLARATIONS.has(name)) {
          // As for a DeclClause below.
          if (args.some((arg) => DECLARED_CODE.test(literalText(arg) ?? ""))) scan.unbounded = true
          writerArgs(args)
        }
        break
      }
      case "DeclClause":
        // export, declare, local, typeset, readonly
        for (const arg of (n.Args as Node[] | undefined) ?? []) {
          countAssign(arg)
          if (arg.Name) {
            // `declare -n r=S` names S in the value. An expanded value only
            // names a variable under -n, which makes the scan unbounded below.
            const value = arg.Value as Node | undefined
            const text = value ? literalText(value) : null
            if (text !== null) scan.writerText.push(text)
            // A quoted `([X]=1)` is an array when the variable already is one, as
            // some of the shell's own are (DIRSTACK).
            if (value && text === null) givenExpanded.add(String((arg.Name as Node).Value))
            else if (text?.startsWith("(")) scan.unbounded = true
            continue
          }
          const word = arg.Value as Node | undefined
          const text = word ? literalText(word) : null
          // `declare $V`, `export S{,}=x` (a brace or glob names more than its text)
          if (text === null || NAME_EXPANSION.test(unquotedText(word!)) || DECLARED_CODE.test(text)) scan.unbounded = true
          else scan.writerText.push(text)
        }
        break
      case "TestClause":
      case "BinaryTest":
        if (ARITHMETIC_TESTS.has(n.Op)) scan.unbounded = true
        break
      case "CoprocClause": {
        // coproc NAME makes NAME an array of file descriptors.
        const word = n.Name as Node | undefined
        const name = word ? literalText(word) : ""
        arrays.add(name || "COPROC")
        if (name === null) scan.unbounded = true
        else if (name) scan.doubted.add(name)
        break
      }
      case "WordIter": {
        const name = (n.Name as Node | undefined)?.Value
        if (typeof name === "string") scan.doubted.add(name)
        break
      }
      case "ParamExp": {
        const name = (n.Param as Node | undefined)?.Value
        if (typeof name === "string" && !isPlainRead(n)) scan.doubted.add(name)
        // `${a[0]:=1}` makes a an array.
        if (typeof name === "string" && index) arrays.add(name)
        // `${!P}` reads the name in P, its subscript too.
        const applied = n.Exp as Node | undefined
        const asPrompt = applied?.Op === TRANSFORM && literalText(applied.Word as Node) === "P"
        if (n.Slice !== undefined || asPrompt || (n.Excl && !n.Names && indexText === "")) scan.unbounded = true
        break
      }
      case "UnaryTest":
        if (n.Op === VARIABLE_SET_TEST) testsName(n.X as Node | undefined)
        break
    }

    // A redirect `{S}>file` stores the file descriptor it opens in S.
    const fd = (n.N as Node | undefined)?.Value
    if (typeof fd === "string" && fd.startsWith("{")) scan.doubted.add(fd.slice(1, -1))
    // `{q[X]}>file` does too, and evaluates X; before v3.14 shfmt read the braces as an argument.
    if (typeof fd === "string" && fd.includes("[")) scan.unbounded = true
    if (n.Type === "CallExpr" && ((n.Args as Node[] | undefined) ?? []).some((arg) => /^\{\w+\[.*\]\}$/.test(unquotedText(arg)))) scan.unbounded = true

    for (const value of Object.values(n)) {
      if (value && typeof value === "object") walk(value)
    }
  }

  walk(ast)
  // Nothing makes a variable an array without naming it in one of these.
  const mayBeArray = (name: string) => arrays.has(name) || isShellManaged(name) || scan.writerText.some((text) => text.includes(name))
  if ([...givenExpanded].some(mayBeArray)) scan.unbounded = true
  if (scan.writerText.some((text) => text.includes("IFS"))) scan.unbounded = true
  for (const name of reliedOn) if (dropped(scan, name, known.get(name)?.inherited)) scan.unbounded = true
  if (scan.landingEnds.length > 0 && dropped(scan, "METAMAX_HOME", true)) scan.unbounded = true
  return scan
}

/**
 * The builtin a CallExpr runs, looking through `command` and `builtin`.
 * Null when the name is itself an expansion (`$X …` could be `eval`), or
 * literal text the shell expands into other words (`{eval,S=/}` runs
 * `eval S=/`; `ev?l` can match a file named eval).
 * A word the shell runs as a file (isPath) is "/": no builtin has that name.
 * A bare assignment has no name, and runs nothing: "".
 */
function commandName(call: Node, isPath: (word: Node) => boolean): string | null {
  const words = (call.Args as Node[] | undefined) ?? []
  let i = 0
  while (i < words.length) {
    const text = literalText(words[i]!)
    if (text === null) return isPath(words[i]!) ? "/" : null
    if (NAME_EXPANSION.test(unquotedText(words[i]!))) return null
    if (text !== "command" && text !== "builtin") return text
    i++
    while (i < words.length && literalText(words[i]!)?.startsWith("-")) i++
  }
  return ""
}

/**
 * True when the shell runs a command word as a file: a `/` reaches its first
 * field before anything that could split the word in two. Bash looks up
 * builtins, functions and `eval` only for a name with no slash, and a file
 * runs in a child process, which cannot write this shell's variables.
 * `$S/loop.sh` counts when S is a known variable read after its assignment
 * (its value is an absolute path with no whitespace or glob), and so do
 * `./$X`, `"$X"/x` and `~/bin/x`. `$X/foo` does not: X='eval S=/ #' splits it
 * into `eval` and `S=/`. Nor does a `/` inside a brace (`{eval,/}`).
 * Each known variable the answer used goes into `used`.
 */
function pathWord(word: Node, known: LiteralVars, used: Set<string>): boolean {
  for (const part of (word.Parts as Node[] | undefined) ?? []) {
    switch (part.Type) {
      case "Lit": {
        const text = String(part.Value ?? "")
        const slash = text.indexOf("/")
        if ((slash < 0 ? text : text.slice(0, slash)).includes("{")) return false
        if (slash >= 0) return true
        break
      }
      case "SglQuoted":
        if (String(part.Value ?? "").includes("/")) return true
        break
      case "DblQuoted":
        // Nothing inside double quotes splits, so any `/` in them is in the first field.
        for (const inner of (part.Parts as Node[] | undefined) ?? []) {
          if (inner.Type === "Lit" && String(inner.Value ?? "").includes("/")) return true
          if (knownPath(inner, known, used)) return true
        }
        break
      case "ParamExp":
        return knownPath(part, known, used)
      default:
        return false
    }
  }
  return false
}

/** A read of a known variable, whose value always starts with `/`. */
function knownPath(part: Node, known: LiteralVars, used: Set<string>): boolean {
  if (resolveRead(part, known) === null) return false
  used.add(String((part.Param as Node).Value))
  return true
}

/** `printf -v NAME` or `printf -vNAME`: printf stores its output in a variable. */
function writesWithV(call: Node): boolean {
  return ((call.Args as Node[] | undefined) ?? []).some((w) => literalText(w)?.startsWith("-v") ?? true)
}

/** Brace expansion (`{a,b}`, `{1..3}`) and globs (`*`, `?`, `[...]`) in a word's unquoted text. */
const NAME_EXPANSION = /[*?]|\[.*\]|\{.*(,|\.\.).*\}/

/** A word's unquoted literal text, with each quoted part reduced to one inert character. */
function unquotedText(word: Node): string {
  return ((word.Parts as Node[] | undefined) ?? []).map((p) => (p.Type === "Lit" ? String(p.Value ?? "") : "_")).join("")
}

/** Whether the shell may make several words, or other ones, of this word's own text: a brace list, a wildcard. */
export const expandsToMore = (word: Node): boolean => NAME_EXPANSION.test(unquotedText(word))

/** The text of a Word made only of literal parts, or null if the shell would expand any of it. */
export function literalText(word: Node, quoting: "none" | "double" = "none"): string | null {
  const parts = word.Parts as Node[] | undefined
  if (!parts) return null
  let text = ""
  for (const part of parts) {
    if (part.Type === "Lit" || part.Type === "SglQuoted") text += unquote(part, quoting)
    else if (part.Type === "DblQuoted") {
      const inner = part.Parts ? literalText(part, "double") : ""
      if (inner === null) return null
      text += inner
    } else return null
  }
  return text
}
