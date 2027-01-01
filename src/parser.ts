/**
 * Walks a shfmt JSON AST and extracts every command invocation.
 *
 * shfmt represents commands as CallExpr nodes where Args[0] is the
 * command name. The recursive walk finds CallExpr nodes inside pipes,
 * chains (&&/||), loops, conditionals, subshells, and command substitutions.
 */

import { resolveRead, type LiteralVars } from "./vars.ts"

/**
 * Operators as shfmt --tojson writes them: the text the shell reads.
 * Until v3.14 it wrote numbers, renumbered between minor versions, so readAst
 * turns those of v3.13.0 into this text: an update of hall-pass reaches a
 * machine before its installer has replaced the older shfmt in bin/.
 */
export const REDIR = {
  out: ">", append: ">>", in: "<", readWrite: "<>", dupIn: "<&", dupOut: ">&", clobber: ">|",
  hdoc: "<<", dashHdoc: "<<-", wordHdoc: "<<<", allOut: "&>", allAppend: "&>>",
} as const

/** Redirects that can create, truncate, or clobber the path they name. */
export const WRITE_OPS: ReadonlySet<unknown> = new Set([
  REDIR.out, REDIR.append, REDIR.readWrite, REDIR.clobber, REDIR.allOut, REDIR.allAppend,
])

/** Parameter expansions (`${X:-v}` and kin) whose word is a value `$X` can produce. */
export const PARAM_OP = { alt: "+", colAlt: ":+", def: "-", colDef: ":-", assign: "=", colAssign: ":=" } as const

export const BINARY = { and: "&&", or: "||", pipe: "|", pipeAll: "|&" } as const

/** The numbers of shfmt v3.13.0 for every operator hall-pass reads. */
const OPERATORS_3_13: Record<number, string> = {
  11: "&&", 12: "||", 13: "|", 14: "|&",
  63: ">", 64: ">>", 65: "<", 66: "<>", 67: "<&", 68: ">&", 69: ">|", 71: "<<", 72: "<<-", 73: "<<<", 74: "&>", 76: "&>>",
  81: "+", 82: ":+", 83: "-", 84: ":-", 87: "=", 88: ":=", 100: "@",
  127: "-v", 133: "-eq", 134: "-ne", 135: "-le", 136: "-ge", 137: "-lt", 138: "-gt",
}

/** The tree in what `shfmt --tojson` printed. Throws when it is not JSON. */
export function readAst(json: string): unknown {
  return JSON.parse(json, (key, value: unknown) => (key === "Op" && typeof value === "number" ? OPERATORS_3_13[value] ?? value : value))
}

export interface CommandInfo {
  /** The command name, e.g., "git", "grep" */
  name: string
  /** All arguments as strings, e.g., ["git", "push", "--force", "origin", "main"] */
  args: string[]
  /**
   * The first word as written, when it names the file by a folder
   * (`./x.sh`, `$METAMAX_HOME/scripts/heavy-run.sh`); `name` and `args[0]`
   * hold only its file name. Absent for a bare name.
   */
  path?: string
  /** Environment variable assignments on this command, e.g., [{ name: "LD_PRELOAD", value: "evil.so" }] */
  assigns: AssignInfo[]
  /**
   * Literal text fed to this command's standard input by a heredoc
   * (`<<EOF`, `<<-EOF`) or a herestring (`<<<"..."`), when there is one.
   *
   * A command can take its real instructions from stdin rather than from
   * argv — `psql db <<EOF ... EOF` is the usual way to send multi-line SQL.
   * Inspectors that read args alone see nothing there and have to assume the
   * worst. Undefined means no heredoc, NOT an empty one.
   *
   * `< file.sql` is deliberately absent: that content lives on disk and
   * would have to be read (and could change before the command runs).
   */
  stdin?: string
  /**
   * Set when a redirect of its own, or of a group it is in, feeds it: "certain"
   * for a heredoc or a file by name, so nothing further out does, "maybe" for
   * one that can lead back out (`<&0`, `< /dev/stdin`, `< "$F"`).
   */
  ownInput?: "certain" | "maybe"
  /**
   * True when this command is the right-hand side of a pipe, so its standard
   * input is whatever the left-hand side produced.
   *
   * Distinguishes `curl https://x/a.py | python3 -`, where the program itself
   * arrives on stdin, from `python3 report.py`, where stdin is only data.
   */
  stdinFromPipe?: boolean
  /**
   * True for metamax's landing eval (metamax-scripts.ts), which the line
   * found it to be: its argument renders as `$(...)`, so the eval rule
   * cannot tell it apart by its words.
   */
  landingEval?: true
  /** True when a download reaches this command: piped in, or run by a substitution in its words or its input. */
  fetched?: true
  /** True for a call of a function the line defines, whose body stands beside it (functions.ts): only its own words are left to judge. */
  expanded?: true
  /** True for a command inside a call's words where the function's body reads them: it ran once, before the body. */
  repeated?: true
  /** True when another command runs this one (`command ls`, `env ls`), which finds a program and never a function. */
  program?: true
  /** The text piped in, when `echo` or `printf` writes it out on the line: what xargs hands on. */
  pipedText?: string
}

export interface RedirectInfo {
  /** The file path being redirected to/from */
  path: string
  /** Whether this is a write (>, >>) or read (<) redirect */
  op: "write" | "read"
  /** Set on a write that opens the file for reading too (`<>`). */
  reads?: true
  /**
   * Set when the word is not a file path: the delimiter of a heredoc, the
   * text of a herestring (`<<<"$X"`), or a file descriptor (`2>&1`, `>&-`).
   */
  kind?: "heredoc" | "fd"
}

export interface AssignInfo {
  /** Variable name */
  name: string
  /** Variable value (may be partial if it contains expansions) */
  value: string
}

/**
 * Extract just command names (simple API for basic safelist checking).
 */
export function extractCommands(node: unknown): string[] {
  return extractCommandInfos(node).map((c) => c.name)
}

/**
 * Extract full command info including arguments. With the line's known
 * variables (vars.ts), each plain read of one renders as its value in the
 * name and arguments, so every rule judges `f=/x; sed -i … $f` as it judges
 * `sed -i … /x`, and `$PSQL …` as the psql it runs.
 */
export function extractCommandInfos(node: unknown, vars?: LiteralVars, landingEvals?: ReadonlySet<object>): CommandInfo[] {
  if (!node || typeof node !== "object") return []

  const n = node as Record<string, unknown>
  const commands: CommandInfo[] = []

  // Stmt with redirects — the heredoc body hangs off the Stmt, while the
  // command it feeds is the sibling .Cmd. Handle the pair here so the text
  // can be attached; walking them independently would lose the association.
  if (Array.isArray(n.Redirs) && n.Cmd) {
    const stdin = extractHeredocText(n.Redirs as Array<Record<string, unknown>>)
    const inner = extractCommandInfos(n.Cmd, vars, landingEvals)
    // Leftmost command owns the redirect: in `psql <<EOF | head`, the
    // heredoc feeds psql, not head.
    if (stdin !== null && inner.length > 0 && !inner[0]!.ownInput) inner[0]!.stdin = stdin
    const readers = sharesInput(n.Cmd) ? inner : inner.slice(0, 1)
    // `python3 - <<< "$(curl …)"` and `bash < <(curl …)` are `curl … | …`.
    if (n.Redirs.some((r: Record<string, unknown>) => READS.has(r.Op) && runsDownload(r))) for (const [i, reader] of readers.entries()) if (i === 0 || reader.ownInput !== "certain") Object.assign(reader, { stdinFromPipe: true, fetched: true })
    const inputs = n.Redirs.filter(isInput)
    if (inputs.length > 0) for (const reader of readers) if (reader.ownInput !== "certain") reader.ownInput = inputs.every(isItsOwn) ? "certain" : "maybe"
    commands.push(...inner)
    // Redirect targets can themselves contain command substitutions.
    for (const redir of n.Redirs) commands.push(...extractCommandInfos(redir, vars, landingEvals))
    return commands
  }

  // Pipe (| and |&) — the right-hand side reads its standard input
  // from the left. Pipes nest left-associatively, so `a | b | c` is
  // BinaryCmd(a|b, c) and each level marks its own right-hand command.
  if (n.Type === "BinaryCmd" && (n.Op === BINARY.pipe || n.Op === BINARY.pipeAll)) {
    const left = extractCommandInfos(n.X, vars, landingEvals)
    const right = extractCommandInfos(n.Y, vars, landingEvals)
    // Every command of a group shares the pipe: `| { true; python3 -; }`.
    const group = /^(?:Subshell|Block)$/.test(String(((n.Y as Record<string, unknown>).Cmd as Record<string, unknown> | undefined)?.Type))
    const download = left.some((c) => isDownload(c.args))
    // In a loop or a branch a later command counts only for a download: most read nothing.
    const readers = group ? right : right.filter((c, i) => i === 0 || (download && c.ownInput !== "certain" && sharesInput((n.Y as Record<string, unknown>).Cmd)))
    // What a pipe inside the group hands on is not this one's text.
    const prints = left.filter((c) => !c.expanded)
    const pipedText = prints.length === 1 ? printedText(prints[0]!) : undefined
    for (const reader of readers) Object.assign(reader, { stdinFromPipe: true }, download && { fetched: true }, pipedText !== undefined && !reader.stdinFromPipe && { pipedText })
    return [...left, ...right]
  }

  // CallExpr = a command invocation
  if (n.Type === "CallExpr" && Array.isArray(n.Args) && n.Args.length > 0) {
    const command = callInfo(n, vars)
    if (command) commands.push({ ...command, ...(landingEvals?.has(n) && { landingEval: true as const }) })
  }

  // Recurse into all child values to find nested commands
  for (const value of Object.values(n)) {
    if (Array.isArray(value)) {
      for (const item of value) {
        commands.push(...extractCommandInfos(item, vars, landingEvals))
      }
    } else if (typeof value === "object" && value !== null) {
      commands.push(...extractCommandInfos(value, vars, landingEvals))
    }
  }

  return commands
}

/** Whether the commands inside share one standard input: `{ …; }`, `( … )`, a loop, a branch. */
const sharesInput = (cmd: unknown): boolean => /^(?:Subshell|Block|(?:If|While|For|Case|Time)Clause)$/.test(String((cmd as Record<string, unknown> | undefined)?.Type))

/** Whether a redirect feeds the command's standard input, and not another descriptor. */
const isInput = (r: Record<string, unknown>): boolean => (READS.has(r.Op) || r.Op === REDIR.dupIn || r.Op === REDIR.readWrite) && (!r.N || (r.N as Record<string, unknown>).Value === "0")

/** Whether an input redirect surely reads something other than the input around it. */
function isItsOwn(r: Record<string, unknown>): boolean {
  if (r.Op !== REDIR.in) return r.Op === REDIR.hdoc || r.Op === REDIR.dashHdoc || r.Op === REDIR.wordHdoc
  const word = r.Word as Record<string, unknown>
  return isFullyLiteral(word) && !/(?:^|\/)(?:dev|proc)\//.test(extractWordValue(word) ?? "/dev/")
}

const READS: ReadonlySet<unknown> = new Set([REDIR.in, REDIR.wordHdoc, REDIR.hdoc, REDIR.dashHdoc])
const WRAPS = /^(?:timeout|nice|nohup|env|command|exec|sudo|time|caffeinate)$/

/** Whether these words run a download, a wrapper in front of it included. */
function isDownload(words: string[]): boolean {
  const names = (WRAPS.test(words[0] ?? "") ? words : words.slice(0, 1)).map((word) => word.split("/").pop()!)
  return names.some((name) => name === "curl" || name === "wget")
}

/** Whether a substitution inside this node downloads something: `$(curl …)`, `<(curl …)`. Its own walk, since callInfo asks for every command. */
function runsDownload(node: unknown): boolean {
  if (!node || typeof node !== "object") return false
  const { Type, Args } = node as { Type?: string; Args?: Array<Record<string, unknown>> }
  if (Type === "CallExpr" && Array.isArray(Args) && isDownload(Args.map((word) => extractWordValue(word) ?? ""))) return true
  return Object.values(node).some(runsDownload)
}

/** What `echo` or `printf` prints, when the line spells it out. */
function printedText({ name, args }: CommandInfo): string | undefined {
  if (name === "echo") return args.slice(1).filter((a) => !/^-[neE]+$/.test(a)).join(" ")
  // Every name find prints starts with a folder it was given.
  if (name === "find") return args.slice(1, args.findIndex((a, i) => i > 0 && /^[-(!]/.test(a)) >>> 0).join("\n")
  if (name === "printf") return args.slice(1).filter((a) => !a.includes("%")).join("\n").replaceAll("\\n", "\n")
  return undefined
}

/** Whether a word has quotes, so the shell passes it on even when it is empty: `grep '' file`. */
const isQuoted = (word: Record<string, unknown>): boolean => Array.isArray(word?.Parts) && word.Parts.some((part) => /^(?:Sgl|Dbl)Quoted$/.test(part.Type))

/** The command a CallExpr node runs; null when its name renders empty. */
function callInfo(n: Record<string, unknown>, vars?: LiteralVars): CommandInfo | null {
  const args = ((n.Args as Array<Record<string, unknown>> | undefined) ?? [])
    .map((w) => extractWordValue(w, vars) ?? (isQuoted(w) ? "" : null))
    .filter((a): a is string => a !== null)
  while (args[0] === "") args.shift()
  if (args.length === 0) return null
  const name = args[0]!.split("/").pop()!
  return { name, args: [name, ...args.slice(1)], ...(args[0] !== name && { path: args[0] }), assigns: extractAssigns(n), ...(runsDownload(n.Args) && { fetched: true as const }), ...(n.Expanded === true && { expanded: true as const }), ...(n.Repeated === true && { repeated: true as const }) }
}

/**
 * Concatenate the literal text every heredoc/herestring in a Stmt's Redirs
 * feeds to standard input. Returns null when there is none.
 *
 * The operator values are REDIR.
 * << and <<- carry their body in .Hdoc; <<< puts its string in .Word.
 * Only FULLY LITERAL bodies are returned. A quoted delimiter (`<<'EOF'`)
 * suppresses expansion and yields one literal — the common case, and the
 * only one that can be read with confidence. An unquoted delimiter expands
 * `$VAR` and `$(cmd)` inside the body, and extractWordValue drops those
 * parts silently; the resulting text would look like the whole story while
 * the shell splices in something else at runtime. Such a body reports null
 * (unreadable), so callers keep whatever they do when there is no heredoc
 * at all. The substituted commands are still walked separately.
 */
function extractHeredocText(redirs: Array<Record<string, unknown>>): string | null {
  const bodies: string[] = []

  // Beside a file, the text is not all the command reads: in
  // `psql <<EOF … EOF < other.sql` bash feeds it the last input, zsh both.
  const FILE_INPUT: unknown[] = [REDIR.in, REDIR.dupIn, REDIR.readWrite]
  if (redirs.some((r) => FILE_INPUT.includes(r.Op) && isInput(r))) return null
  for (const redir of redirs) {
    const op = redir.Op as string | undefined
    // << and <<- carry the body in .Hdoc; <<< puts its string in .Word.
    const source =
      op === REDIR.hdoc || op === REDIR.dashHdoc ? redir.Hdoc :
      op === REDIR.wordHdoc ? redir.Word :
      undefined
    if (!source || typeof source !== "object") continue

    const word = source as Record<string, unknown>
    if (!isFullyLiteral(word)) return null

    const text = op === REDIR.wordHdoc ? extractWordValue(word) : heredocBody(word, redir.Word as Record<string, unknown>)
    if (text) bodies.push(text)
  }

  return bodies.length > 0 ? bodies.join("\n") : null
}

/**
 * True when a Word is made only of literal text — no parameter expansion,
 * command substitution, or arithmetic. Quoted segments count as literal
 * provided their own contents are.
 */
function isFullyLiteral(word: Record<string, unknown>): boolean {
  const parts = word.Parts as Array<Record<string, unknown>> | undefined
  if (!parts) return false

  return parts.every((part) => {
    if (part.Type === "Lit") return true
    if (part.Type === "SglQuoted") return true  // no expansion inside '...'
    if (part.Type === "DblQuoted") return isFullyLiteral(part)
    return false
  })
}

/**
 * Extract all redirect targets from the entire AST.
 * Returns a flat list — every redirect in every statement. A known
 * variable (vars.ts) renders as its value.
 */
export function extractRedirects(node: unknown, vars?: LiteralVars): RedirectInfo[] {
  if (!node || typeof node !== "object") return []

  const n = node as Record<string, unknown>
  const results: RedirectInfo[] = []

  // Check for Redirs array (lives on Stmt nodes)
  if (Array.isArray(n.Redirs)) {
    for (const redir of n.Redirs as Array<Record<string, unknown>>) {
      const word = redir.Word as Record<string, unknown> | undefined
      const path = word ? extractWordValue(word, vars) : null
      if (!path) continue

      // Treat as write: redirect operators that can clobber a file path target
      // (REDIR holds the values). <> is read-write, counted as write because it
      // can truncate or create. >& onto a file descriptor (`2>&1`) names no
      // path; onto anything else it writes that file, as &> does.
      const op = redir.Op as string | undefined
      const isFd = (op === REDIR.dupIn || op === REDIR.dupOut) && /^(\d+-?|-)$/.test(path)
      const isWrite = op !== undefined && (WRITE_OPS.has(op) || (op === REDIR.dupOut && !isFd))
      const info: RedirectInfo = { path, op: isWrite ? "write" : "read" }
      if (op === REDIR.readWrite) info.reads = true
      if (op === REDIR.hdoc || op === REDIR.dashHdoc || op === REDIR.wordHdoc) info.kind = "heredoc"
      else if (isFd) info.kind = "fd"
      results.push(info)
    }
  }

  // Recurse into all child values
  for (const value of Object.values(n)) {
    if (Array.isArray(value)) {
      for (const item of value) {
        results.push(...extractRedirects(item, vars))
      }
    } else if (typeof value === "object" && value !== null) {
      results.push(...extractRedirects(value, vars))
    }
  }

  return results
}

/**
 * Extract the names of commands that are genuine pipe targets — the
 * right-hand side of a `|` or `|&` pipe.
 *
 * The operator values are BINARY.
 * Only | and |& are real pipes. This deliberately does NOT match `&&`/`||`
 * chains (which run sequentially, not piped) or `;`-separated statements
 * (which shfmt represents as separate Stmts, not a BinaryCmd). So
 * `git rebase && bash deploy.sh` is NOT reported as a pipe into bash, while
 * `curl x | bash` is. A known variable (vars.ts) renders as its value, so
 * `SH=/bin/bash; curl x | $SH` is a pipe into bash.
 */
export function extractPipeTargets(node: unknown, vars?: LiteralVars): CommandInfo[] {
  if (!node || typeof node !== "object") return []

  const n = node as Record<string, unknown>
  const results: CommandInfo[] = []

  if (n.Type === "BinaryCmd" && (n.Op === BINARY.pipe || n.Op === BINARY.pipeAll)) {
    results.push(...pipeReaders(n.Y, vars))
  }

  // Recurse into all child values (catches pipes nested in subshells,
  // command substitutions, loops, etc.)
  for (const value of Object.values(n)) {
    if (Array.isArray(value)) {
      for (const item of value) results.push(...extractPipeTargets(item, vars))
    } else if (typeof value === "object" && value !== null) {
      results.push(...extractPipeTargets(value, vars))
    }
  }

  return results
}

/**
 * Name of the first (leftmost) command reachable from a Stmt/Cmd node.
 * Descends through Stmt wrappers and the left side of nested pipes so that
 * `a | b | c` reports both `b` and `c` as pipe targets.
 */
function pipeReaders(node: unknown, vars?: LiteralVars): CommandInfo[] {
  if (!node || typeof node !== "object") return []
  const n = node as Record<string, unknown>
  if (n.Cmd) return pipeReaders(n.Cmd, vars)
  // Every command of a group shares the pipe: `| (cd x; bash)`.
  if ((n.Type === "Subshell" || n.Type === "Block") && Array.isArray(n.Stmts)) return n.Stmts.flatMap((s) => pipeReaders(s, vars))
  if (n.Type === "BinaryCmd" && (n.Op === BINARY.and || n.Op === BINARY.or)) return [...pipeReaders(n.X, vars), ...pipeReaders(n.Y, vars)]
  if (/^(?:If|While|For|Case)Clause$/.test(String(n.Type))) return statementsIn(n).flatMap((s) => pipeReaders(s, vars))
  const first = leftmostCommand(node, vars)
  return first ? [first] : []
}

/** The statements directly inside an if, a loop or a case. */
function statementsIn(node: Record<string, unknown>): unknown[] {
  return Object.values(node).flatMap((value) => {
    if (Array.isArray(value)) return value.flatMap((item: Record<string, unknown>) => (item?.Cmd ? [item] : item && typeof item === "object" ? statementsIn(item) : []))
    return value && typeof value === "object" ? statementsIn(value as Record<string, unknown>) : []
  })
}

/** Every variable the script sets, however: a prefix, a plain assignment, export, declare. */
export function extractAllAssigns(node: unknown, vars?: LiteralVars): AssignInfo[] {
  if (!node || typeof node !== "object") return []
  if (Array.isArray(node)) return node.flatMap((item) => extractAllAssigns(item, vars))
  const n = node as Record<string, unknown>
  const assigns = [n.Assigns, n.Type === "DeclClause" ? n.Args : []].flatMap((list) => (Array.isArray(list) ? (list as Array<Record<string, unknown>>) : []))
  // `\export X=1` and `command export X=1` run the same builtin as a plain command.
  const words = n.Type === "CallExpr" && Array.isArray(n.Args) ? n.Args.map((word) => extractWordValue(word as Record<string, unknown>, vars) ?? "") : []
  const builtin = words.findIndex((word) => !/^(?:command|builtin|-.*)$/.test(word))
  const declared = /^(?:export|declare|typeset|readonly|local)$/.test(words[builtin] ?? "") ? words.slice(builtin + 1).flatMap(readDeclaration) : []
  const own = assigns.flatMap((a) => {
    const name = (a.Name as Record<string, unknown> | undefined)?.Value as string | undefined
    if (!name && a.Value) {
      // `export "X=1"`: a quoted declaration is one word, with no name of its own.
      return readDeclaration(extractWordValue(a.Value as Record<string, unknown>, vars) ?? "")
    }
    if (!name || a.Naked) return []   // `export X` sets nothing
    return [{ name, value: a.Value ? extractWordValue(a.Value as Record<string, unknown>, vars) ?? "" : "" }]
  })
  return [...declared, ...own, ...Object.values(n).flatMap((v) => extractAllAssigns(v, vars))]
}

/** The variable one word of an export or declare sets, if it sets one. */
export function readDeclaration(word: string): AssignInfo[] {
  const set = /^([A-Za-z_]\w*)\+?=([^]*)$/.exec(word)
  return set ? [{ name: set[1]!, value: set[2]! }] : []
}

function leftmostCommand(node: unknown, vars?: LiteralVars): CommandInfo | null {
  if (!node || typeof node !== "object") return null

  const n = node as Record<string, unknown>
  // Stmt wraps the actual command in .Cmd
  if (n.Cmd) return leftmostCommand(n.Cmd, vars)
  // Nested pipe/chain — the immediate target is the left operand
  if (n.Type === "BinaryCmd") return leftmostCommand(n.X, vars)
  // CallExpr — extract the command name (strip any path prefix)
  return n.Type === "CallExpr" ? callInfo(n, vars) : null
}

/**
 * Extract environment variable assignments from a CallExpr node.
 * shfmt puts env var prefixes in CallExpr.Assigns[].
 */
function extractAssigns(node: Record<string, unknown>): AssignInfo[] {
  const assigns = node.Assigns as Array<Record<string, unknown>> | undefined
  if (!assigns) return []

  const results: AssignInfo[] = []
  for (const assign of assigns) {
    const nameNode = assign.Name as Record<string, unknown> | undefined
    const name = nameNode?.Value as string | undefined
    const valueNode = assign.Value as Record<string, unknown> | undefined
    const value = valueNode ? (extractWordValue(valueNode) ?? "") : ""
    if (name) results.push({ name, value })
  }

  return results
}

type Quoting = "none" | "double" | "heredoc"

/** The characters a backslash quotes in each place; elsewhere the backslash stays in the word. */
const ESCAPED: Record<Quoting, RegExp> = {
  none: /\\([\s\S])/g,
  double: /\\([$`"\\\n])/g,
  heredoc: /\\([$`\\\n])/g,
}

/**
 * The text the shell makes of a Lit or SglQuoted part. shfmt gives both as
 * typed, so `ma\in` and `$'m\x61in'` have to lose their quoting here to
 * read as the `main` the command gets.
 */
export function unquote(part: Record<string, unknown>, quoting: Quoting = "none"): string {
  const raw = String(part.Value ?? "")
  if (part.Type === "SglQuoted") return part.Dollar ? ansiC(raw) : raw
  return raw.replace(ESCAPED[quoting], (_m, c: string) => (c === "\n" ? "" : c))
}

const ANSI_C: Record<string, number> = { a: 7, b: 8, e: 27, E: 27, f: 12, n: 10, r: 13, t: 9, v: 11, "\\": 92, "'": 39, '"': 34, "?": 63 }

/** Decode the escapes of `$'…'`; a NUL ends the text, as it does in bash. */
function ansiC(raw: string): string {
  const bytes: number[] = []
  const tokens = /\\(?:x([0-9a-fA-F]{1,2}|\{[0-9a-fA-F]*\}?)|u([0-9a-fA-F]{1,4})|U([0-9a-fA-F]{1,8})|([0-7]{1,3})|c([\s\S])|([abeEfnrtv\\'"?]))|[\s\S]/gu
  for (const m of raw.matchAll(tokens)) {
    const [whole, hex, u4, u8, octal, control, simple] = m
    if (hex) bytes.push(parseInt(hex.replace("{", "") || "0", 16) & 0xff)
    else if (u4 ?? u8) {
      const code = parseInt((u4 ?? u8)!, 16)
      bytes.push(...Buffer.from(code <= 0x10ffff ? String.fromCodePoint(code) : whole))
    } else if (octal) bytes.push(parseInt(octal, 8) & 0xff)
    else if (control) bytes.push(control.toUpperCase().charCodeAt(0) & 0x1f)
    else if (simple) bytes.push(ANSI_C[simple]!)
    else bytes.push(...Buffer.from(whole))
  }
  const end = bytes.indexOf(0)
  return Buffer.from(end < 0 ? bytes : bytes.slice(0, end)).toString("utf8")
}

/** A heredoc's text: as typed when its delimiter is quoted at all, else with the escapes an unquoted body allows. */
function heredocBody(body: Record<string, unknown>, delimiter: Record<string, unknown>): string {
  const quoted = (delimiter.Parts as Array<Record<string, unknown>>).some((p) => p.Type !== "Lit" || String(p.Value).includes("\\"))
  return (body.Parts as Array<Record<string, unknown>>).map((p) => (quoted ? String(p.Value ?? "") : unquote(p, "heredoc"))).join("")
}

/**
 * Extract the string value from a shfmt Word node.
 *
 * Literal parts contribute their text. Expansions contribute a PLACEHOLDER
 * (`$NAME`, `$(...)`, `$((...))`) rather than nothing: a word that renders
 * empty is dropped from the argument list, which shifts every argument after
 * it one slot to the left. `git -C $CL fetch origin` then reads as
 * `git -C fetch origin` — `-C` swallows `fetch` and the subcommand becomes
 * `origin` — and `git -C $D reset --hard` reads as bare `git`, which is safe.
 * Keeping the slot keeps the shape, and `$CL` cannot match a protected path
 * glob or a protected branch name, so a placeholder never makes a command
 * look safer than an unknown value should.
 *
 * With `vars`, a plain read of a variable the line set to a literal path
 * renders as that path instead (resolveRead decides).
 */
export function extractWordValue(word: Record<string, unknown>, vars?: LiteralVars): string | null {
  const parts = word?.Parts as Array<Record<string, unknown>> | undefined
  if (!parts) return null

  let result = ""
  for (const part of parts) result += partText(part, vars)
  return result || null
}

function partText(part: Record<string, unknown>, vars?: LiteralVars): string {
  switch (part.Type) {
    case "Lit":
    case "SglQuoted":
      return unquote(part)
    case "DblQuoted": {
      const inner = part.Parts as Array<Record<string, unknown>> | undefined
      return inner ? inner.map((p) => (p.Type === "Lit" ? unquote(p, "double") : partText(p, vars))).join("") : ""
    }
    case "ParamExp": {
      const value = vars ? resolveRead(part, vars) : null
      if (value !== null) return value
      const name = (part.Param as Record<string, unknown> | undefined)?.Value
      return name !== undefined ? `$${String(name)}` : "${...}"
    }
    case "CmdSubst":
      return "$(...)"
    case "ArithmExp":
      return "$((...))"
    case "ProcSubst":
      return "<(...)"
    default:
      return ""
  }
}

/**
 * Whether a file pattern on the line runs a command: zsh reads the group after
 * a pattern as conditions on each file, and `e` and `+` among them are code
 * (`*(e:'…':)`, `*(+name)`). Letters before one are other conditions.
 */
function globRunsCode(ast: unknown): boolean {
  if (!ast || typeof ast !== "object") return false
  const node = ast as { Type?: string; Pattern?: { Value?: string } }
  if (node.Type === "ExtGlob" && /^(?:#q)?[-^NDGnMT/F.@=p%*rwxAIERWXsStUuGgOoamcLldfkhHY,:\d[\]'"]*?(?:e|\+)/.test(node.Pattern?.Value ?? "")) return true
  return Object.values(ast).some(globRunsCode)
}

/** A command substitution kept as text inside an index. One the shell runs at once reads as `$(...)`, and is judged by itself. */
const HIDDEN_COMMAND = /\[[^\]]*(?:\$\((?!\.\.\.\)|\()|`)/

/**
 * Whether a script runs a command the walk over it may not see: in a file
 * pattern, or in an index arithmetic reads (`x='a[$(cmd)]'; ((x))`).
 */
export function hidesCommand(ast: unknown, script: string, assigns: Array<{ value: string }>): boolean {
  return globRunsCode(ast) || (/\(\(|\blet\b|\[\[/.test(script) && assigns.some(({ value }) => HIDDEN_COMMAND.test(value)))
}
