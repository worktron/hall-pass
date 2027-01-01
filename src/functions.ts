/**
 * A function defined and called on the same line, judged by what it runs.
 *
 *   clerk() { bunx clerk@4.0.0 "$@"; }; clerk apps list
 *
 * No rule knows a command named `clerk`, and the body alone says too little:
 * `curl "$@"` is allowed, `curl -d @~/.ssh/id_rsa …` may not be. So the line
 * is rewritten before any rule reads it: each call becomes the function's body
 * with the call's own words in place of `$1`, `$@`, `$*` and `$#`. Every check
 * (redirects, pipes, variables, paths) then reads what the shell will run.
 *
 * The call itself stays beside its body, marked `Expanded`, so a protected
 * file named in its words still stops the line, as it did before, and a
 * command inside its words is judged even when the body never reads it.
 *
 * In any doubt the call is left as written, and evaluate.ts has no opinion on
 * one: a function that calls itself, is defined twice or anywhere but as a
 * statement of the line itself, a call above the definition, with variables
 * in front of it, fed a file or a heredoc, or in a loop a pipe feeds, words
 * whose number nobody can tell (`f $x *.ts` for a body that reads `$2`), a
 * word that reads a variable only some function sets, a value the shell may
 * split, `${1%.ts}`, a `shift` in a loop, or more calls than MAX_CALLS.
 */

import { BINARY, extractWordValue, REDIR, unquote } from "./parser.ts"
import { expandsToMore, isPlainRead, literalText, literalVariables, resolveRead, scanWriters, type LiteralVars } from "./vars.ts"
import { possibleValues, type PossibleValues } from "./values.ts"
import { homedir } from "os"

type Node = Record<string, unknown>

/** Calls replaced by their body on one line, those inside other functions included. */
export const MAX_CALLS = 50
/** Nodes copied for them: words handed from function to function can double at every step. */
const MAX_NODES = 20_000

/** Functions the shell runs by itself, and words it reads as syntax before it looks for a function. */
const NOT_BY_NAME = /^(?:TRAP[A-Z0-9]+|chpwd|zshexit|command_not_found_handler?|export|declare|local|readonly|typeset|nameref|let)$/

export interface ExpandedLine {
  ast: unknown
  /** Every function the line defines. */
  names: ReadonlySet<string>
  /** A call was replaced, and the line may change what its name runs, or its arguments, in a way the rewriting does not see (`unset -f f`, `argv=(x)`). */
  unsure: boolean
}

/** What a call hands its function, and where the call stands. */
interface Call {
  /** The function's arguments; null on the line itself, whose `$1` nobody can read. */
  args: Node[] | null
  /** The functions this is inside of. */
  inside: string[]
  /** Where on the line the outermost call is. */
  at: number
  /** Variables of the `for x in …` loops around it. */
  loops: ReadonlySet<string>
  /** Variables that the line, or a function this is inside of, sets. */
  set: ReadonlySet<string>
  /** A file or a heredoc feeds it, or a group or loop around it, or a pipe feeds the loop it is in. */
  fed: boolean
}

/** A body that cannot be rewritten for certain. */
class Unclear extends Error {}
const unclear = (): never => { throw new Unclear() }

/** The line with each call of its own functions replaced by what the function runs. */
export function expandFunctions(ast: unknown): ExpandedLine {
  const defined = functionNames(ast)
  const names = new Set(defined)
  const stmts = (ast as Node | null)?.Stmts
  if (defined.length === 0 || !Array.isArray(stmts)) return { ast, names, unsure: false }

  const functions = new Map<string, Node>()
  // With a `shift` of the line's own, nobody can say what moves the arguments.
  for (const stmt of names.has("shift") ? [] : stmts as Node[]) {
    const decl = stmt.Cmd as Node | undefined
    if (decl?.Type !== "FuncDecl" || stmt.Negated || stmt.Background || stmt.Coprocess || list(stmt.Redirs).length > 0) continue
    const name = nameOf(decl)
    const once = defined.filter((other) => other === name).length === 1
    if (once && /^[\w.:-]+$/.test(name) && !NOT_BY_NAME.test(name) && !nodesIn(decl.Body).some((n) => n.Type === "FuncDecl")) functions.set(name, decl)
  }

  const expander = new Expander(functions, literalVariables(ast), possibleValues(ast), ast)
  const isDefinition = (stmt: Node) => (stmt.Cmd as Node | undefined)?.Type === "FuncDecl"
  const onLine: Call = { args: null, inside: [], at: 0, loops: new Set(), fed: false, set: new Set(possibleValues(stmts.filter((stmt) => !isDefinition(stmt))).keys()) }
  const rewritten = (stmts as Node[]).map((stmt) => (isDefinition(stmt) ? stmt : expander.rewrite(stmt, onLine) as Node))

  // A definition goes once its body stands at every call. One that is still
  // called by name, or never, is judged where it is, as before.
  const line = nodesIn(rewritten.filter((stmt) => !isDefinition(stmt)))
  const expanded = new Set(line.filter((n) => n.Expanded).map(calledName))
  const unread = rewritten.filter((stmt) => isDefinition(stmt) && !expanded.has(nameOf(stmt.Cmd as Node)))
  const calledStill = new Set([...line, ...nodesIn(unread)].filter((n) => n.Type === "CallExpr" && !n.Expanded).map(calledName))
  const gone = (name: string) => expanded.has(name) && !calledStill.has(name)
  const result = { ...(ast as Node), Stmts: rewritten.filter((stmt) => !isDefinition(stmt) || !gone(nameOf(stmt.Cmd as Node))) }
  return { ast: result, names, unsure: expanded.size > 0 && (line.some((n) => mayRedefine(n, names)) || writesShellTables(result)) }
}

/** The names of the functions a script defines. */
export const functionNames = (ast: unknown): string[] => nodesIn(ast).filter((n) => n.Type === "FuncDecl").map(nameOf)

class Expander {
  private calls = 0
  private nodes = 0
  /** The variables each function sets. */
  private sets: ReadonlyMap<string, ReadonlySet<string>>
  /** The line may change where the shell splits an unquoted value, and what joins `"$*"`. */
  private separatorMoves: boolean
  /** Text of the words that name a variable some builtin writes, or unsets. */
  private written: string[]

  constructor(
    private functions: ReadonlyMap<string, Node>,
    private known: LiteralVars,
    private values: PossibleValues,
    line: unknown,
  ) {
    const nodes = nodesIn(line)
    this.separatorMoves = nodes.some((n) => nameOf(n) === "IFS" || (Array.isArray(n.Parts) && extractWordValue(n)?.includes("IFS")) || writtenNames(n).includes(null))
    this.written = scanWriters(line).writerText
    this.sets = new Map([...functions].map(([name, decl]) => [name, new Set(possibleValues(decl.Body).keys())]))
  }

  /** A copy of the node for this call. `splits` is false where the shell takes an unquoted value as one word: `x=$1`, `[[ $1 ]]`, `> $1`. */
  rewrite(node: unknown, call: Call, splits = true): unknown {
    if (Array.isArray(node)) return node.map((item) => this.rewrite(item, call, splits))
    if (!node || typeof node !== "object") return node
    if (call.args) this.copies(1)
    const n = node as Node
    if (feeds(n) && !call.fed) return this.rewrite(n, { ...call, fed: true }, splits)
    if (pipesIntoLoop(n)) return { ...n, X: this.rewrite(n.X, call), Y: this.rewrite(n.Y, { ...call, fed: true }) }
    if (n.Type === "FuncDecl") return n
    if (n.Type === "CallExpr") return this.call(n, call)
    if (Array.isArray(n.Parts)) return { ...n, Parts: this.parts(n.Parts as Node[], call, n.Type === "DblQuoted", splits) }

    if (n.Type === "ForClause") {
      const loop = n.Loop as Node
      const name = loop.Type === "WordIter" ? (loop.Name as Node | undefined)?.Value : undefined
      const loops = typeof name === "string" ? new Set([...call.loops, name]) : call.loops
      return { ...n, Loop: this.rewrite(loop, call), Do: this.rewrite(n.Do, { ...call, loops }) }
    }
    // A bare `for x` goes over the arguments.
    if (n.Type === "WordIter") return { ...n, Items: list(n.Items).length === 0 && call.args ? call.args : this.words(list(n.Items), call) }

    const oneWord = n.Type === "TestClause" || n.Type === "CaseClause" || /^(?:Arithm|Let|CStyle)/.test(String(n.Type)) || (n.Type === undefined && n.Name !== undefined)
    return Object.fromEntries(Object.entries(n).map(([key, value]) => {
      if (key === "Elems") return [key, this.elements(list(value), call)]
      const runs = /^(?:Stmts|Cond|Then|Else|Do)$/.test(key)
      return [key, this.rewrite(value, call, runs || (splits && !oneWord && key !== "Redirs"))]
    }))
  }

  private copies(nodes: number): void {
    if ((this.nodes += nodes) > MAX_NODES) unclear()
  }

  /** A command: its words filled in and, when it calls one of the functions, the body it runs. */
  private call(n: Node, call: Call): Node {
    const filled: Node = { ...n, Args: this.words(list(n.Args), call), Assigns: this.rewrite(n.Assigns, call) }
    const words = filled.Args as Node[]
    if (call.args && movesArguments(words)) unclear()
    const name = calledName(filled)
    const decl = this.functions.get(name)
    if (!decl || list(n.Assigns).length > 0) return filled
    const at = call.args ? call.at : offset(n.Pos)
    try {
      if (call.inside.includes(name) || at < offset(decl.End) || ++this.calls > MAX_CALLS || this.borrows(words, call)) unclear()
      // Which command of the body reads how much of a file or a heredoc, nobody can tell.
      if (call.fed) unclear()
      // `f <(git switch main)` runs beside the body, at no time anyone can tell.
      if (nodesIn(words).some((word) => word.Type === "ProcSubst")) unclear()
      const body = this.body(decl.Body as Node, { args: words.slice(1).map(alreadyRun), inside: [...call.inside, name], at, loops: call.loops, fed: false, set: new Set([...call.set, ...this.sets.get(name)!]) })
      // The call comes first, as the shell runs what is inside its words before the body: a branch switch there decides what the body pushes.
      return { Type: "Block", Stmts: [{ Cmd: { ...filled, Expanded: true } }, body] }
    } catch (error) {
      if (error instanceof Unclear) return filled
      throw error
    }
  }

  /** A word reads a variable that only some function sets: inside the body it would read as that value, which is not the one the caller has. */
  private borrows(words: Node[], call: Call): boolean {
    return nodesIn(words).some((n) => n.Type === "ParamExp" && !call.set.has(paramName(n)) && [...this.sets.values()].some((set) => set.has(paramName(n))))
  }

  /** The body, with each `shift` that is a statement of its own taken out and applied to what follows it. */
  private body(stmt: Node, call: Call): Node {
    const cmd = stmt.Cmd as Node
    if (cmd.Type !== "Block" && cmd.Type !== "Subshell") return this.rewrite(stmt, call) as Node
    let now = feeds(stmt) ? { ...call, fed: true } : call
    const stmts: Node[] = []
    for (const inner of list(cmd.Stmts)) {
      const by = shiftedBy(inner)
      if (by === null) { stmts.push(this.rewrite(inner, now) as Node); continue }
      const args = now.args!
      if (by > args.length || !args.slice(0, by).every((word) => this.isOneWord(word, now))) unclear()
      now = { ...now, args: args.slice(by) }
    }
    return { ...stmt, Redirs: this.rewrite(stmt.Redirs, call, false), Cmd: { ...cmd, Stmts: stmts } }
  }

  /** A list of words, `"$@"` in it standing for every argument. */
  private words(words: Node[], call: Call): Node[] {
    return words.flatMap((word) => this.everyArgument(word, call) ?? [this.rewrite(word, call) as Node])
  }

  /** The elements of `(a "$@")`. */
  private elements(elements: Node[], call: Call): Node[] {
    return elements.flatMap((e) => {
      const all = e.Value ? this.everyArgument(e.Value as Node, call) : null
      return all ? all.map((Value) => ({ ...e, Value })) : [this.rewrite(e, call) as Node]
    })
  }

  /** The arguments a word is when it is just `"$@"`, `$@`, `$*` or `"${@:2}"`; null for any other word. */
  private everyArgument(word: Node, call: Call): Node[] | null {
    const [only, more] = list(word.Parts)
    const inner = only?.Type === "DblQuoted" ? list(only.Parts) : [only]
    const read = inner[0]
    if (!call.args || more || inner.length !== 1 || read?.Type !== "ParamExp") return null
    const quoted = only!.Type === "DblQuoted"
    if (paramName(read) !== "@" && (quoted || paramName(read) !== "*")) return null
    const args = this.slice(read, call)
    this.copies(nodesIn(args).length)
    if (quoted) return args
    return args.flatMap((arg) => {
      if (!this.isOneWord(arg, call)) return [arg]
      const Parts = this.unquoted(valueOf(arg))
      return Parts.length > 0 ? [{ ...arg, Parts }] : []
    })
  }

  /** The arguments `$@` or `${@:from:count}` reads. */
  private slice(read: Node, call: Call): Node[] {
    const args = call.args!
    const slice = read.Slice as { Offset?: Node; Length?: Node } | undefined
    if (!isPlainRead({ ...read, Slice: undefined })) unclear()
    if (!slice) return args
    const number = (word: Node | undefined) => { const text = word?.Parts ? literalText(word) : null; return text !== null && /^\d+$/.test(text) ? Number(text) : unclear() }
    const from = number(slice.Offset)
    const to = slice.Length ? from + number(slice.Length) : undefined
    // `${@:0}` starts with the shell's own name.
    if (from < 1 || !args.slice(0, to === undefined ? from - 1 : to - 1).every((word) => this.isOneWord(word, call))) unclear()
    return args.slice(from - 1, to === undefined ? undefined : to - 1)
  }

  private parts(parts: Node[], call: Call, quoted: boolean, splits: boolean): Node[] {
    return parts.flatMap((part, i) => {
      if (part.Type !== "ParamExp" || !call.args || !/^(?:\d+|[@*#]|argv|ARGC)$/.test(paramName(part))) return [this.rewrite(part, call, splits) as Node]
      // What goes in counts too: `f1 "$1$1"` hands on twice what it got.
      const filled = (parts: Node[]) => { this.copies(nodesIn(parts).length); return parts }
      // zsh reads `$1[2]` and `$1:h` as a part of the value, `$10` as the tenth and `$#x` as the length of x.
      const next = parts[i + 1]
      if (part.Short && next?.Type === "Lit" && (paramName(part) === "#" ? /^[\w@*]/ : /^(?:\[|\d|:[A-Za-z&])/).test(String(next.Value))) unclear()
      return filled(this.argument(part, call, quoted, splits))
    })
  }

  /** What `$1`, `${2:-x}`, `$*` or `$#` is for this call, as parts of the word it stands in. */
  private argument(read: Node, call: Call, quoted: boolean, splits: boolean): Node[] {
    const args = call.args!
    const name = paramName(read)
    const placed = (parts: Node[]) => (quoted || !splits ? parts : this.unquoted(parts))
    const certain = (words: Node[]) => { if (!words.every((word) => this.isOneWord(word, call))) unclear() }

    if (name === "#") {
      certain(args)
      return isPlainRead(read) ? [text(String(args.length))] : unclear()
    }
    if (name === "*" || name === "@") {
      // `"x $@"` is as many words as there are arguments; `"$*"` is one.
      if (splits && (name === "@" || !quoted)) unclear()
      const all = this.slice(read, call)
      certain(all)
      if (all.length > 1 && this.separatorMoves) unclear()
      return all.flatMap((word, i) => (i > 0 ? [text(" "), ...valueOf(word)] : valueOf(word)))
    }
    if (!/^[1-9]\d*$/.test(name)) unclear()

    const at = Number(name)
    certain(args.slice(0, at))
    const given = args[at - 1]
    const value = given ? valueOf(given) : []
    if (isPlainRead(read)) return placed(value)

    const applied = read.Exp as { Op?: string; Word?: Node } | undefined
    const op = /^(:?)([-?+])$/.exec(applied?.Op ?? "")
    if (!op || !isPlainRead({ ...read, Exp: undefined })) return unclear()
    const has = op[1] ? isFilled(value) : given !== undefined
    const other = () => {
      const parts = list(applied!.Word?.Parts)
      if (!quoted && splits && parts.some((p) => p.Type === "Lit" && /\s/.test(String(p.Value)))) unclear()
      return this.parts(parts, call, quoted, splits)
    }
    // `${1:-}` is the value either way.
    if (op[2] === "-" && list(applied!.Word?.Parts).length === 0) return placed(value)
    if (has === null) return unclear()
    if (op[2] === "+") return has ? other() : []
    return has ? placed(value) : op[2] === "-" ? other() : []
  }

  /** The same parts where the value stands without quotes. Text with a space is one word in zsh and several in bash. */
  private unquoted(parts: Node[]): Node[] {
    return parts.filter((p) => p.Type !== "SglQuoted" || p.Value !== "").map((p) => {
      if (p.Type !== "SglQuoted") return p
      if (this.separatorMoves || /\s/.test(String(p.Value))) unclear()
      return { Type: "Lit", Value: String(p.Value).replaceAll("\\", "\\\\") }
    })
  }

  /**
   * Whether the shell surely makes exactly one argument of this word, so the
   * ones after it keep their numbers. Only shapes known to be one word pass:
   * bash, zsh and zsh's options each split or expand others in their own way.
   */
  private isOneWord(word: Node, call: Call): boolean {
    const parts = list(word.Parts)
    return parts.length > 0 && parts.every((part, i) => {
      const next = parts[i + 1]
      switch (part.Type) {
        case "SglQuoted":
          return true
        case "DblQuoted":
          return isOneInQuotes(list(part.Parts))
        case "ArithmExp":
          return !this.separatorMoves
        case "Lit": {
          const bare = String(part.Value ?? "").replace(/\\[^\n]/g, "_")
          return PLAIN_TEXT.test(i === 0 ? bare.replace(/^~(?=\/|$)/, "") : bare) && !(i === 0 && bare.startsWith("="))
        }
        case "ParamExp": {
          // zsh reads `$x[@]` and `$x:h` as a part of the value.
          if (!isPlainRead(part) || this.separatorMoves || (next?.Type === "Lit" && /^[[:]/.test(String(next.Value)))) return false
          const known = resolveRead(part, this.known)
          const name = paramName(part)
          const values = known !== null ? [known] : call.loops.has(name) && !this.written.some((text) => text.includes(name)) ? this.values.get(name) : undefined
          return values !== undefined && values.every((v) => v !== "" && PLAIN_TEXT.test(v) && !(i === 0 && v.startsWith("=")))
        }
        default:
          return false
      }
    })
  }
}

/** Text no shell splits, expands or reads as a pattern when it stands without quotes. */
const PLAIN_TEXT = /^[\p{L}\p{N}_@%+=:,./-]*$/u

/** Whether what stands between double quotes is one argument. `"$@"`, `"$x[@]"`, `"$=x"` and `"${(s: :)x}"` are several in zsh. */
function isOneInQuotes(parts: Node[]): boolean {
  return parts.every((part, i) => {
    const next = parts[i + 1]
    switch (part.Type) {
      case "Lit":
        // A `$` that bash leaves as text may start a value in zsh. At the end of a pattern it is text in both.
        return !/\$(?![\s|)/]|$)/.test(String(part.Value ?? "").replace(/\\[\s\S]/g, "_")) && !(next && /(?:^|[^\\])\$$/.test(String(part.Value ?? "")))
      case "CmdSubst": case "ArithmExp":
        return true
      case "ParamExp": {
        const { Exp, Repl, Slice, Length, ...read } = part
        if (paramName(part) === "@" || !isPlainRead(read) || (next?.Type === "Lit" && String(next.Value).startsWith("["))) return false
        return nodesIn([Exp, Repl, Slice]).every((n) => !Array.isArray(n.Parts) || isOneInQuotes(list(n.Parts)))
      }
      case "DblQuoted":
        return isOneInQuotes(list(part.Parts))
      case "SglQuoted":
        return true
      default:
        return false
    }
  })
}

const OUTPUT: ReadonlySet<unknown> = new Set([REDIR.out, REDIR.append, REDIR.dupOut, REDIR.clobber, REDIR.allOut, REDIR.allAppend])
/** Whether a redirect of this statement gives it something to read. */
const feeds = (stmt: Node): boolean => list(stmt.Redirs).some((redirect) => !OUTPUT.has(redirect.Op))
/** `… | while …`: the parser says the loop's first command reads the pipe, and a later one may. */
const pipesIntoLoop = (n: Node): boolean =>
  n.Type === "BinaryCmd" && (n.Op === BINARY.pipe || n.Op === BINARY.pipeAll) && !/^(?:CallExpr|Block|Subshell)$/.test(String(((n.Y as Node).Cmd as Node | undefined)?.Type))

/** A word as the body gets it: the commands inside it have run. */
function alreadyRun<T>(node: T): T {
  if (Array.isArray(node)) return node.map(alreadyRun) as T
  if (!node || typeof node !== "object") return node
  const copy = Object.fromEntries(Object.entries(node).map(([key, value]) => [key, alreadyRun(value)]))
  return ((node as Node).Type === "CallExpr" ? { ...copy, Repeated: true } : copy) as T
}

/** A word's value as parts that read the same inside quotes: its text with the quoting gone, its expansions as they are. */
function valueOf(word: Node): Node[] {
  return list(word.Parts).flatMap((part, i) => {
    if (part.Type === "DblQuoted") return list(part.Parts).map((p) => (p.Type === "Lit" ? text(unquote(p, "double")) : p))
    if (part.Type === "SglQuoted") return [text(unquote(part))]
    if (part.Type !== "Lit") return [part]
    const raw = String(part.Value ?? "")
    return [text(i === 0 && /^~(?:\/|$)/.test(raw) ? homedir() + unquote({ ...part, Value: raw.slice(1) }) : unquote(part))]
  })
}

/** Whether a value has any text; null when only the running line can say. */
function isFilled(value: Node[]): boolean | null {
  if (value.some((p) => p.Type === "ArithmExp" || p.Type === "ProcSubst" || (p.Type === "SglQuoted" && p.Value !== ""))) return true
  return value.every((p) => p.Type === "SglQuoted") ? false : null
}

/** How far a plain `shift` statement moves the arguments; null for any other statement. */
function shiftedBy(stmt: Node): number | null {
  const cmd = stmt.Cmd as Node | undefined
  if (cmd?.Type !== "CallExpr" || stmt.Negated || stmt.Background || stmt.Coprocess || list(stmt.Redirs).length > 0 || list(cmd.Assigns).length > 0) return null
  const words = list(cmd.Args).map((word) => literalText(word))
  if (words[0] !== "shift" || words.length > 2 || !/^\d+$/.test(words[1] ?? "1")) return null
  return Number(words[1] ?? "1")
}

/** A command that changes what `$1` is, where the change cannot be followed. */
function movesArguments(words: Node[]): boolean {
  const [name, ...rest] = pastPrefix(words)
  return name === "shift" || name === "getopts" || (name === "set" && rest.some((word) => word === null || !/^[-+][A-Za-z]+$|^(?:pipefail|errexit|nounset|xtrace)$/.test(word)))
}

/** zsh keeps a call's arguments in `argv`, `1`, `2`…, and its functions, aliases and options in tables: writing one changes what the call runs. */
const SHELL_TABLE = /\b(?:argv|(?:dis_)?functions|(?:dis_)?[gs]?aliases|BASH_ALIASES|options)\b|^\d+(?:\+?=|\[|$)/

/** Whether a line may write one of those, by name or through a name nobody can read. */
function writesShellTables(ast: unknown): boolean {
  const { assigns, doubted } = scanWriters(ast)
  return [...assigns.keys(), ...doubted, ...nodesIn(ast).flatMap(writtenNames)].some((name) => name === null || SHELL_TABLE.test(name))
}

/** The words that name what a builtin writes (`read X`, `printf -v X`, `export "X=1"`), as text; null for one the shell still fills in. */
function writtenNames(n: Node): Array<string | null> {
  const textOf = (word: Node) => (expandsToMore(word) ? null : literalText(word))
  if (n.Type === "DeclClause") {
    const unnamed = list(n.Args).filter((a) => a.Name === undefined && a.Value).map((a) => textOf(a.Value as Node))
    // `declare -n a=argv` names it in the value.
    const pointed = unnamed.some((word) => /^-\w*n/.test(word ?? "")) ? list(n.Args).filter((a) => a.Name && a.Value).map((a) => textOf(a.Value as Node)) : []
    return [...unnamed, ...pointed]
  }
  if (n.Type !== "CallExpr") return []
  const words = list(n.Args)
  const [name] = pastPrefix(words)
  // `set -A name …` fills an array in zsh, and `set -o braceccl` makes two words of `{ab}`.
  if (name === "set") return changesReading(words) ? [null] : []
  // Your own config may list these as safe.
  if (/^(?:setopt|unsetopt|emulate)$/.test(name ?? "")) return [null]
  if (name === "printf") {
    return words.flatMap((word, i) => {
      const text = literalText(word)
      if (text === "-v") return words[i + 1] ? [textOf(words[i + 1]!)] : []
      if (text?.startsWith("-v")) return [text.slice(2)]
      // `printf "$X" …`, where X may be -v, is a format nearly always; `-$X` is an option.
      return i === 1 && text === null && extractWordValue(word)?.startsWith("-") ? [null] : []
    })
  }
  return /^(?:read|mapfile|readarray|getopts|unset|export|declare|typeset|local|readonly)$/.test(name ?? "") ? words.slice(words.findIndex((word) => literalText(word) === name) + 1).map(textOf) : []
}

/** Options of `set` that say when a script stops and what it prints, and leave alone how the shell reads it. */
const PLAIN_OPTIONS = /^[-+][aeuvx]*o?$/
const PLAIN_OPTION_NAMES = /^(?:pipefail|errexit|nounset|xtrace|verbose|allexport)$/

/** A `set` with any option but those. */
function changesReading(words: Node[]): boolean {
  const [, ...rest] = pastPrefix(words)
  for (let i = 0; i < rest.length; i++) {
    const word = rest[i]!
    if (word === null) return true
    if (word === "--" || !/^[-+]/.test(word)) return false   // the line's own arguments
    if (!PLAIN_OPTIONS.test(word) || (word.endsWith("o") && rest[i + 1] !== undefined && !PLAIN_OPTION_NAMES.test(rest[++i] ?? ""))) return true
  }
  return false
}

/** A command that may change which function a name runs. */
function mayRedefine(n: Node, names: ReadonlySet<string>): boolean {
  if (n.Type !== "CallExpr") return false
  const [name, ...rest] = pastPrefix(list(n.Args))
  return name === "eval" || (name === "unset" && rest.some((word) => word === null || /^-\w*f/.test(word) || names.has(word)))
}

/** A command's words as text, past `command` and `builtin`; null for a word the shell still fills in. */
function pastPrefix(words: Node[]): Array<string | null> {
  const texts = words.map((word) => literalText(word))
  const at = texts.findIndex((word) => word === null || !/^(?:command|builtin|-.*)$/.test(word))
  return at < 0 ? [] : texts.slice(at)
}

/** The command's name when it is typed out, else "". */
const calledName = (n: Node): string => { const first = list(n.Args)[0]; return first ? literalText(first) ?? "" : "" }
const nameOf = (n: Node): string => String((n.Name as Node | undefined)?.Value ?? "")
const paramName = (n: Node): string => String((n.Param as Node | undefined)?.Value ?? "")
const offset = (pos: unknown): number => Number((pos as Node | undefined)?.Offset ?? 0)
const text = (value: string): Node => ({ Type: "SglQuoted", Value: value })
const list = (value: unknown): Node[] => (Array.isArray(value) ? value as Node[] : [])

/** Every node of a tree. */
function nodesIn(node: unknown): Node[] {
  if (!node || typeof node !== "object") return []
  const inside = Object.values(node).flatMap(nodesIn)
  return Array.isArray(node) ? inside : [node as Node, ...inside]
}
