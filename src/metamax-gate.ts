/**
 * Refuses a command that writes metamax's permission gate.
 *
 * PUT /api/settings/gate on metamax's node decides whether hall-pass reviews
 * the commands of every thread metamax starts or wakes afterwards
 * ({"gate":"harness"} starts them with HALL_PASS=off). curl and wget are on
 * the safelist, so without this an agent misled by text it read could switch
 * hall-pass off for the threads after it. The setting is the user's, changed
 * in metamax's Settings.
 *
 * Every curl and wget on the line is read: behind a wrapper (any command that
 * is handed the word curl), in a shell's or eval's script, with its variables,
 * arrays and function arguments filled in with each value the line could give
 * them (values.ts). The answer is one of:
 *
 *   write    it writes the gate. Refused in every mode.
 *   unclear  it may: the line holds the address, or a write to metamax whose
 *            path could be it, and a part nobody can read (more values than
 *            MAX_VARIANTS included). A judgment call.
 *   null     anything else: reading the gate, metamax's other routes, and a
 *            metamax on another port (its own tests run scratch copies there).
 *
 * Not read: a program that builds the request in its own code (bun -e,
 * python -c, a script file), the contents of a curl -K or wget -i file, a
 * script piped into a shell (a hard stop of its own), and tools other than
 * curl and wget.
 */

import { extractCommandInfos, extractWordValue, readAst, type CommandInfo } from "./parser.ts"
import { MAX_VARIANTS, possibleValues, substitute, type PossibleValues } from "./values.ts"

export type GateVerdict = "write" | "unclear" | null

export const GATE_REASON = "metamax-gate: writes /api/settings/gate"
export const GATE_MESSAGE =
  "hall-pass refuses this: it changes who reviews the commands of every thread metamax starts from now on, and only the user changes that, in metamax's Settings. " +
  "Do not send it another way; tell the user what you wanted it for. " +
  "(For a scratch metamax on another port, write that port out in the address.)"

const GATE_PATH = "/api/settings/gate"
/** The port metamax's node takes when METAMAX_PORT is not set. */
const DEFAULT_PORT = "6201"
/** The ports Tailscale Serve answers on, by which the node has another name. */
const SERVE_PORTS = new Set(["", "443", "8443", "10000"])
const READ_METHODS = new Set(["GET", "HEAD", "OPTIONS"])

/** Shells: a script is one word (-c), or their input. */
const SHELLS = new Set(["sh", "bash", "zsh", "dash", "ksh", "fish"])
/** Commands that run their words, joined, as a script. */
const SCRIPT_JOINERS = new Set(["eval", "ssh", "su", "watch", "parallel"])
/** Commands that run the words after them, so an unquoted variable there splits into more of them. */
const WORD_RUNNERS = new Set(["env", "xargs", "sudo", "doas", "time", "command", "exec", "builtin", "nohup", "nice", "timeout", "gtimeout", "caffeinate", "stdbuf", "sandbox-exec", "heavy-run.sh"])
/** Commands that only print their words. */
const PRINTERS = new Set(["echo", "printf"])

/** Stands in an address for text nobody can read. */
const ANY = "\x01"
const UNREADABLE = /\x01|\$\(\(\.\.\.\)\)|\$\(\.\.\.\)|<\(\.\.\.\)|\$\{[^}]*\}|\$[A-Za-z_]\w*|\$[\d@*#?!$-]|\{\{[^{}]*\}\}|\{\}/g
/** How many scripts inside scripts are read; one deeper is a part nobody read. */
const MAX_DEPTH = 8
/** Stands in the tree for a word that is there and empty ("-x ''"), which the parser would drop. */
const EMPTY = "\x02"
/** Stands in the tree after every variable: "${B}gate" would render as a variable named Bgate. */
const END = "\x04"
const UNREAD_BEFORE_END = new RegExp(`(?:${UNREADABLE.source})${END}`, "g")

interface Line {
  shfmtBin: string
  /** The hook's own METAMAX_PORT. */
  port?: string
  /** The line says the gate's address somewhere, so a part nobody can read may be it. */
  mentions: boolean
  /** Scripts inside the line that were read already. */
  read: Set<string>
}

/** What the line does to metamax's gate setting. */
export function gateWrite(ast: unknown, command: string, options: { shfmtBin: string; port?: string }): GateVerdict {
  return scan(ast, new Map(), { ...options, mentions: /settings\/+gate/.test(unquoted(command)), read: new Set() }, 0)
}

/** Text without the quoting and percent escapes a word can be broken up with, for a look at what it may name. */
const unquoted = (text: string): string => text.replace(/['"\\]/g, "").replace(/%([2-7][0-9a-f])/gi, (_, hex: string) => String.fromCharCode(parseInt(hex, 16)))

/** The strictest of several answers. */
export function worstVerdict(verdicts: Iterable<GateVerdict>): GateVerdict {
  let result: GateVerdict = null
  for (const verdict of verdicts) {
    if (verdict === "write") return verdict
    result ??= verdict
  }
  return result
}

function scan(tree: unknown, outer: PossibleValues, line: Line, depth: number): GateVerdict {
  const ast = shellWords(tree, depth > 0)
  const commands = extractCommandInfos(ast)
  const values: PossibleValues = new Map(outer)
  for (const [name, list] of possibleValues(ast)) values.set(name, [...new Set([...(outer.get(name) ?? []), ...list])])
  if (!values.has("METAMAX_PORT")) values.set("METAMAX_PORT", [line.port || DEFAULT_PORT])
  const lists = wordLists(ast, commands, values)
  return worstVerdict(commands.flatMap((command) => variants(command, values, lists).map((words) => judge(words, command, values, line, depth))))
}

type Node = Record<string, unknown>

/** The characters used as marks, as they could be typed on the line. */
const MARKS = /[\x01-\x07]/g
/** In a script inside the line, ANY is this check's own: a variable of the outer line nobody could read. */
const MARKS_INSIDE = /[\x02-\x07]/g

/**
 * A copy of the tree with its words as the shell makes them, which the plain
 * text the parser renders cannot say: a brace group outside quotes is as many
 * words as it has choices ({-XPUT,address}), an empty word stays as EMPTY
 * (dropped, it would move every word after it: in `curl -x '' <address>` the
 * address would read as -x's value), and END closes each variable's name.
 * variants() takes both marks out again.
 */
function shellWords(tree: unknown, inside: boolean): unknown {
  const ast = structuredClone(tree)
  walk(ast, (n) => {
    if (typeof n.Value === "string") n.Value = n.Value.replace(inside ? MARKS_INSIDE : MARKS, "")
  })
  walk(ast, (n) => {
    // A word that was split stays on the node, whole: what runs inside it is found there, once.
    const whole: Node[] = []
    const split = (word: Node): Node[] => {
      const words = braceWords(word)
      if (words[0] !== word) whole.push(word)
      return words
    }
    if (n.Type === "CallExpr" && Array.isArray(n.Args)) {
      n.Args = (n.Args as Node[]).flatMap(split).map((word) => (extractWordValue(word) === null ? { Parts: [{ Type: "SglQuoted", Value: EMPTY }] } : word))
    }
    if (n.Type === "WordIter" && Array.isArray(n.Items)) n.Items = (n.Items as Node[]).flatMap(split)
    const elements = n.Array as { Elems?: Array<{ Value?: Node }> } | undefined
    if (elements?.Elems) elements.Elems = elements.Elems.flatMap((e) => (e.Value ? split(e.Value).map((Value) => ({ ...e, Value })) : [e]))
    if (whole.length > 0) n.SplitWords = whole
  })
  walk(ast, (n) => {
    if (!Array.isArray(n.Parts)) return
    n.Parts = (n.Parts as Node[]).flatMap((part) => (part.Type === "ParamExp" ? [part, { Type: "Lit", Value: END }] : [part]))
  })
  return ast
}

/** The words the shell makes of one word's brace groups. Quoted text, escapes and expansions go through whole, so only bare braces and commas count. */
function braceWords(word: Node): Node[] {
  const kept: Node[] = []
  const text = ((word.Parts as Node[] | undefined) ?? []).flatMap((part) =>
    part.Type === "Lit" ? String(part.Value ?? "").split(/(\\[\s\S])/).map((s, i) => (i % 2 ? keep({ ...part, Value: s }) : s)) : [keep(part)]).join("")
  function keep(part: Node): string { return `\x07${kept.push(hollow(part)) - 1}\x07` }
  const words = braces(text, false)
  if (words.length === 1 && words[0] === text) return [word]
  // An empty choice, {,x}, is no word at all.
  return words.filter((w) => w !== "").map((w) => ({
    Parts: w.split(/\x07(\d+)\x07/).flatMap((s, i) => (i % 2 ? [kept[Number(s)]!] : s ? [{ Type: "Lit", Value: s }] : [])),
  }))
}

/** A part that renders the same without the commands inside it, so splitting a word does not multiply them. */
function hollow(part: Node): Node {
  if (part.Type === "DblQuoted") return { ...part, Parts: ((part.Parts as Node[] | undefined) ?? []).map(hollow) }
  if (part.Type === "Lit" || part.Type === "SglQuoted") return part
  return { Type: part.Type, ...(part.Param !== undefined && { Param: part.Param }) }
}

/** The lists a word can stand for: an array's elements ($args), and the arguments a function on the line is called with ($1, $@). */
function wordLists(ast: unknown, commands: CommandInfo[], values: PossibleValues): Map<string, string[][]> {
  const lists = new Map<string, string[][]>()
  const functions = new Set<string>()
  walk(ast, (n) => {
    const name = (n.Name as { Value?: string } | undefined)?.Value
    if (!name) return
    if (n.Type === "FuncDecl") functions.add(name)
    const elements = (n.Array as { Elems?: Array<{ Value?: Record<string, unknown> }> } | undefined)?.Elems
    if (!elements) return
    const words = elements.flatMap((e) => (e.Value ? [extractWordValue(e.Value) ?? ""] : []))
    // args+=(…) may or may not run, so the list without it stays a candidate.
    const before = lists.get(name) ?? []
    lists.set(name, [...before, ...(n.Append && before.length > 0 ? before : [[]]).map((list) => [...list, ...words])].slice(0, MAX_VARIANTS))
  })
  const passed = commands.flatMap((c) => {
    const args = functions.has(c.name) ? c.args.slice(1) : c.name === "set" && c.args.includes("--") ? c.args.slice(c.args.indexOf("--") + 1) : null
    return args ? combine(args.map((a) => substitute(a, values).map((v) => [v]))) : []
  })
  if (passed.length > 0) {
    lists.set("@", passed)
    lists.set("*", passed)
    for (let i = 0; i < 9; i++) {
      const given = passed.flatMap((args) => (args[i] === undefined ? [] : [[args[i]!]]))
      if (given.length > 0) lists.set(String(i + 1), given)
    }
  }
  return lists
}

function walk(node: unknown, visit: (n: Record<string, unknown>) => void): void {
  if (!node || typeof node !== "object") return
  if (!Array.isArray(node)) visit(node as Record<string, unknown>)
  for (const value of Object.values(node)) walk(value, visit)
}

/** Every way to pick one option for each word, at most MAX_VARIANTS, the options that could name the gate or a method first. */
function combine(options: string[][][]): string[][] {
  const tells = (words: string[]) => Number(words.some((w) => /gate|^-|^(?:PUT|POST|PATCH|DELETE)$/i.test(w.replaceAll(END, ""))))
  let results: string[][] = [[]]
  for (const choices of options) {
    if (choices.length === 1) { for (const r of results) r.push(...choices[0]!); continue }
    const ordered = [...choices].sort((a, b) => tells(b) - tells(a))
    results = ordered.flatMap((choice) => results.map((r) => [...r, ...choice])).slice(0, MAX_VARIANTS)
  }
  return results
}

/** The command's words with its variables filled in, each way the line could; the words as written stand for the ways past MAX_VARIANTS. */
function variants(command: CommandInfo, values: PossibleValues, lists: Map<string, string[][]>): string[][] {
  const written = command.path === undefined ? command.args : [command.path, ...command.args.slice(1)]
  const name = commandName(written[0]!)
  const splits = isFetcher(name) || SHELLS.has(name) || SCRIPT_JOINERS.has(name) || WORD_RUNNERS.has(name) || written[0]!.includes("$")
  const options = written.map((word) => fill(word, values, lists).flatMap((words) => {
    // $C and $OPTS unquoted are as many words as their value has.
    const split = splits && words.length === 1 && words[0] !== word && /\s/.test(words[0]!)
    return split ? [words, words[0]!.trim().split(/\s+/)] : [words]
  }))
  const all = combine(options)
  if (options.reduce((ways, o) => ways * o.length, 1) >= MAX_VARIANTS) all.push([...written])
  return all.map((words) => words.map(unmarked))
}

/** A word without its marks. A variable still in front of an END is one nobody can read. */
const unmarked = (word: string): string => word.replace(UNREAD_BEFORE_END, ANY).replaceAll(END, "").replaceAll(EMPTY, "")

/** The words one word can become. */
function fill(word: string, values: PossibleValues, lists: Map<string, string[][]>): string[][] {
  const list = lists.get(word.match(/^\$(\w+|[@*])\x04*$/)?.[1] ?? "")
  if (list) return list.flatMap((words) => combine(words.map((w) => substitute(w, values).map((v) => [v])))).slice(0, MAX_VARIANTS)
  return substitute(word, values).flatMap((value) => {
    let filled = [value]
    for (const token of new Set(value.match(/\$[1-9]/g) ?? [])) {
      const given = lists.get(token.slice(1))
      if (given) filled = filled.flatMap((f) => given.map(([g]) => f.replaceAll(token, () => g!))).slice(0, MAX_VARIANTS)
    }
    return filled.map((f) => [f])
  })
}

/** A command's name as the disk finds it: /usr/bin/CURL is curl on a Mac. */
const commandName = (word: string): string => (/^\w+=/.test(word) ? "" : word.split("/").pop()!.toLowerCase())
const isFetcher = (name: string): boolean => name === "curl" || name === "wget"

function judge(words: string[], command: CommandInfo, values: PossibleValues, line: Line, depth: number): GateVerdict {
  const names = words.map(commandName)
  if (names.length === 0 || PRINTERS.has(names[0]!)) return null
  const verdicts: GateVerdict[] = []

  // Every word that names one, since a wrapper's own option can hold the first.
  names.forEach((name, at) => {
    // xargs adds words from its input, which nobody can read here.
    if (isFetcher(name)) verdicts.push(judgeFetch(name, words.slice(at + 1), names.slice(0, at).includes("xargs"), line))
  })
  if (verdicts.length === 0 && unreadable(words[0]!)) {
    // "$(which curl)" -X PUT …: judged as either.
    verdicts.push(judgeFetch("curl", words.slice(1), false, line), judgeFetch("wget", words.slice(1), false, line))
  }

  const runner = names.findIndex((n) => SHELLS.has(n) || SCRIPT_JOINERS.has(n))
  if (runner >= 0) {
    const rest = words.slice(runner + 1)
    for (const script of [...rest, ...(SCRIPT_JOINERS.has(names[runner]!) ? [rest.join(" ")] : []), unmarked(command.stdin ?? "")]) {
      if (!/curl|wget|[$`\x01]/i.test(unquoted(script)) || !/\s/.test(script) || line.read.has(script)) continue
      line.read.add(script)
      if (depth >= MAX_DEPTH) { verdicts.push("unclear"); continue }
      const ast = parse(script, line.shfmtBin)
      if (ast) verdicts.push(scan(ast, values, line, depth + 1))
    }
  }
  return worstVerdict(verdicts)
}

function parse(script: string, shfmtBin: string): unknown {
  const run = Bun.spawnSync([shfmtBin, "-ln", "bash", "--tojson"], { stdin: Buffer.from(script) })
  if (run.exitCode !== 0) return null
  try { return readAst(run.stdout.toString()) } catch { return null }
}

/** One request a curl or wget line makes. */
interface Request {
  method?: string
  /** What the options make the method when none is named. */
  implied?: "GET" | "PUT" | "POST"
  urls: string[]
  /** The path sent instead of the address's own (curl --request-target). */
  target?: string
  /** The connection goes somewhere other than the address says (curl --connect-to, --proxy). */
  elsewhere?: boolean
  /** Not read in full: a word that could be any option or address, a file of options, an option cut short. Such a request is never known to be harmless. */
  loose?: boolean
}

function judgeFetch(name: string, args: string[], more: boolean, line: Line): GateVerdict {
  return worstVerdict((name === "curl" ? curlRequests(args) : [wgetRequest(args)]).map((request) => {
    const loose = more || request.loose === true
    const method = (request.method ?? request.implied ?? "GET").toUpperCase()
    const reads = READ_METHODS.has(method)
    // A part nobody can read may hold another -X, or --next and a request of its own.
    if (reads && !loose) return null
    const sure = !reads && !unreadable(method)
    const places = request.urls.map((url) => addressOf(url, request, line))
    if (places.includes("gate")) return sure ? "write" : "unclear"
    if (places.includes("maybe") && sure) return "unclear"
    return line.mentions && (loose || places.length === 0 || places.some((p) => p !== "no")) ? "unclear" : null
  }))
}

const unreadable = (word: string): boolean => word.search(UNREADABLE) >= 0
/** A word that is nothing but a value nobody can read could be options, addresses or both. */
const isLoose = (word: string): boolean => unreadable(word) && word.replace(UNREADABLE, "") === ""

/** curl's one-letter options that take a value. */
const CURL_VALUE_LETTERS = "AbcCdDeEFHKmoPQrtTuUwxXyYz"
/** curl's long options that take a value (curl --help all, 8.7), the ones that change the request first. */
const CURL_VALUE_OPTIONS = ("request data json form upload-file url config request-target connect-to header " +
  "abstract-unix-socket alt-svc aws-sigv4 cacert capath cert cert-type ciphers connect-timeout continue-at cookie cookie-jar " +
  "create-file-mode crlfile curves data-ascii data-binary data-raw data-urlencode delegation dns-interface dns-ipv4-addr " +
  "dns-ipv6-addr dns-servers doh-url dump-header ech egd-file engine etag-compare etag-save expect100-timeout form-string " +
  "ftp-account ftp-alternative-to-user ftp-method ftp-port ftp-ssl-ccc-mode happy-eyeballs-timeout-ms haproxy-clientip " +
  "hostpubmd5 hostpubsha256 hsts interface ip-tos ipfs-gateway keepalive-cnt keepalive-time key key-type krb libcurl " +
  "limit-rate local-port login-options mail-auth mail-from mail-rcpt max-filesize max-redirs max-time netrc-file noproxy " +
  "oauth2-bearer output output-dir parallel-max pass pinnedpubkey preproxy proto proto-default proto-redir proxy " +
  "proxy-cacert proxy-capath proxy-cert proxy-cert-type proxy-ciphers proxy-crlfile proxy-header proxy-key proxy-key-type " +
  "proxy-pass proxy-pinnedpubkey proxy-service-name proxy-tls13-ciphers proxy-tlsauthtype proxy-tlspassword proxy-tlsuser " +
  "proxy-user proxy1.0 pubkey quote random-file range rate referer resolve retry retry-delay retry-max-time sasl-authzid " +
  "service-name socks4 socks4a socks5 socks5-gssapi-service socks5-hostname speed-limit speed-time stderr telnet-option " +
  "tftp-blksize time-cond tls-max tls13-ciphers tlsauthtype tlspassword tlsuser trace trace-ascii trace-config unix-socket " +
  "url-query user user-agent variable vlan-priority write-out").split(" ")
/** The long flags without a value that are read, and those a longer option's name starts with, which are not that option cut short. */
const CURL_FLAGS = ["get", "head", "next", "parallel", "crlf", "netrc", "keepalive", "ftp-ssl", "ftp-ssl-ccc", "socks5-gssapi"]

/** wget's one-letter options that take a value. */
const WGET_VALUE_LETTERS = "OoaeiBtTwQPUlARDIX"
const WGET_VALUE_OPTIONS = ("method post-data post-file execute input-file body-data body-file header output-document output-file " +
  "append-output base tries timeout wait quota directory-prefix user-agent level accept reject domains user password referer " +
  "load-cookies save-cookies").split(" ")

/** Both tools take a long option cut short (--req). curl wants a value as the next word; =value is read as well. */
function longOption(arg: string, known: string[]): { name: string; value?: string; exact: boolean } {
  const equals = arg.indexOf("=")
  const written = arg.slice(2, equals < 0 ? undefined : equals).replace(/^expand-/, "")
  const name = known.includes(written) ? written : (written.length > 1 && known.find((k) => k.startsWith(written))) || written
  return { name, exact: name === written, ...(equals >= 0 && { value: arg.slice(equals + 1) }) }
}

/** Walks a command's arguments the way getopt does, telling each option with its value, each flag, each address, and whether an option had to be guessed. */
function readOptions(args: string[], letters: string, valued: string[], flags: string[], on: { option: (name: string, value: string) => void; flag: (name: string) => void; address: (word: string) => void; guessed: () => void }): void {
  for (let i = 1; i <= args.length; i++) {
    const arg = args[i - 1]!
    if (arg.startsWith("--") && arg.length > 2) {
      const { name, value, exact } = longOption(arg, [...valued, ...flags])
      if (!valued.includes(name)) { on.flag(name); continue }
      if (exact || value !== undefined) { on.option(name, value ?? args[i++] ?? ""); continue }
      // --req is --request cut short, or a flag not in these lists: the next
      // word is read as its value and as an address, and the request is loose.
      on.guessed()
      on.address(args[i] ?? "")
      on.option(name, args[i++] ?? "")
    } else if (/^-[^-]/.test(arg)) {
      for (let c = 1; c < arg.length; c++) {
        if (!letters.includes(arg[c]!)) { on.flag(arg[c]!); continue }
        on.option(arg[c]!, arg.slice(c + 1) || (args[i++] ?? ""))
        break
      }
    } else if (arg !== "--" && arg !== "-") on.address(arg)
  }
}

/** curl's requests: --next starts a new one, with options of its own. */
function curlRequests(args: string[]): Request[] {
  let r: Request = { urls: [] }
  const requests = [r]
  let asksToRead = false   // -G and -I win over what -d implies
  readOptions(args, CURL_VALUE_LETTERS, CURL_VALUE_OPTIONS, CURL_FLAGS, {
    option(name, value) {
      if (name === "request" || name === "X") r.method = value.replace(/^=/, "").trim()
      else if (name === "upload-file" || name === "T") r.implied = "PUT"
      else if (/^(?:data(?:-.+)?|json|form(?:-string)?|d|F)$/.test(name)) r.implied ??= asksToRead ? "GET" : "POST"
      else if (name === "url") r.urls.push(value)
      else if (name === "request-target") r.target = value
      else if (/^(?:connect-to|(?:pre)?proxy|proxy1\.0|socks.*|x)$/.test(name) && value !== "") r.elsewhere = true
      else if (name === "config" || name === "K") r.loose = true
    },
    flag(name) {
      // An upload stays one: curl sends -T with -G as a PUT.
      if (["get", "G", "head", "I"].includes(name)) { asksToRead = true; if (r.implied !== "PUT") r.implied = "GET" }
      else if (name === "next" || name === ":") { asksToRead = false; requests.push(r = { urls: [] }) }
    },
    address(word) {
      if (isLoose(word)) r.loose = true
      r.urls.push(word)
    },
    guessed() { r.loose = true },
  })
  return requests
}

function wgetRequest(args: string[]): Request {
  const r: Request = { urls: [] }
  const option = (name: string, value: string): void => {
    if (name === "method") r.method = value
    else if (name === "post-data" || name === "post-file") r.implied = "POST"
    else if (name === "input-file" || name === "i") r.loose = true
    else if (name === "execute" || name === "e") {
      // A wgetrc line: "method = PUT", "post_data = …".
      const [key, ...rest] = value.split("=")
      option(key!.trim().toLowerCase().replaceAll("_", "-"), rest.join("=").trim())
    }
  }
  readOptions(args, WGET_VALUE_LETTERS, WGET_VALUE_OPTIONS, [], {
    option,
    flag() {},
    address(word) {
      if (isLoose(word)) r.loose = true
      r.urls.push(word)
    },
    guessed() { r.loose = true },
  })
  return r
}

/** What an address is: the gate on metamax's node, a path there that could be it, one nobody can read, or something else. */
type Place = "gate" | "maybe" | "unknown" | "no"

/** The worst of what an address's {a,b} and [1-9] stand for. */
function addressOf(url: string, request: Request, line: Line): Place {
  const places = braces(url.replace(UNREADABLE, ANY).replace(/\[\w+-\w+(?::\d+)?\]/g, ANY), true).map((u) => placeOf(u, request, line))
  return (["gate", "maybe", "unknown"] as const).find((p) => places.includes(p)) ?? "no"
}

/** More brace groups than this in one word are not written out. */
const MAX_BRACES = 200

/**
 * A word with its brace groups written out, in the shell's order. The shell
 * takes a group with a comma or a range; curl takes one with a single choice
 * as well (`single`). Past MAX_VARIANTS ways, everything from the first brace
 * on is a part nobody can read.
 */
function braces(word: string, single: boolean): string[] {
  if (word.split("{").length > MAX_BRACES) return [word.replace(/\{[\s\S]*$/, ANY)]
  for (let open = word.indexOf("{"); open >= 0; open = word.indexOf("{", open + 1)) {
    const choices = groupAt(word, open)
    if (!choices || (choices.list.length === 1 && !single && !choices.list[0]!.includes(".."))) continue
    const list = choices.list.length === 1 && choices.list[0]!.includes("..") ? [ANY] : choices.list.flatMap((c) => braces(c, single))
    const rest = braces(word.slice(choices.end + 1), single)
    if (list.length * rest.length > MAX_VARIANTS) return [word.slice(0, open) + ANY]
    return list.flatMap((choice) => rest.map((r) => word.slice(0, open) + choice + r))
  }
  return [word]
}

/** The choices of the brace group that opens at `open`, split at its own commas, and where it closes; null when it never does. */
function groupAt(word: string, open: number): { list: string[]; end: number } | null {
  const list: string[] = []
  let depth = 0
  let from = open + 1
  for (let i = open; i < word.length; i++) {
    const c = word[i]
    if (c === "{") depth++
    else if (c === "," && depth === 1) { list.push(word.slice(from, i)); from = i + 1 }
    else if (c === "}" && --depth === 0) return { list: [...list, word.slice(from, i)], end: i }
  }
  return null
}

function placeOf(url: string, request: Request, line: Line): Place {
  let [, authority, rest] = url.trim().replaceAll("\\", "/").match(/^(?:[a-z][a-z0-9+.-]*:\/+)?([^/?#]*)([\s\S]*)$/i) as unknown as [string, string, string]
  // localhost:6201$P is a whole port, and P is the path.
  const joined = authority.match(/^(.*:\d{4,5})(\x01.*)$/)
  if (joined) [authority, rest] = [joined[1]!, joined[2]! + rest]

  const hostUnread = authority.includes(ANY)
  const port = authority.match(/:(\d*)$/)?.[1]!.replace(/^0+(?=\d)/, "") ?? ""
  const name = authority.replace(/^.*@/, "").replace(/:\d*$/, "")
  // A port that can be read and is not one metamax's node answers on is another server.
  const isNode = request.elsewhere || port === DEFAULT_PORT || (port !== "" && port === line.port) ||
    (SERVE_PORTS.has(port) && (hostUnread || /\.ts\.net\.?$/i.test(name)))
  if (!isNode) return "no"

  const path = plainPath(request.target?.replace(UNREADABLE, ANY).replace(/^[a-z]+:\/+[^/]*/i, "") ?? rest)
  if (path === GATE_PATH) return "gate"
  if (hostUnread) {
    // $API/settings/gate, where API may end in /api. Of $BASE/gate less is known, of $URL nothing.
    if (path === "/settings/gate") return "gate"
    if (path === "/gate") return "maybe"
    if (path === "/") return "unknown"
  }
  return !path.includes(ANY) || !matches(path, GATE_PATH) ? "no" : hostUnread ? "unknown" : "maybe"
}

/** Whether text could be the path, each ANY in it standing for anything. */
function matches(path: string, text: string): boolean {
  const parts = path.split(ANY)
  const first = parts.shift()!
  const last = parts.pop()!
  if (!text.startsWith(first) || !text.endsWith(last) || first.length + last.length > text.length) return false
  let at = first.length
  for (const part of parts) {
    const found = text.indexOf(part, at)
    if (found < 0) return false
    at = found + part.length
  }
  return at <= text.length - last.length
}

/** The path as metamax's router compares it: no query, percent escapes read, . and .. followed. */
function plainPath(rest: string): string {
  let path = rest.replace(/[?#][\s\S]*$/, "")
  try { path = decodeURIComponent(path) } catch { /* as written */ }
  const out: string[] = []
  for (const segment of path.split("/")) {
    if (segment === "..") out.pop()
    else if (segment !== "" && segment !== ".") out.push(segment)
  }
  return (path.startsWith(ANY) ? "" : "/") + out.join("/")
}
