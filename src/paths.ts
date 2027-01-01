/**
 * File path protection for hall-pass.
 *
 * Checks file paths against configured protection rules using
 * Bun.Glob for pattern matching.
 */

import type { HallPassConfig } from "./config.ts"
import { expandTilde, SOURCE_CODE_EXTENSIONS } from "./config.ts"
import { gitStanding, gitTracksFile, isInsideScratchDir, isScratchDir, realPath } from "./repo.ts"
import { basename, dirname, extname, isAbsolute, join, resolve } from "path"
import { existsSync, lstatSync, readdirSync } from "fs"
import { homedir, userInfo } from "os"
import { landingsIn, rootScope, type Scope } from "./places.ts"
import type { CommandInfo } from "./parser.ts"

export interface PathDecision {
  allowed: boolean
  reason: string
  /**
   * Set (with allowed true) when an argument holds a value the line does not
   * pin down, so no rule can say whether it is protected. Only reported when
   * the caller asks for it (checkCommandPaths' `strict`).
   */
  unknown?: string
}

/** Commands that only read files. */
const READ_COMMANDS = new Set([
  "cat", "head", "tail", "less", "more", "file", "stat", "wc", "strings",
  "diff", "md5sum", "sha256sum", "sha1sum", "xxd", "od", "nl",
])

/** Commands that delete files. */
const DELETE_COMMANDS = new Set(["rm", "rmdir", "unlink"])

/**
 * Commands whose positional arguments are file paths.
 * Only these commands get path protection checking.
 *
 * docker, git, curl, npm etc. are NOT here — their args aren't file paths.
 * This prevents false positives like `docker compose --env-file .env.local`.
 */
const PATH_AWARE_COMMANDS = new Set([
  // Read
  "cat", "head", "tail", "less", "more", "file", "stat", "wc", "strings",
  "diff", "md5sum", "sha256sum", "sha1sum", "xxd", "od", "nl",
  // Write
  "cp", "mv", "mkdir", "touch", "tee", "ln", "install",
  // Delete
  "rm", "rmdir", "unlink",
  // Permissions
  "chmod", "chown", "chgrp",
])

export function isPathAwareCommand(name: string): boolean {
  return PATH_AWARE_COMMANDS.has(name)
}

/** Check if a string looks like a file path. */
function looksLikePath(arg: string): boolean {
  return arg.includes("/") || arg.startsWith(".") || arg.startsWith("~")
}

/** Match a resolved path against a glob pattern. */
function matchesPattern(filePath: string, pattern: string): boolean {
  // Resolve the path for consistent matching
  // macOS finds a file in any case, so `~/.SSH/ID_RSA` is the same file.
  const resolved = resolve(expandTilde(filePath)).toLowerCase()
  const expandedPattern = expandTilde(pattern).toLowerCase()
  if (new Bun.Glob(expandedPattern).match(resolved)) return true
  // The folder a `dir/**` pattern protects holds everything it protects.
  return expandedPattern.endsWith("/**") && !expandedPattern.startsWith("**") && resolved === expandedPattern.slice(0, -3)
}

/** Files protected for their name alone. In a temp folder a wildcard such as `*.log` meets one by chance (`secret-asker.log`). */
const NAMED_SECRET = /^(?:secret|credentials)/i

/** Words and files looked at for one word of a command. */
const MAX_MATCHES = 256

/** Names times folders looked up for one tar, about half a second's work. */
const MAX_LOOKUPS = 10_000

/** `{a..e}` written out as `{a,b,c,d,e}`, and `{h..h}` as `h`. A step only leaves some out. */
function writtenOut(word: string): string {
  return word.replace(/\{([a-zA-Z0-9])\.\.([a-zA-Z0-9])(?:\.\.-?\d+)?\}/g, (_, from: string, to: string) => {
    const [low, high] = [from.charCodeAt(0), to.charCodeAt(0)].sort((a, b) => a - b) as [number, number]
    const letters = Array.from({ length: high - low + 1 }, (_, i) => String.fromCharCode(low + i))
    return letters.length === 1 ? letters[0]! : `{${letters.join(",")}}`
  })
}

/** The words a brace list stands for; the word itself when it has none. */
export function braces(word: string): string[] {
  let words = [writtenOut(word)]
  for (let round = 0; round < 6 && words.length < MAX_MATCHES; round++) {
    const next = words.flatMap((w) => {
      const m = w.match(/^([^]*?)\{([^{}]*,[^{}]*)\}([^]*)$/)
      return m ? m[2]!.split(",").map((part) => m[1]! + part + m[3]!) : [w]
    })
    if (next.length === words.length) return next
    words = next
  }
  return words
}

/** The files a path with wildcards matches now, folder by folder as the shell does it. */
function wildcards(path: string): string[] {
  if (!/[*?[]/.test(path)) return [path]
  let found = ["/"]
  for (const segment of path.split("/").filter(Boolean)) {
    if (!/[*?[]/.test(segment)) { found = found.map((f) => join(f, segment)); continue }
    const glob = new Bun.Glob(segment.toLowerCase())
    found = found.flatMap((f) => {
      try { return readdirSync(f).filter((e) => (segment.startsWith(".") || !e.startsWith(".")) && glob.match(e.toLowerCase())).slice(0, 2000).map((e) => join(f, e)) } catch { return [] }
    }).slice(0, 4000)
  }
  return found
}

/** Every file a word could name, from every folder the line could stand in. */
export function filesNamed(word: string, scope?: Pick<Scope, "places" | "perhaps">): string[] {
  return braces(word).flatMap((w) => {
    const own = `~${userInfo().username}`
    const path = expandTilde(w === own || w.startsWith(own + "/") ? "~" + w.slice(own.length) : w)
    const from = isAbsolute(path) ? [path] : (scope?.places ?? scope?.perhaps)?.map((place) => resolve(place, path)) ?? [resolve(path)]
    return from.flatMap(wildcards).flatMap((f) => [f, realPath(f)])
  })
}

/** One file named in full, and the file a link there leads to. */
export function checkWithLinks(file: string, operation: Operation, config: HallPassConfig): PathDecision {
  const scope = rootScope()
  const own = checkFilePath(file, operation, config, scope)
  return own.allowed ? checkFilePath(realPath(resolve(expandTilde(file))), operation, config, scope) : own
}

/** Whether a line may do this to every file a word could name, from every folder it could stand in. */
export function checkNamedFiles(word: string, operation: Operation, config: HallPassConfig, scope?: Scope): PathDecision {
  const files = word.includes("$") ? [word] : [word, ...filesNamed(word, scope)]
  return files.map((file) => checkFilePath(file, operation, config, scope)).find((d) => !d.allowed) ?? { allowed: true, reason: "" }
}

/** What a word names besides itself: an option's value, `@file`, `name=@file`, a mount's host side. */
function pathsIn(word: string): string[] {
  const value = word.match(/^-{0,2}[\w.-]+=([^]+)$/)?.[1] ?? word.match(/^-[A-Za-z]+([~/.@][^]*)$/)?.[1]
  const bare = [word, ...(value ? [value] : [])].map((w) => w.replace(/^@/, ""))
  return [...new Set(bare.flatMap((w) => (/^[~/.][^:]*:/.test(w) ? [w, w.split(":")[0]!] : [w])))].filter((w) => !w.startsWith("-"))
}

/** Commands whose words are text, names, or a key they use without showing it; or whose inner command is judged by itself. */
const NO_FILE_WORDS = new Set([
  "echo", "printf", "test", "[", "export", "cd", "pushd", "which", "type", "ls", "basename", "dirname", "realpath", "readlink", "true", ":",
  "ssh", "ssh-add", "ssh-keygen", "sftp", "op", "read", "kill", "pgrep", "pkill",
  "xargs", "env", "command", "exec", "eval", "sh", "bash", "zsh", "apply_patch",
])

/** Commands whose first operand is a pattern or a program, unless an option already gave it. */
const SCRIPT_FIRST = new Set(["grep", "egrep", "fgrep", "rg", "sed", "awk", "gawk", "jq", "perl", "mdfind"])
const SCRIPT_OPTION = /^(?:-[a-zA-Z]*[ef]|--(?:regexp|file|expression|from-file)(?:=.*)?|--files)$/

/** Options whose value is text or a pattern, never a file to open. */
const TEXT_OPTION = /^(?:-g|--glob|--iglob|--exclude|--exclude-dir|--include|-name|-iname|-path|-m|--message|-e|--regexp|--arg|-H|--header)$/

/** Options whose value is a file the command writes. */
const OUTPUT_OPTION = /^(?:-o|-O|--output|--out|--output-document|-fprintf?0?|-fls|--tee|--log-file)$/
const OUTPUT_WORD = /^--(?:output|output-document|out|tee|log-file)=/

/** The places in `args` a pattern or program sits, for the commands that take one first. */
function scriptWord(name: string, args: string[]): number {
  if (!SCRIPT_FIRST.has(name) || args.some((a) => SCRIPT_OPTION.test(a))) return -1
  // `grep -m 5 pattern`: a number after an option is its value.
  return args.findIndex((a, i) => i > 0 && !a.startsWith("-") && !(/^\d+$/.test(a) && args[i - 1]!.startsWith("-") && i < args.length - 1))
}

/**
 * Where the last operand sits, never the first one. A word after an option may
 * be that option's value (`a b --exclude x`), so the one before it counts too.
 */
function lastOperands(args: string[]): number[] {
  const words = args.flatMap((a, i) => (i > 0 && !a.startsWith("-") ? [i] : [])).slice(1)
  const from = words.findLastIndex((i) => !args[i - 1]!.startsWith("-"))
  return words.slice(Math.max(from, 0))
}

/** Options of `git merge-file` that take no value and do not say where the result goes, and those whose value is the next word. */
const MERGE_FILE_PLAIN = /^(?:-q+|-L.+|--(?:quiet|ours|theirs|union|diff3|zdiff3|object-id)|--(?:marker-size|diff-algorithm)=.*)$/
const MERGE_FILE_VALUE = /^(?:-L|--marker-size|--diff-algorithm)$/

/**
 * `git merge-file` read as git reads it: the places of its files, and of the
 * one it writes, which is the first unless -p or --stdout has it print. Null
 * when the reading is not sure: an option not spelled as here, one of git's
 * own before it (`-C` moves where its files are), or a word the shell may turn
 * into others. Null too for any other command.
 */
export function readMergeFile(args: string[]): { files: number[]; writes: number[] } | null {
  if (args[0] !== "git" || args[1] !== "merge-file" || args.some((a) => /[*?[{$`]/.test(a))) return null
  const files: number[] = []
  let prints = false
  for (let i = 2, ended = false; i < args.length; i++) {
    const arg = args[i]!
    if (ended || !arg.startsWith("-")) files.push(i)
    else if (arg === "--") ended = true
    else if (MERGE_FILE_VALUE.test(arg)) i++
    else if (/^-q*pq*$/.test(arg) || arg === "--stdout") prints = true
    else if (!MERGE_FILE_PLAIN.test(arg)) return null
  }
  return { files, writes: prints ? [] : files.slice(0, 1) }
}

/** Whether the word at `i` is a file the command writes. */
function isWritten(name: string, args: string[], i: number): boolean {
  if (OUTPUT_OPTION.test(args[i - 1] ?? "") || OUTPUT_WORD.test(args[i]!)) return true
  if (name === "psql" && (args[i - 1] === "-L" || /^-L./.test(args[i]!))) return true
  if (name === "rsync" || name === "scp" || name === "uniq") return args.includes("--remove-source-files") || lastOperands(args).includes(i)
  return name === "aws"
}

/**
 * Whether the written word at `i` is surely not read as well: `sort <input> -o <file>`,
 * or `uniq <input> <file>`, with every word typed out in full. A word right after
 * an option may be its value, so there the file may be the input. Only these two
 * matter: no other command that writes this way can use the throwaway exemption.
 */
function onlyWrites(name: string, args: string[], i: number): boolean {
  if (!args.every((a) => /^[\w./~=,:@%+-]*$/.test(a))) return false
  const isOption = (at: number) => args[at]!.startsWith("-")
  if (name === "sort") return isOption(i) || !isOption(i - 2)
  return name === "uniq" && i === args.findLastIndex((a) => !a.startsWith("-")) &&
    args.some((a, at) => at > 0 && at < i && !/^[-+]/.test(a) && !isOption(at - 1))
}

/** `tar -czf <archive> -C <folder> <names>`: the one plain form surely packs only the names. In any other spelling the folder counts as read whole. */
function packsOnlyNames([, options, , move, folder, ...names]: string[]): boolean {
  return /^-?[cvzjJ]+f$/.test(options ?? "") && move === "-C" && !!folder && !/[$\s]/.test(folder) && names.length > 0 && !names.some((name) => /^[-@]|[$\s]/.test(name))
}

/**
 * Every file or folder a tar that packs could read, without saying which word
 * tells tar to move: each word, looked up from the line's folder and from every
 * word that could be an option's value, climbing as far as all its `..` could take it.
 * Only when `sure` does a word's place, such as after `--exclude`, leave it out.
 * Null when that is more than the hook has time for.
 */
function packedFiles(args: string[], sure: boolean, scope?: Scope): string[] | null {
  const excused = sure && packsOnlyNames(args) ? 4 : -1
  // Only after letters that take no value; anywhere else the archive counts as a name.
  const isArchive = (i: number) => sure && (/^(?:-[acjJptvzZ]*f|--file)$/.test(args[i - 1]!) || (i === 2 && /^[acjJptvzZ]*f$/.test(args[1]!)))
  const words = args.flatMap((arg, i) => {
    // `-C../x` and `--directory=../x` hold their word.
    const word = arg.startsWith("-") ? arg.match(/^(?:-[a-zA-Z]*?C|--[a-z-]+=)([^]+)$/)?.[1] : arg
    if (i === 0 || !word || isArchive(i) || word.includes("$") || /^--(?:ex|in)clude\b/.test(arg) || (sure && /^--(?:ex|in)clude$/.test(args[i - 1]!))) return []
    // An option's value follows it, and those of tar's dashless first word follow that word.
    const value = !sure || arg.startsWith("-") || args[i - 1]!.startsWith("-") || (/^[a-zA-Z]+$/.test(args[1]!) && i <= args[1]!.length + 1)
    return [{ word, value, tested: i !== excused, ups: word.split("/").filter((part) => part === "..").length }]
  })
  const ups = words.reduce((sum, w) => sum + w.ups, 0)
  const start = scope?.places ?? scope?.perhaps ?? [resolve(".")]
  const folders = new Set<string>()
  const climb = (folder: string, times: number) => {
    for (let at = folder, i = 0; i <= times; i++, at = dirname(at)) folders.add(at)
  }
  for (const place of start) climb(place, ups)
  for (const w of words.filter((w) => w.value)) for (const folder of filesNamed(w.word, { places: start })) climb(folder, ups - w.ups)
  // `..` is one of the folders climbed to.
  const names = new Set(words.filter((w) => w.tested).map((w) => w.word.replace(/^(?:\.\.?(?:\/+|$))+/, "") || "."))
  if (names.size * folders.size > MAX_LOOKUPS) return null
  return [...names].flatMap((name) => filesNamed(name, { places: [...folders] }))
}

/** The words of a `gh` command that are files it sends; the others are names, text and addresses. */
function uploadedWords(args: string[]): (i: number) => boolean {
  const sendsFiles = args.some((a, i) => /^(?:gist|release|ssh-key|gpg-key)$/.test(a) && args.slice(i + 1).some((b) => /^(?:create|new|edit|upload|add)$/.test(b)))
  const FILE_OPTION = /^(?:-F|--body-file|--notes-file|--input|-f|--env-file|--field|-a|--add)$/
  return (i) => sendsFiles || FILE_OPTION.test(args[i - 1]!) || /^(?:-[Ff]|--(?:body-file|notes-file|input|env-file|field)=)/.test(args[i]!)
}

/**
 * Any command given a protected file by name: the rule for every program that
 * is not in PATH_AWARE_COMMANDS. A bare word counts only when such a file is
 * there, since most words are not files.
 */
export function checkEveryWord({ name, args: written }: CommandInfo, config: HallPassConfig, scope?: Scope): PathDecision {
  // What a word means to tar depends on its place, so brace lists are split first, as the shell does.
  // A quoted list stays whole and `$(…)` can be any number of words, so with either no place is sure.
  const args = name === "tar" ? written.flatMap((w) => (w.includes("{") ? braces(w).filter(Boolean) : [w])) : written
  const sure = name !== "tar" || !written.some((w) => /[{$]/.test(w))
  const open: PathDecision = { allowed: true, reason: "" }
  if (NO_FILE_WORDS.has(name)) return open
  // git's words are branches and paths in the repository, but for a file it is told to write.
  const merge = name === "git" && readMergeFile(args)
  if (merge) {
    // Git's own reading says which words are files, so none is passed over for how it looks or what is before it.
    const decisions = merge.files.flatMap((i) => (merge.writes.includes(i) ? ["write" as const, "read" as const] : ["read" as const]).map((o) => checkNamedFiles(args[i]!, o, config, scope)))
    return decisions.find((d) => !d.allowed) ?? open
  }
  const onlyWritten = name === "git" && !args.includes("--no-index")
  if (name === "find" && !args.some((a) => /^-(?:exec|ok|delete|fprint|fls)/.test(a))) return open
  const script = scriptWord(name, args)
  const uploads = name === "gh" ? uploadedWords(args) : null
  // `grep '' <file>`: an empty pattern is gone from the words, and the file sits in its place.
  const lastOperand = args.findLastIndex((a) => !a.startsWith("-"))
  const packs = name === "tar" && (tarPacks(args) || tarPacks(written))
  const excused = packs && sure && packsOnlyNames(args) ? 4 : -1
  const packed = packs ? packedFiles(args, sure, scope) : []
  if (!packed) return { allowed: false, reason: "more names and folders than hall-pass can look up" }
  for (const file of packed) {
    const decision = checkFilePath(file, "read", config)
    const held = decision.allowed ? protectedInside(file, config) : decision
    if (held) return held
  }
  const isThere = (path: string) => (scope?.places ?? []).some((place) => existsSync(resolve(place, path)))
  for (const [i, word] of args.entries()) {
    if (i === script && !(i === lastOperand && looksLikePath(word) && isThere(expandTilde(word)))) continue
    if (i === 0 || (onlyWritten && !isWritten(name, args, i)) || (uploads && !uploads(i)) || /[$\s]|:\/\//.test(word) || (sure && TEXT_OPTION.test(args[i - 1] ?? ""))) continue
    const operation = isWritten(name, args, i) ? "write" : "read"
    for (const path of pathsIn(word).filter((p) => looksLikePath(p) || isThere(p))) {
      for (const file of filesNamed(path, scope)) {
        if (/[*?]/.test(path) && NAMED_SECRET.test(basename(file)) && isScratchDir(dirname(file))) continue
        // `grep x -o <file>`: a word that looks written may be read all the same.
        const operations = operation === "write" && onlyWrites(name, args, i) ? ["write" as const] : [operation, "read"] as const
        const decision = operations.map((o) => checkFilePath(file, o, config, scope)).find((d) => !d.allowed)
        if (decision) return decision
        const held = operation === "read" && i !== excused && (packs || readsFolders(name, args)) ? protectedInside(file, config) : null
        if (held) return held
      }
    }
  }
  return open
}

/** A source file named for secrets and nothing more, `secrets.py`: where a project keeps real values beside its code. */
const ONLY_SECRETS = /^(?:secrets?|credentials?)\.[^.]+$/i

/**
 * True when `filePath` is source code rather than a place secrets are kept,
 * from every folder the line could stand in: git tracks it, or its name says
 * more than "secrets" (`secret_controller_test.rb`) and it is new code git
 * would add, or a copy in a throwaway folder outside any repository. The new
 * file and the copy do not count when nobody can say where the path leads.
 * Git is asked only about a path that already matched an exempt pattern.
 */
function isSourceCode(filePath: string, scope?: Scope): boolean {
  if (!SOURCE_CODE_EXTENSIONS.has(extname(filePath).toLowerCase())) return false
  const path = expandTilde(filePath)
  const files = isAbsolute(path) ? [path] : scope?.places?.map((place) => resolve(place, path)) ?? [resolve(path)]
  if (files.every((file) => gitTracksFile(dirname(file), basename(file)))) return true
  const landings = !scope || scope.mayMakeLinks ? null : landingsIn(filePath, scope)
  return !!landings?.length && landings.every((file) => {
    const standing = ONLY_SECRETS.test(basename(file)) ? null : gitStanding(file)
    return standing === "ours" || (standing === "outside" && isInsideScratchDir(file))
  })
}

/**
 * True for the files directly in ~/.ssh that hold no secret: public keys, the
 * known hosts and the client's config. A symlink could lead to a private key,
 * so it does not count, and neither does a name the shell would still expand.
 */
function isPublicSshFile(filePath: string): boolean {
  const resolved = resolve(expandTilde(filePath))
  if (dirname(resolved) !== expandTilde("~/.ssh")) return false
  if (!/^(?:[\w@.-]+\.pub|known_hosts[\w.-]*|(?:[\w-]+\.)?config)$/.test(basename(resolved))) return false
  try { return !lstatSync(resolved).isSymbolicLink() } catch { return true }
}

/**
 * True when a file surely lands inside a throwaway folder, links followed,
 * from every folder the line could stand in. Without a scope, or on a line
 * that may make a link itself, nobody can say where it lands.
 */
function inThrowaway(filePath: string, scope?: Scope): boolean {
  if (!scope || scope.mayMakeLinks) return false
  const landings = landingsIn(filePath, scope)
  return !!landings?.length && landings.every(isInsideScratchDir)
}

/** `copy` is what cp does to its source: a write, but for the patterns that let a file be copied elsewhere. */
type Operation = "read" | "write" | "delete" | "copy"

/**
 * Check a single file path against protection rules. `scope` says where the
 * line it stands on runs, for the patterns a throwaway folder is free of.
 */
export function checkFilePath(filePath: string, operation: Operation, config: HallPassConfig, scope?: Scope): PathDecision {
  // Check protected paths — block ALL operations
  const exempt = config.paths.exempt_source_code ?? []
  const publicRead = config.paths.exempt_public_ssh ?? []
  let sourceCode: boolean | undefined
  for (const pattern of config.paths.protected) {
    if (matchesPattern(filePath, pattern)) {
      if (exempt.includes(pattern) && (sourceCode ??= isSourceCode(filePath, scope))) continue
      // Made up to test with. Reading or copying one still stops: a copied project can bring a real one along.
      if ((operation === "write" || operation === "delete") && config.paths.loose_in_throwaway?.includes(pattern) && inThrowaway(filePath, scope)) continue
      if (operation === "read" && publicRead.includes(pattern) && isPublicSshFile(filePath)) continue
      return { allowed: false, reason: `matches protected path ${pattern}` }
    }
  }

  // Check read_only paths — block write/delete
  if (operation !== "read") {
    for (const pattern of config.paths.read_only) {
      if (operation === "copy" && config.paths.copyable?.includes(pattern)) continue
      if (matchesPattern(filePath, pattern)) {
        if (config.paths.loose_in_throwaway?.includes(pattern) && inThrowaway(filePath, scope)) continue
        return { allowed: false, reason: `matches read-only path ${pattern}` }
      }
    }
  }

  // Check no_delete paths — block delete
  if (operation === "delete") {
    for (const pattern of config.paths.no_delete) {
      if (matchesPattern(filePath, pattern)) {
        return { allowed: false, reason: `matches no-delete path ${pattern}` }
      }
    }
  }

  return { allowed: true, reason: "" }
}

/** The stop for a command that reads everything under `folder`, when a protected folder such as ~/.ssh is in there. */
function protectedInside(folder: string, config: HallPassConfig): PathDecision | null {
  const top = resolve(expandTilde(folder)).replace(/\/?$/, "/").toLowerCase()
  const held = config.paths.protected.find((p) => /^[~/]/.test(p) && expandTilde(p).toLowerCase().startsWith(top))
  return held ? { allowed: false, reason: `reads a folder that holds protected path ${held}` } : null
}

/** Whether a command that is not cp reads every file under the folders it is given. */
function readsFolders(name: string, args: string[]): boolean {
  if (/^[ef]?grep$/.test(name)) return args.some((a) => /^-[a-zA-Z]*[rR]|^--(?:dereference-)?recursive$/.test(a))
  // ripgrep leaves dotfiles out unless told not to.
  if (name === "rg") return args.some((a) => /^-[a-zA-Z]*(?:\.|u[a-zA-Z]*u)|^--hidden$/.test(a))
  if (name === "zip" || name === "scp") return args.some((a) => /^-[a-zA-Z]*r/.test(a))
  return name === "rsync"
}

/** Whether tar makes or adds to an archive. With a word hall-pass cannot read, it does unless its options surely say it unpacks or lists. */
function tarPacks(args: string[]): boolean {
  // The first word may leave out the dash. After C, f, T or X the rest of a dashed word is a value.
  const adds = args.some((a, i) => (i === 1 && /^[a-zA-Z]*[cru]/.test(a)) || /^-[abd-eg-zABD-SU-WYZ]*[cru]|^-c|^--(?:cr[eat]*|ap[pend]*|up[date]*)$/.test(a))
  return adds || (args.some((a) => /[{$]/.test(a)) && !surelyUnpacks(args))
}

/** Reads tar's options in order, each with its value, up to the one that says it unpacks or lists; false once a word could be anything else. */
function surelyUnpacks(args: string[]): boolean {
  if (/^[a-zA-Z]/.test(args[1] ?? "")) return /^[a-zA-Z]*[xt]/.test(args[1]!)
  for (let i = 1; i < args.length; i++) {
    const word = args[i]!
    if (/^-[ahijk-rt-zABJPSUZ]*[xt]|^--(?:ext[ract]*|get|li[st]*)$/.test(word)) return true
    if (/[{$]/.test(word)) return false
    if (/^--[a-z-]+=|^-[ahijk-rt-zABJPSUZ]+$|^--(?:no-[a-z-]+|overwrite|verbose|gzip|bzip2|xz|zstd|keep-old-files|preserve-permissions|same-owner)$/.test(word)) continue
    if (!/^-[ahijk-rt-zABJPSUZ]*[bCfTX]$|^--(?:directory|cd|file|exclude|strip-components)$/.test(word) || /[{$]/.test(args[++i] ?? "$")) return false
  }
  return false
}

/** Determine the operation type for a command. */
function getOperationType(commandName: string): "read" | "write" | "delete" {
  if (READ_COMMANDS.has(commandName)) return "read"
  if (DELETE_COMMANDS.has(commandName)) return "delete"
  return "write"
}

/** xxd options whose value is the next word, so not a file. */
const XXD_VALUE_OPTIONS = /^-(?:c|cols|g|groupsize|l|len|n|name|o|s|seek|R)$/

/** The words of a reading command that name a file it writes: `xxd in out`, `less -o log in`. */
function writtenWords(name: string, args: string[]): Set<number> {
  const written = args.flatMap((_, i) => (name === "less" && /^-(?:[a-zA-Z]*[oO]|-(?:log-file|LOG-FILE))$/.test(args[i - 1] ?? "") ? [i] : []))
  if (name === "xxd") {
    const files = args.flatMap((arg, i) => (arg.startsWith("-") && arg !== "-") || XXD_VALUE_OPTIONS.test(args[i - 1] ?? "") ? [] : [i])
    written.push(...files.slice(1))
  }
  return new Set(written)
}

/**
 * What xargs adds to its command's words at run time (the xargs inspector),
 * as a value nobody can read. A file command reading it was always allowed
 * (`find … | xargs wc -l`), so checkCommandPaths' strict test leaves it out;
 * every other check sees an unreadable `$` value. The `<` keeps it from
 * being a variable name, so no word the parser renders (`$NAME`) can pass
 * for it.
 */
export const XARGS_INPUT = "$<xargs-input>"

/**
 * Check all path-like arguments in a parsed command against protection rules.
 */
export function checkCommandPaths(
  commandInfo: CommandInfo,
  config: HallPassConfig,
  strict = false,
  scope?: Scope,
): PathDecision {
  const operation = getOperationType(commandInfo.name)
  // args[0] is the command name itself, skip it
  const args = commandInfo.args.slice(1)
  const written = writtenWords(commandInfo.name, args)
  // cp's words before its last one are its sources, unless -t names the target first.
  const namesTarget = args.some((a) => /^(?:-[a-zA-Z]*t|--target)/.test(a))
  const target = commandInfo.name === "cp" && !namesTarget ? lastOperands(commandInfo.args)[0] : undefined
  const lastSource = (target ?? 1) - 1
  // These hand on what a file holds under another name: any word but the last may be such a file, and with -t or as a list (`cp {a,b}`) the last too.
  const handsOn = /^(?:cp|mv|ln|install)$/.test(commandInfo.name)
  const lastWord = args.findLastIndex((a) => !a.startsWith("-"))
  const copiesFolders = commandInfo.name === "cp" && args.some((a) => /^-[a-zA-Z]*[rRa]|^--(?:recursive|archive)$/.test(a))
  let unknown: string | undefined

  for (const [i, arg] of args.entries()) {
    if (arg.startsWith("-")) {
      // The file an option holds: `cp --target-directory=<folder>`.
      const held = pathsIn(arg).filter((p) => looksLikePath(p) && !/[$\s]/.test(p))
      const blocked = held.map((p) => checkNamedFiles(p, commandInfo.name === "cp" ? "write" : operation, config, scope)).find((d) => !d.allowed)
      if (blocked) return blocked
      continue
    }
    if (strict && arg.replaceAll(XARGS_INPUT, "").includes("$")) unknown ??= arg
    // A value the line does not pin down, or prose, counts only when it looks like a path.
    const vague = /[$\s]/.test(arg)
    if (vague && !looksLikePath(arg)) continue

    // Every operand of these commands is a file, so a bare name counts too.
    for (const file of vague ? [arg] : [arg, ...filesNamed(arg, scope)]) {
      const decision = checkFilePath(file, written.has(i) ? "write" : i < lastSource ? "copy" : operation, config, scope)
      if (!decision.allowed) return decision
      const mayBeRead = written.has(i) || (handsOn && (namesTarget || i < lastWord || /[{*?[]/.test(arg)))
      const read = mayBeRead ? checkFilePath(file, "read", config, scope) : decision
      if (!read.allowed) return read
      const held = copiesFolders && i < lastSource ? protectedInside(file, config) : null
      if (held) return held
    }
  }

  return unknown ? { allowed: true, reason: "", unknown } : { allowed: true, reason: "" }
}
