/**
 * File path protection for hall-pass.
 *
 * Checks file paths against configured protection rules using
 * Bun.Glob for pattern matching.
 */

import type { HallPassConfig } from "./config.ts"
import { expandTilde, SOURCE_CODE_EXTENSIONS } from "./config.ts"
import { gitTracksFile } from "./repo.ts"
import { basename, dirname, extname, resolve } from "path"
import { lstatSync } from "fs"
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
  const resolved = resolve(expandTilde(filePath))
  const expandedPattern = expandTilde(pattern)

  const glob = new Bun.Glob(expandedPattern)
  return glob.match(resolved)
}

/**
 * True when `filePath` is a source code file its repository tracks. A
 * relative path is read against the hook's working directory, like every
 * other path here; when that is the wrong place, git finds no such file and
 * the path stays protected. One git call, made only for a path that already
 * matched an exempt pattern.
 */
function isTrackedSourceCode(filePath: string): boolean {
  if (!SOURCE_CODE_EXTENSIONS.has(extname(filePath).toLowerCase())) return false
  const resolved = resolve(expandTilde(filePath))
  return gitTracksFile(dirname(resolved), basename(resolved))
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
 * Check a single file path against protection rules.
 */
export function checkFilePath(
  filePath: string,
  operation: "read" | "write" | "delete",
  config: HallPassConfig,
): PathDecision {
  // Check protected paths — block ALL operations
  const exempt = config.paths.exempt_tracked_source_code ?? []
  const publicRead = config.paths.exempt_public_ssh ?? []
  let trackedSourceCode: boolean | undefined
  for (const pattern of config.paths.protected) {
    if (matchesPattern(filePath, pattern)) {
      if (exempt.includes(pattern) && (trackedSourceCode ??= isTrackedSourceCode(filePath))) continue
      if (operation === "read" && publicRead.includes(pattern) && isPublicSshFile(filePath)) continue
      return { allowed: false, reason: `matches protected path ${pattern}` }
    }
  }

  // Check read_only paths — block write/delete
  if (operation === "write" || operation === "delete") {
    for (const pattern of config.paths.read_only) {
      if (matchesPattern(filePath, pattern)) {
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
): PathDecision {
  const operation = getOperationType(commandInfo.name)
  // args[0] is the command name itself, skip it
  const args = commandInfo.args.slice(1)
  const written = writtenWords(commandInfo.name, args)
  let unknown: string | undefined

  for (const [i, arg] of args.entries()) {
    if (arg.startsWith("-")) continue // skip flags
    if (strict && arg.replaceAll(XARGS_INPUT, "").includes("$")) unknown ??= arg
    if (!looksLikePath(arg)) continue

    const decision = checkFilePath(arg, written.has(i) ? "write" : operation, config)
    if (!decision.allowed) return decision
  }

  return unknown ? { allowed: true, reason: "", unknown } : { allowed: true, reason: "" }
}
