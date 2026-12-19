/**
 * Git command safety checker.
 *
 * Parses git commands and checks whether they're safe to auto-approve.
 * Read-only commands and safe local writes are allowed.
 * Destructive operations that can lose work are flagged.
 *
 * Returns a GitDecision — safe: true or safe: false with reason + human message.
 *
 * Two rules look past the command line at the repository it runs in (see
 * repo.ts): setting `core.hooksPath` is allowed when the value is the repo's
 * own hook directory, and a push to a protected branch name is allowed when
 * the remote is a local path or the repository is a throwaway under a temp
 * directory. Both need to know where the command runs: the hook's cwd,
 * adjusted by any `-C`. Without that (no cwd, a `$VAR` in `-C`) the
 * conservative rule stands.
 */

import { resolve, isAbsolute, posix } from "path"
import { statSync } from "fs"
import { gitTopLevel, gitRemoteUrl, isLocalRemoteUrl, isScratchDir, readWorktreeSetup } from "./repo.ts"

export type GitDecision =
  | { safe: true }
  /** `hard`: prompts in every permission mode (see EvalResult in evaluate.ts). */
  | { safe: false; reason: string; message: string; hard?: boolean; unreadable?: boolean }

/** Where the git command runs. `cwd` is the hook's working directory. */
export interface GitRepo {
  cwd?: string
}

/**
 * The directory a git command operates in, after `-C`. `dir` is undefined
 * when it cannot be known: no cwd, a placeholder (`$DIR`) in `-C`, or a
 * `--git-dir`/`--work-tree` override.
 */
interface RepoLocation {
  dir?: string
}

/** The hook directory every metamax repo uses (T3a of the harness spine). */
const REPO_HOOKS_DIR = "scripts/git-hooks"

/**
 * Git subcommands that are always safe (read-only or easily reversible).
 */
const SAFE_SUBCOMMANDS = new Set([
  // Read-only
  "status", "log", "diff", "show", "branch", "tag", "remote",
  "describe", "rev-parse", "rev-list", "ls-files", "ls-tree", "ls-remote",
  "cat-file", "reflog", "shortlog", "blame", "bisect",
  "name-rev", "cherry", "count-objects", "fsck", "verify-pack",
  "whatchanged", "merge-base", "check-ignore", "annotate", "grep",
  "show-ref", "show-branch", "for-each-ref", "check-attr",
  "check-mailmap", "check-ref-format", "diff-tree", "diff-index",
  "diff-files", "range-diff", "patch-id", "var", "help",

  // Safe local writes
  "add", "commit", "stash", "fetch", "pull", "merge",
  "cherry-pick", "revert", "notes", "worktree", "mv",
  // `git rm` only touches TRACKED files, which HEAD still holds — the same
  // recoverability as `mv`. (`git rm -f` on a modified file loses that
  // modification, no more than `git checkout -- file` would.)
  "rm",
  // Repository creation — a new directory, or a download into one
  "init", "clone",
  // Patch flow — produce/apply patches & archives, no remote mutation
  "am", "apply", "format-patch", "archive", "bundle", "request-pull",
  // Plumbing reads
  "merge-tree", "hash-object",

  // Branch/navigation (without destructive flags)
  "checkout", "switch", "restore",

  // Maintenance
  "gc", "prune", "repack",
])

/**
 * Git config keys that execute commands. Setting these is dangerous.
 */
const DANGEROUS_GIT_CONFIGS = [
  "core.fsmonitor",
  "core.hooksPath",
  "core.sshCommand",
  "diff.external",
  "merge.tool",
  "credential.helper",
  "pager.",
  "alias.",
  "filter.",
  "remote.", // remote.*.url could point to malicious repo
]

/**
 * Git subcommands that are safe ONLY on non-protected branches.
 */
const BRANCH_GATED_SUBCOMMANDS = new Set([
  "push",
  "rebase",
])

/**
 * Branches that should always prompt before push/rebase.
 */
const PROTECTED_BRANCHES = new Set([
  "main", "master", "staging", "production", "prod",
])

/**
 * Flags that make otherwise-safe commands destructive.
 */
const DESTRUCTIVE_FLAGS: Record<string, Set<string>> = {
  push: new Set(["--force", "-f", "--force-with-lease", "--force-if-includes"]),
  reset: new Set(["--hard"]),
  checkout: new Set(["."]),     // git checkout . = discard all changes
  restore: new Set(["."]),      // git restore . = discard all changes
  clean: new Set(["-f", "-fd", "-fx", "-fxd", "-fdx", "-ff"]),
  branch: new Set(["-D", "--force"]),  // -d/--delete are safe: git refuses to delete unmerged branches; only -D/--force force-delete
  stash: new Set(["drop", "clear"]),
}

/**
 * Subcommands that are always destructive — never auto-approve.
 */
const ALWAYS_DESTRUCTIVE = new Set([
  "reset",   // even soft reset can be surprising
  "clean",   // deletes untracked files
])

/**
 * Extract the git subcommand and flags from a full git command string.
 * Handles: git -C /path subcommand --flags args
 * Also captures -c config values for security inspection.
 */
function parseGitCommand(args: string[], repo?: GitRepo): { subcommand: string; flags: string[]; rest: string[]; configs: string[]; location: RepoLocation } {
  const remaining = [...args]
  const configs: string[] = []
  let dir: string | undefined = repo?.cwd

  // Skip git-level flags before the subcommand
  // These are flags that go between "git" and the subcommand
  while (remaining.length > 0) {
    const arg = remaining[0]!
    if (arg === "-C") {
      remaining.shift() // the flag
      const value = remaining.shift() // the directory
      // -C chains relative to the previous one, like git itself. A placeholder
      // ($DIR) means the directory cannot be known.
      dir = dir === undefined || value === undefined || value.includes("$") ? undefined : resolve(dir, value)
    } else if (arg === "--git-dir" || arg === "--work-tree") {
      remaining.shift() // the flag
      remaining.shift() // its value
      dir = undefined
    } else if (arg.startsWith("--git-dir=") || arg.startsWith("--work-tree=")) {
      remaining.shift()
      dir = undefined
    } else if (arg === "-c") {
      remaining.shift() // the -c flag
      const configVal = remaining.shift() // the config key=value
      if (configVal) configs.push(configVal)
    } else if (arg.startsWith("-")) {
      remaining.shift() // other git-level flags like --no-pager
    } else {
      break
    }
  }

  const subcommand = remaining.shift() ?? ""
  const flags: string[] = []
  const rest: string[] = []

  // Flags whose value is a separate word, so the value is not mistaken for
  // the remote or a refspec.
  const valueFlags = VALUE_FLAGS[subcommand]
  for (let i = 0; i < remaining.length; i++) {
    const arg = remaining[i]!
    if (arg.startsWith("-")) {
      flags.push(arg)
      if (valueFlags?.has(arg) && i + 1 < remaining.length) flags.push(remaining[++i]!)
    } else {
      rest.push(arg)
    }
  }

  return { subcommand, flags, rest, configs, location: { dir } }
}

/** Per-subcommand flags that take their value as the next word. */
const VALUE_FLAGS: Record<string, Set<string>> = {
  push: new Set(["-o", "--push-option", "--receive-pack", "--exec"]),
}

/**
 * Whether a `core.hooksPath` value is the repository's own hook directory.
 *
 * Allowed when the value is a relative path inside the repository that
 * exists as a directory and is either `scripts/git-hooks` or the directory
 * `metamax.json`'s `worktreeSetup` sets. Anything else (an absolute path, a
 * path that escapes the repo, a directory that does not exist, a repository
 * we cannot locate) keeps the hard stop.
 */
function hooksPathAllowed(value: string, location: RepoLocation): { ok: true } | { ok: false; why: string } {
  const no = (why: string) => ({ ok: false as const, why })
  if (!value || value.includes("$")) return no("the value is not a literal path")
  if (isAbsolute(value) || value.startsWith("~")) return no("the value is not a relative path inside the repository")
  const rel = posix.normalize(value.replace(/\/+$/, ""))
  if (rel === "." || rel === ".." || rel.startsWith("../")) return no("the value is not a relative path inside the repository")
  if (!location.dir) return no("the repository cannot be located")
  const top = gitTopLevel(location.dir)
  if (!top) return no(`${location.dir} is not a git repository`)
  const target = resolve(top, rel)
  try {
    if (!statSync(target).isDirectory()) return no(`${rel} is not a directory`)
  } catch {
    return no(`${rel} does not exist in the repository`)
  }
  if (rel === REPO_HOOKS_DIR) return { ok: true }
  if (manifestHooksPaths(top).has(rel)) return { ok: true }
  return no(`${rel} is neither ${REPO_HOOKS_DIR} nor the hook directory metamax.json's worktreeSetup sets`)
}

/** Every `core.hooksPath` value that `metamax.json`'s `worktreeSetup` commands set, normalized. */
function manifestHooksPaths(top: string): Set<string> {
  const paths = new Set<string>()
  for (const cmd of readWorktreeSetup(top) ?? []) {
    const tokens = tokenize(cmd)
    for (let i = 0; i < tokens.length; i++) {
      const token = tokens[i]!
      const lower = token.toLowerCase()
      if (lower === "core.hookspath" && tokens[i + 1]) paths.add(posix.normalize(tokens[i + 1]!))
      else if (lower.startsWith("core.hookspath=")) paths.add(posix.normalize(token.slice("core.hookspath=".length)))
    }
  }
  return paths
}

/**
 * Whether a push to a protected branch NAME stays off the protected
 * repository: the remote is a local path, or the repository itself is a
 * throwaway under a temp or scratchpad directory. A remote that cannot be
 * resolved keeps the rule.
 */
function pushStaysLocal(remote: string | undefined, flags: string[], location: RepoLocation): boolean {
  if (location.dir && isScratchDir(location.dir)) return true
  const repoFlag = flags.find((f) => f.startsWith("--repo="))
  const name = repoFlag ? repoFlag.slice("--repo=".length) : remote ?? "origin"
  if (name.includes("$")) return false
  // A URL or path given inline rather than a remote name.
  if (/[/:]/.test(name) || name.startsWith(".") || name.startsWith("~")) return isLocalRemoteUrl(name)
  if (!location.dir) return false
  const url = gitRemoteUrl(location.dir, name)
  return url !== null && isLocalRemoteUrl(url)
}

/**
 * Check if a git command is safe to auto-approve.
 *
 * Accepts either pre-parsed args (from shfmt AST) or a raw command string.
 * Prefer passing parsed args to avoid redundant tokenization.
 */
const safe: GitDecision = { safe: true }
const unsafe = (reason: string, message: string): GitDecision => ({ safe: false, reason, message })
const hardUnsafe = (reason: string, message: string): GitDecision => ({ safe: false, reason, message, hard: true })
/** A judgment call: a value the check needs is held in a variable nobody can read (`strict`). */
const unreadable = (reason: string, message: string): GitDecision => ({ safe: false, reason, message, unreadable: true })

export function checkGitCommand(
  argsOrCommand: string[] | string,
  customProtectedBranches?: Set<string>,
  customSafeSubcommands?: Set<string>,
  repo?: GitRepo,
  /**
   * The args have had every value the line pins down substituted in, so a
   * `$` left in a config key or a push target is a value nobody can read:
   * a judgment call rather than a pass (see EvalContext.strictPlaceholders).
   */
  strict = false,
): GitDecision {
  const args = typeof argsOrCommand === "string"
    ? tokenize(argsOrCommand)
    : [...argsOrCommand]

  // Remove "git" if it's the first token
  if (args[0] === "git") args.shift()

  const { subcommand, flags, rest, configs, location } = parseGitCommand(args, repo)

  if (!subcommand) return safe // bare "git" — safe (just shows help)

  // Check for dangerous -c config values (e.g., git -c core.fsmonitor="evil" status).
  // core.hooksPath pointing at the repo's own hook directory is how a metamax
  // worktree commits (T3a set scripts/git-hooks): allowed, every other value stops.
  for (const config of configs) {
    const eq = config.indexOf("=")
    const key = (eq === -1 ? config : config.slice(0, eq)).toLowerCase()
    const value = eq === -1 ? "" : config.slice(eq + 1)
    if (strict && key.includes("$")) {
      return unreadable("git: -c config key in a variable", `git -c sets a config key held in a variable hall-pass cannot read (${key})`)
    }
    for (const dangerous of DANGEROUS_GIT_CONFIGS) {
      if (key.startsWith(dangerous.toLowerCase())) {
        if (key === "core.hookspath") {
          const verdict = hooksPathAllowed(value, location)
          if (verdict.ok) break
          return hardUnsafe(`git: dangerous -c config ${key}`, `git -c sets executable config key "${key}" (${verdict.why})`)
        }
        return hardUnsafe(`git: dangerous -c config ${key}`, `git -c sets executable config key "${key}"`)
      }
    }
  }

  // Always destructive — prompt no matter what
  if (ALWAYS_DESTRUCTIVE.has(subcommand)) {
    const messages: Record<string, string> = {
      reset: "git reset can discard commits and staged changes",
      clean: "git clean deletes untracked files permanently",
    }
    return unsafe(`git: destructive subcommand ${subcommand}`, messages[subcommand] ?? `git ${subcommand} is destructive`)
  }

  // git config — safe for reads, dangerous for writes that set executable values
  if (subcommand === "config") {
    // git config --get, --list, --get-regexp, etc. = safe reads
    const readFlags = new Set(["--get", "--get-all", "--get-regexp", "--list", "-l", "--show-origin", "--show-scope"])
    for (const flag of flags) {
      if (readFlags.has(flag)) return safe
    }
    // git config key (no value) = read, git config key value = write
    // If there are 2+ positional args, it's a write — check if the key is dangerous.
    // `git config set key value` (git 2.46+) is the same write with a verb.
    const positional = rest[0] === "set" ? rest.slice(1) : rest
    if (positional.length >= 2) {
      const key = positional[0]!.toLowerCase()
      const value = positional[1]!
      if (strict && key.includes("$")) {
        return unreadable("git: config key in a variable", `git config writes a key held in a variable hall-pass cannot read (${positional[0]})`)
      }
      for (const dangerous of DANGEROUS_GIT_CONFIGS) {
        if (key.startsWith(dangerous.toLowerCase())) {
          if (key === "core.hookspath") {
            // The repo's own hook directory, written into this repository
            // (not --global/--system/--file, which would reach every repo).
            const wide = flags.find((f) => ["--global", "--system", "--file", "-f", "--blob"].includes(f) || f.startsWith("--file="))
            const verdict = wide ? { ok: false as const, why: `${wide} reaches beyond this repository` } : hooksPathAllowed(value, location)
            if (verdict.ok) return safe
            return hardUnsafe(`git: dangerous config write ${key}`, `git config sets executable key "${key}" (${verdict.why})`)
          }
          return hardUnsafe(`git: dangerous config write ${key}`, `git config sets executable key "${key}"`)
        }
      }
    }
    // Single arg = read, or non-dangerous write
    return safe
  }

  // git remote — listing and querying is safe; adding, renaming, removing or
  // repointing a remote is a write. DANGEROUS_GIT_CONFIGS already treats
  // `remote.*.url` as executable-adjacent (a repointed remote is where the
  // next fetch/push goes), and `git remote set-url` is the porcelain for the
  // same change. A judgment call, not a hard stop: auto mode's classifier
  // distrusts remotes repointed mid-session on its own.
  if (subcommand === "remote") {
    const REMOTE_WRITES = new Set(["add", "rename", "remove", "rm", "set-url", "set-head", "set-branches"])
    const op = rest[0]
    if (op && REMOTE_WRITES.has(op)) {
      return unsafe(`git: remote ${op}`, `git remote ${op} changes where fetches and pushes go`)
    }
    return safe
  }

  // git symbolic-ref — reading a symbolic ref is safe, repointing one is not.
  // Read:  git symbolic-ref refs/remotes/origin/HEAD  (one ref arg)
  // Write: git symbolic-ref HEAD refs/heads/foo       (two args, repoints HEAD)
  if (subcommand === "symbolic-ref") {
    const deleteFlags = new Set(["--delete", "-d"])
    for (const flag of flags) {
      if (deleteFlags.has(flag)) {
        return unsafe(`git: symbolic-ref ${flag}`, `git symbolic-ref ${flag} deletes a symbolic ref`)
      }
    }
    if (rest.length >= 2) {
      return unsafe("git: symbolic-ref write", `git symbolic-ref repoints "${rest[0]}" to "${rest[1]}"`)
    }
    return safe
  }

  // Check for destructive flags on otherwise-safe commands.
  // For branch-gated commands (push, rebase), destructive flags are only
  // dangerous on protected branches — force pushing a feature branch is normal.
  const dangerousFlags = DESTRUCTIVE_FLAGS[subcommand]
  if (dangerousFlags && !BRANCH_GATED_SUBCOMMANDS.has(subcommand)) {
    for (const flag of flags) {
      if (dangerousFlags.has(flag)) {
        return unsafe(`git: ${subcommand} ${flag}`, describeDestructiveFlag(subcommand, flag))
      }
    }
    // Also check rest args for things like "git checkout ."
    for (const arg of rest) {
      if (dangerousFlags.has(arg)) {
        return unsafe(`git: ${subcommand} ${arg}`, describeDestructiveFlag(subcommand, arg))
      }
    }
  }

  // Branch-gated commands: safe on feature branches, prompt on protected branches.
  // Force flags are only dangerous when targeting a protected branch.
  // A push to a protected branch is a HARD prompt: the classifier approves
  // pushes to any branch of the working repo, and a human checkpoint before
  // main/staging is the whole point of listing them. A rebase onto one is
  // routine (it is how a branch catches up) and stays a judgment call.
  // "Protected" is decided from the remote, not the branch name alone: a push
  // to `main` of a throwaway repository whose origin is a local bare
  // directory (or that lives under a temp directory) is not the checkpoint
  // the rule exists for. A GitHub remote keeps it.
  if (BRANCH_GATED_SUBCOMMANDS.has(subcommand)) {
    const branches = customProtectedBranches ?? PROTECTED_BRANCHES
    const flag = subcommand === "push" ? hardUnsafe : unsafe
    let unknownTarget: string | undefined
    for (const [i, arg] of rest.entries()) {
      const target = arg.includes(":") ? arg.split(":").pop()! : arg
      if (branches.has(target)) {
        if (subcommand === "push" && pushStaysLocal(i >= 1 ? rest[0] : undefined, flags, location)) return safe
        return flag(`git: ${subcommand} to protected branch ${target}`, `git ${subcommand} to protected branch "${target}"`)
      }
      // rest[0] is the remote; a refspec whose destination is a variable
      // nobody can read might be main.
      if (strict && subcommand === "push" && i >= 1 && target.includes("$")) unknownTarget ??= arg
    }
    if (unknownTarget && !pushStaysLocal(rest[0], flags, location)) {
      return unreadable("git: push target in a variable", `git push to a branch held in a variable hall-pass cannot read (${unknownTarget})`)
    }
    return safe
  }

  // Known safe subcommands (built-in set, plus any added via config)
  if (SAFE_SUBCOMMANDS.has(subcommand)) return safe
  if (customSafeSubcommands?.has(subcommand)) return safe

  // Unknown subcommand — prompt
  return unsafe(`git: unknown subcommand ${subcommand}`, `Unknown git subcommand "${subcommand}"`)
}

/** Human-friendly description for a destructive flag on a git subcommand. */
function describeDestructiveFlag(subcommand: string, flag: string): string {
  const key = `${subcommand} ${flag}`
  const descriptions: Record<string, string> = {
    "reset --hard": "git reset --hard discards all uncommitted changes",
    "checkout .": "git checkout . discards all unstaged changes",
    "restore .": "git restore . discards all unstaged changes",
    "clean -f": "git clean permanently deletes untracked files",
    "clean -fd": "git clean permanently deletes untracked files and directories",
    "clean -fx": "git clean permanently deletes untracked and ignored files",
    "clean -fxd": "git clean permanently deletes untracked, ignored files and directories",
    "clean -fdx": "git clean permanently deletes untracked, ignored files and directories",
    "clean -ff": "git clean permanently deletes untracked files (force)",
    "branch -D": "Force-deletes a branch regardless of merge status",
    "branch -d": "Deletes a branch",
    "branch --force": "Force-overwrites a branch",
    "stash drop": "git stash drop permanently removes stashed changes",
    "stash clear": "git stash clear permanently removes all stashed changes",
  }
  return descriptions[key] ?? `git ${subcommand} with ${flag} is destructive`
}

/**
 * Simple shell-aware tokenizer for git arguments.
 * Handles single and double quotes.
 */
function tokenize(input: string): string[] {
  const tokens: string[] = []
  let current = ""
  let inSingle = false
  let inDouble = false

  for (let i = 0; i < input.length; i++) {
    const ch = input[i]

    if (ch === "'" && !inDouble) {
      inSingle = !inSingle
    } else if (ch === '"' && !inSingle) {
      inDouble = !inDouble
    } else if (ch === " " && !inSingle && !inDouble) {
      if (current) tokens.push(current)
      current = ""
    } else {
      current += ch
    }
  }

  if (current) tokens.push(current)
  return tokens
}
