/**
 * Git command safety checker.
 *
 * Parses git commands and checks whether they're safe to auto-approve.
 * Read-only commands and safe local writes are allowed.
 * Destructive operations that can lose work are flagged.
 *
 * Returns a GitDecision — safe: true or safe: false with reason + human message.
 *
 * Three rules look past the command line at the repository it runs in (see
 * repo.ts): setting `core.hooksPath` is allowed when the value is the repo's
 * own hook directory, or /dev/null in a repository that is a throwaway whole,
 * and a push to a protected branch name is allowed when
 * the remote is a local path. A third, discarding every change, is allowed in
 * a repository that is a throwaway whole. All need to know where the command runs: the hook's cwd,
 * adjusted by any `-C`. Without that (no cwd, a `$VAR` in `-C`) the
 * conservative rule stands.
 */

import { resolve, isAbsolute, posix } from "path"
import { existsSync, statSync } from "fs"
import { isHarmlessProgram } from "./injection.ts"
import { braces, readMergeFile } from "./paths.ts"
import { gitQuery, gitTopLevel, gitRemoteUrl, isLocalRemoteUrl, isThrowawayRepository, readWorktreeSetup } from "./repo.ts"

export type GitDecision =
  | { safe: true }
  /** `hard`: prompts in every permission mode (see EvalResult in evaluate.ts). */
  | { safe: false; reason: string; message: string; hard?: boolean; unreadable?: boolean }

/** Where the git command runs. `cwd` is the hook's working directory. */
export interface GitRepo {
  cwd?: string
  /** The commands the line runs before this one, each as the words it could have (branchesStoodOn). */
  earlier?: string[][][]
  /** Each of those has worked by the time this one runs (stopsAtFailure); otherwise a switch may have failed. */
  allWorked?: boolean
  /** The repository found there now is the one the command will meet (Scope.repositoriesStay). */
  stays?: boolean
  /** A word may name other files than it seems to (Scope.groupedPatterns). */
  grouped?: boolean
}

/**
 * The directory a git command operates in, after `-C`. `dir` is undefined
 * when it cannot be known: no cwd, a placeholder (`$DIR`) in `-C`, or a
 * `--git-dir`/`--work-tree` override.
 */
interface RepoLocation {
  dir?: string
  /** A `-C` holds a `..`, which git takes from where a link leads and `dir` from where the link sits. */
  climbs?: boolean
}

/** Variables that say which repository git works in, whatever folder it stands in. */
export const NAMES_REPOSITORY = /^GIT_(?:DIR|WORK_TREE|COMMON_DIR)$/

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

/** Matches a config key that is, or is under, one of these. Written as regex pieces; keys are compared in lower case. */
const keys = (...patterns: string[]) => new RegExp(`^(?:${patterns.join("|")})`)

/** Git config keys whose value is a program git runs, or says where git finds one or pushes to. */
const EXECUTABLE_GIT_KEY = keys(
  "core\\.(?:fsmonitor|hookspath|sshcommand|editor|pager|askpass|gitproxy|alternaterefscommand)", "sequence\\.editor", "pager\\.", "alias\\.",
  "diff\\.external", "diff\\..+\\.(?:command|textconv)", "merge\\.tool", "merge\\..+\\.driver", "filter\\.", "interactive\\.difffilter",
  "(?:mergetool|difftool|browser|man)\\..+\\.(?:cmd|path)", "guitool\\..+\\.cmd", "trailer\\..+\\.(?:command|cmd)", "tar\\..+\\.command",
  "credential\\.(?:.+\\.)?helper", "gpg\\.(?:.+\\.)?program", "gpg\\.ssh\\.defaultkeycommand",
  "hook\\.", "uploadpack\\.packobjectshook", "gc\\.recentobjectshook", "submodule\\..+\\.update", "init\\.templatedir",
  "include\\.path", "includeif\\.", "remote\\.", "url\\.", "protocol\\.", "sendemail\\.", "imap\\.tunnel",
)
export const isExecutableGitKey = (key: string): boolean => EXECUTABLE_GIT_KEY.test(key.toLowerCase())

/** Keys known to run nothing. One in neither list is a judgment call. */
const PLAIN_GIT_KEY = keys(
  "(?:user|author|committer|color|column|advice|fetch|push|pull|rebase|log|status|pack|index|feature|http|transfer|branch|grep|blame|rerere|stash)\\.",
  "merge\\.(?:conflictstyle|ff|renames|renamelimit)", "diff\\.(?:algorithm|renames|renamelimit|context|noprefix|mnemonicprefix|colormoved|wserrorhighlight)",
  "init\\.defaultbranch", "commit\\.gpgsign", "tag\\.(?:gpgsign|sort)", "gc\\.(?:auto|autodetach|prune\\w*|reflog\\w*)", "safe\\.directory",
  "core\\.(?:commitgraph|quotepath|autocrlf|eol|safecrlf|filemode|ignorecase|precomposeunicode|untrackedcache|longpaths|bare|abbrev|whitespace)",
  "core\\.(?:compression|preloadindex|multipackindex|excludesfile|attributesfile|logallrefupdates)",
)

/** Keys that name a program: `true`, `cat` and the like run nothing of the agent's. */
const PROGRAM_KEY = /^(?:core\.(?:editor|pager|askpass)|sequence\.editor|pager\.)/
/** Whether setting `key` to `value` can make git run something. */
function setsProgram(key: string, value: string): boolean {
  if (PROGRAM_KEY.test(key) && isHarmlessProgram(value)) return false
  if (key === "core.fsmonitor" && /^(?:|false|true|0)$/.test(value)) return false   // on or off, git's own
  return isExecutableGitKey(key)
}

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
  let climbs = false

  // Skip git-level flags before the subcommand
  // These are flags that go between "git" and the subcommand
  while (remaining.length > 0) {
    const arg = remaining[0]!
    if (arg === "-C") {
      remaining.shift() // the flag
      const value = remaining.shift() // the directory
      // -C chains relative to the previous one, like git itself. A placeholder
      // ($DIR) means the directory cannot be known.
      climbs ||= value?.split("/").includes("..") === true
      dir = dir === undefined || value === undefined || value.includes("$") ? undefined : resolve(dir, value)
    } else if (arg === "--namespace" || arg === "--attr-source" || arg === "--super-prefix") {
      remaining.splice(0, 2)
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
    } else if (arg === "--config-env" || arg.startsWith("--config-env=")) {
      remaining.shift()
      const setting = arg === "--config-env" ? remaining.shift() : arg.slice("--config-env=".length)
      if (setting) configs.push(setting.replace(/=.*/, "=$"))
    } else if (arg.startsWith("--exec-path=")) {
      remaining.shift()
      configs.push("core.hookspath=$")   // where git finds its own programs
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

  return { subcommand, flags, rest, configs, location: { dir, climbs } }
}

/** Per-subcommand flags that take their value as the next word. */
const VALUE_FLAGS: Record<string, Set<string>> = {
  push: new Set(["-o", "--push-option", "--receive-pack", "--exec"]),
  config: new Set(["-f", "--file", "--blob", "--type", "--default", "--comment", "--url", "--value"]),
  clone: new Set(["-c", "--config", "-u", "--upload-pack", "-b", "--branch", "-o", "--origin", "--depth", "--reference", "--template", "-j"]),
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

/**
 * Whether the command surely works in a repository that is a throwaway whole:
 * it is one now, and nothing on the line may put another in its place.
 */
function inThrowawayRepository(location: RepoLocation, repo?: GitRepo, atTop = false): boolean {
  return repo?.stays === true && !location.climbs && !!location.dir && isThrowawayRepository(location.dir, atTop)
}

/**
 * Whether `core.hooksPath=/dev/null`, which runs no hooks at all, is set on a
 * repository that is a throwaway whole. Not for a push, which leaves it.
 */
function hooksOffAllowed(value: string, subcommand: string, location: RepoLocation, repo?: GitRepo): boolean {
  return value === "/dev/null" && subcommand !== "push" && inThrowawayRepository(location, repo)
}

/** Whether the command discards every change: `reset --hard`, `checkout .` or `restore .`. */
function discardsAll(subcommand: string, flags: string[], rest: string[]): boolean {
  return subcommand === "reset" ? flags.includes("--hard") : (subcommand === "checkout" || subcommand === "restore") && rest.includes(".")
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
 * repository: its remote is a local path. A copy under a temp directory is
 * no exception, since its remote may still be GitHub, and a remote that
 * cannot be resolved keeps the rule.
 */
function pushStaysLocal(remote: string | undefined, flags: string[], location: RepoLocation): boolean {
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

/** A setting nobody here knows, or can read, is a judgment call, once nothing else about the command is a stop. */
export function checkGitCommand(...asked: Parameters<typeof checkKnownSettings>): GitDecision {
  const decision = checkKnownSettings(...asked)
  if (!decision.safe && decision.hard) return decision
  const [command, ...others] = asked
  const args = typeof command === "string" ? tokenize(command) : command
  // A value with a space in it is one word in quotes, and several without: a push stops if either does.
  if (args.includes("push") && args.some((word) => /\s/.test(word))) {
    const split = checkKnownSettings(args.flatMap((word) => word.trim().split(/\s+/)), ...others)
    if (!split.safe && split.hard) return split
  }
  if (!decision.safe) return decision
  const keys = parseGitCommand(args[0] === "git" ? args.slice(1) : args).configs.map((config) => config.split("=")[0]!.toLowerCase())
  const held = asked[4] && keys.find((key) => key.includes("$"))
  if (held) return unreadable("git: -c config key in a variable", `git -c sets a config key held in a variable hall-pass cannot read (${held})`)
  const unknown = keys.find((key) => !isExecutableGitKey(key) && !PLAIN_GIT_KEY.test(key))
  return unknown === undefined ? decision : unsafe(`git: unknown -c config ${unknown}`, `git -c sets "${unknown}", which hall-pass does not know`)
}

function checkKnownSettings(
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
    if (setsProgram(key, value)) {
      if (key === "core.hookspath" && hooksOffAllowed(value, subcommand, location, repo)) continue
      const verdict = key === "core.hookspath" ? hooksPathAllowed(value, location) : { ok: false as const, why: "it can run a program" }
      if (!verdict.ok) return hardUnsafe(`git: dangerous -c config ${key}`, `git -c sets executable config key "${key}" (${verdict.why})`)
    }
  }
  const program = programOption(subcommand, flags, rest)
  if (program) return hardUnsafe(`git: ${subcommand} ${program}`, `git ${subcommand} ${program} runs a program it is given`)

  // Agents reset a throwaway copy between test runs. A form that also moves a
  // branch or forces (`checkout -B x .`) is judged as that, below.
  if (discardsAll(subcommand, flags, rest) && !forcedForm(subcommand, flags, rest) && inThrowawayRepository(location, repo, true)) return safe

  // Always destructive — prompt no matter what
  if (ALWAYS_DESTRUCTIVE.has(subcommand)) {
    const messages: Record<string, string> = {
      reset: "git reset can discard commits and staged changes",
      clean: "git clean deletes untracked files permanently",
    }
    return unsafe(`git: destructive subcommand ${subcommand}`, messages[subcommand] ?? `git ${subcommand} is destructive`)
  }

  const forced = forcedForm(subcommand, flags, rest)
  if (forced) return unsafe(`git: ${subcommand} ${forced.form}`, forced.message)

  // git config — safe for reads, dangerous for writes that set executable values
  if (subcommand === "config") {
    // git config --get, --list, --get-regexp, etc. = safe reads
    const readFlags = new Set(["--get", "--get-all", "--get-regexp", "--get-urlmatch", "--list", "-l"])
    const values = VALUE_FLAGS.config!
    if (flags.some((flag, i) => readFlags.has(flag) && !values.has(flags[i - 1] ?? "")) || rest[0] === "get" || rest[0] === "list") return safe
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
      if (setsProgram(key, value)) {
        // The repo's own hook directory, written into this repository
        // (not --global/--system/--file, which would reach every repo). git
        // takes those shortened and joined too (`--glob`, `-f<file>`), so
        // any option but the plain ones counts.
        const wide = flags.find((f) => !/^--(?:local|worktree|add|replace-all)$/.test(f))
        const verdict = key !== "core.hookspath" ? { ok: false as const, why: "it can run a program" }
          : wide ? { ok: false as const, why: `${wide} may reach beyond this repository` } : hooksPathAllowed(value, location)
        if (verdict.ok || (key === "core.hookspath" && !wide && hooksOffAllowed(value, subcommand, location, repo))) return safe
        return hardUnsafe(`git: dangerous config write ${key}`, `git config sets executable key "${key}" (${verdict.why})`)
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
  // to `main` of a repository whose origin is a local bare directory is not
  // the checkpoint the rule exists for. A GitHub remote keeps it.
  if (BRANCH_GATED_SUBCOMMANDS.has(subcommand)) {
    const branches = new Set([...PROTECTED_BRANCHES, ...(customProtectedBranches ?? [])])
    const flag = subcommand === "push" ? hardUnsafe : unsafe
    let unknownTarget: string | undefined
    const isPush = subcommand === "push"
    const words = rest.flatMap((word) => braces(word))
    const pushesAll = isPush && flags.some((f) => ["--all", "--branches", "--mirror"].includes(f))
    const refspecs = pushesAll ? [rest[0] ?? "origin", "*"] : words
    // A push that names no branch, or HEAD, goes to the branch it stands on.
    const namesNone = refspecs.length < 2 || refspecs.slice(1).some((r) => /^\+?(?:HEAD|@)$/.test(r))
    let nowhere = false   // the branch it stands on cannot be read
    // `--tags` with nothing named sends only tags; beside a branch it adds them.
    if (isPush && repo && namesNone && !(flags.includes("--tags") && refspecs.length < 2)) {
      if (refspecs.length === 0) refspecs.push("origin")
      for (const { branch, unsure } of branchesStoodOn(repo, args, location.dir)) {
        if (branch === null || (unsure && branches.has(branch))) nowhere = true
        else refspecs.push(branch)
      }
    }
    for (const [i, arg] of refspecs.entries()) {
      // `:` alone sends every branch both sides have.
      const written = /^\+?:$/.test(arg) ? "*" : (arg.includes(":") ? arg.split(":").pop()! : arg).replace(/^\+/, "").replace(/^(?:refs\/)?heads\//, "")
      const target = isPush && i >= 1 && written.includes("*") ? [...branches].find((b) => new Bun.Glob(written).match(b)) ?? written : written
      if (branches.has(target)) {
        if (isPush && pushStaysLocal(i >= 1 ? refspecs[0] : undefined, flags, location)) return safe
        return flag(`git: ${subcommand} to protected branch ${target}`, `git ${subcommand} to protected branch "${target}"`)
      }
      // rest[0] is the remote; a refspec whose destination is a variable
      // nobody can read might be main.
      if (strict && isPush && i >= 1 && target.includes("$")) unknownTarget ??= arg
    }
    if (unknownTarget && !pushStaysLocal(rest[0], flags, location)) {
      return unreadable("git: push target in a variable", `git push to a branch held in a variable hall-pass cannot read (${unknownTarget})`)
    }
    if (nowhere && !pushStaysLocal(refspecs[0], flags, location)) return unsafe("git: push from an unknown branch", "git push names no branch, and hall-pass cannot tell which one it stands on")
    return safe
  }

  // git merge-file — prints with -p, else writes its first file. Which files
  // those may be is the path check's to say (checkEveryWord), as for cp.
  // One it cannot read for certain is an unknown subcommand.
  if (subcommand === "merge-file" && !repo?.grouped && readMergeFile(["git", ...args])) return safe

  // Known safe subcommands (built-in set, plus any added via config)
  if (SAFE_SUBCOMMANDS.has(subcommand)) return safe
  if (customSafeSubcommands?.has(subcommand)) return safe

  // Unknown subcommand — prompt
  return unsafe(`git: unknown subcommand ${subcommand}`, `Unknown git subcommand "${subcommand}"`)
}

/** A form of a safe subcommand that drops work, in the spellings DESTRUCTIVE_FLAGS does not list: joined letters, short names, a forced refspec. */
function forcedForm(subcommand: string, flags: string[], rest: string[]): { form: string; message: string } | undefined {
  const letters = (wanted: RegExp) => flags.find((f) => /^-[a-zA-Z]+$/.test(f) && wanted.test(f))
  const named = (...names: string[]) => flags.find((f) => names.includes(f))
  const forms: Record<string, () => [string | undefined, string]> = {
    branch: () => [letters(/[DfMC]/), "Force-overwrites or force-deletes a branch"],
    checkout: () => [letters(/[fB]/) ?? named("--force") ?? rest.find((r) => /^:\/?$|^:\(top\)$/.test(r)), "Discards changes or moves a branch off its commits"],
    switch: () => [letters(/[fC]/) ?? named("--force", "--discard-changes", "--force-create"), "Discards changes or moves a branch off its commits"],
    restore: () => [rest.find((r) => /^:\/?$|^:\(top\)$/.test(r)), "git restore discards all unstaged changes"],
    worktree: () => [rest[0] === "remove" ? letters(/f/) ?? named("--force") : undefined, "Removes a worktree with the uncommitted work in it"],
    fetch: () => [rest.slice(1).find((r) => (letters(/f/) ?? named("--force") ? /^\+?[^:]+:(?!refs\/(?:remotes|tags)\/)./ : /^\+[^:]+:(?!refs\/(?:remotes|tags)\/)./).test(r)), "Moves a local branch off its commits"],
  }
  const [form, message] = forms[subcommand]?.() ?? []
  return form && message ? { form, message } : undefined
}

/** The option of a safe subcommand that names a program to run or a setting that does; undefined when there is none. */
function programOption(subcommand: string, flags: string[], rest: string[]): string | undefined {
  if (["fetch", "pull", "clone", "ls-remote", "push", "archive", "submodule", "remote"].includes(subcommand) && rest.some((r) => /^ext::/.test(r))) return "ext::"
  const names: Record<string, RegExp> = {
    fetch: /^--upload-p/, pull: /^--upload-p/, "ls-remote": /^--(?:upload-p|exec)/, archive: /^--exec/, push: /^--(?:receive-p|exec)/,
    clone: /^(?:-u|--upload-p|--template)/, init: /^--template/, grep: /^(?:-O.|--open-files-in-pager=)/,
  }
  const named = flags.find((f) => names[subcommand]?.test(f))
  if (named) return named.replace(/=.*/, "")
  if (subcommand !== "clone") return undefined
  return flags.find((f, i) => /^(?:-c|--config)$/.test(flags[i - 1] ?? "") && setsProgram(f.split("=")[0]!.toLowerCase(), f.slice(f.indexOf("=") + 1)))
}

/** Where a line may stand: the branch now, the one `git switch -` goes back to, and whether it stands there only if a switch failed. */
interface Stand { now: string; before: string; unsure?: boolean }
/** The branch checked out when the line starts, the one before it, and none (a detached HEAD). */
const AT_START = "HEAD", BEFORE_START = "@{-1}", NONE = ""

/**
 * The branches a push that names none could be standing on, after the
 * commands before it on the line; null among them for one nobody can read.
 */
function branchesStoodOn({ earlier = [], allWorked }: GitRepo, push: string[], dir: string | undefined): Array<{ branch: string | null; unsure?: boolean }> {
  const folder = (args: string[]) => parseGitCommand(args, { cwd: "/" }).location.dir
  const here = folder(push)
  let stands: Stand[] = [{ now: AT_START, before: BEFORE_START }]
  for (const ways of earlier) {
    const next = ways.flatMap((words) => stands.flatMap((stand) => {
      // Another folder may be another repository, or the same one.
      if (/^(?:cd|pushd|popd)$/.test(words[0]!)) return [stand, { now: AT_START, before: BEFORE_START }]
      if (words[0] !== "git") return [stand]
      const after = standsAfter(words.slice(1), stand, dir)
      if (folder(words.slice(1)) !== here) return [stand, ...after]
      return allWorked || after.includes(stand) ? after : [...after, { ...stand, unsure: true }]
    }))
    stands = [...new Map(next.map((s) => [`${s.now}\n${s.before}\n${s.unsure ?? false}`, s])).values()]
    // Too many to follow: the rest are branches nobody has read.
    if (stands.length > 64) stands = [...stands.slice(0, 64), { now: "$", before: "$" }]
  }
  const read = (name: string): string | null => {
    if (name === AT_START) return dir ? gitQuery(dir, ["symbolic-ref", "--short", "HEAD"]) : null
    if (name === BEFORE_START) return dir ? gitQuery(dir, ["rev-parse", "--abbrev-ref", BEFORE_START]) : null
    return /[$\s]/.test(name) ? null : name   // a value with a space in it splits into more words
  }
  return stands.filter((s) => s.now !== NONE).map((s) => ({ branch: read(s.now), unsure: s.unsure }))
}

/** Where one git command leaves the line; more than one place when hall-pass cannot say which. */
function standsAfter(args: string[], stand: Stand, dir: string | undefined): Stand[] {
  const { subcommand, flags, rest } = parseGitCommand(args)
  const to = (now: string): Stand => ({ now, before: stand.now })
  const last = rest.at(-1)
  if (subcommand === "rebase" && rest.length >= 2) return [stand, to(last!)]   // `git rebase <upstream> <branch>`
  if (subcommand === "branch" && last && flags.some((f) => /^(?:-[mM]|--move)$/.test(f))) return rest.length === 1 ? [{ ...stand, now: last }] : [stand, { ...stand, now: last }]
  if (subcommand === "symbolic-ref" && rest[0] === "HEAD" && rest[1]) return [to(rest[1].replace(/^refs\/heads\//, ""))]
  if (subcommand !== "checkout" && subcommand !== "switch") return [stand]

  const attached = flags.map((f) => f.match(/^-[bBcC](.+)$/)?.[1]).find((name) => name !== undefined)
  if (attached) return [to(attached)]
  const creates = flags.some((f) => /^(?:-[bBcC]|--create|--force-create|--orphan)$/.test(f))
  if (creates) return [to(rest[0] ?? flags.at(-1)!)]
  if (args.at(-1) === "-" || rest[0] === BEFORE_START) return [to(stand.before)]
  if (flags.includes("--detach") || (subcommand === "switch" && flags.includes("-d"))) return [to(NONE)]
  // `git checkout [<commit>] [--] <files>` changes files, not the branch.
  if (rest.length !== 1 || args.includes("--") || flags.includes("-p") || flags.includes("--patch")) return [stand]
  const name = rest[0]!
  if (flags.some((f) => /^(?:-t|--track)/.test(f))) return [to(name.replace(/^[^/]*\//, ""))]
  if (subcommand === "switch" || name.includes("$") || !dir) return subcommand === "checkout" && /[./]/.test(name) ? [stand, to(name)] : [to(name)]
  if (["heads", "remotes/origin"].some((kind) => gitQuery(dir, ["rev-parse", "--verify", "-q", `refs/${kind}/${name}`]))) return [to(name)]
  // Not a branch yet: a file, or a branch an earlier command makes or fetches.
  return [/[./]/.test(name) || existsSync(resolve(dir, name)) ? stand : { ...stand, unsure: true }, to(name)]
}

/** The git commands run inside the one read as `ways`, without that one, which the line's own list already holds. */
export function ranBeside(ran: string[][][], ways: string[][]): string[][][] {
  const own = new Set(ways.map((words) => words.join("\0")))
  return ran.filter((entry) => !entry.some((words) => own.has(words.join("\0"))))
}

/** The commands a git line runs by itself: `rebase --exec` as a script, `bisect run` as words. */
export function gitRuns(args: string[]): { scripts: string[]; command?: string[] } {
  const scripts: string[] = []
  const rebase = args.indexOf("rebase")
  for (let i = rebase + 1; rebase > 0 && i < args.length; i++) {
    const m = args[i]!.match(/^(?:-x|--ex\w*)(?:=([^]*))?$/) ?? args[i]!.match(/^-x([^]+)$/)
    if (m) scripts.push(m[1] ?? args[++i] ?? "")
  }
  const bisect = args.indexOf("bisect")
  return { scripts, ...(bisect > 0 && args[bisect + 1] === "run" && args[bisect + 2] && { command: args.slice(bisect + 2) }) }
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
