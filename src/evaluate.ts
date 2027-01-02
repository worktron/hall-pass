/**
 * Unified recursive command evaluation.
 *
 * Every command — top-level and recursive (find -exec, xargs) — flows
 * through `evaluateBashCommand`. This replaces the scattered checks in
 * hook.ts with a single pipeline:
 *
 *   1. unwrapCommand()                     — nohup, nice, timeout, metamax's heavy-run.sh
 *   2. check env vars (DANGEROUS_ENV_VARS) — LD_PRELOAD etc.
 *   3. checkCommandFeedback(cmd, pipeline) — per-command feedback rules
 *   4. path check (only PATH_AWARE cmds)   — cat, rm, cp, mv, chmod...
 *   5. SAFE_COMMANDS || configSafe         — auto-approve
 *   5b. throwawayRm / repositoryScript   — rm judged by its targets, a shell by its file
 *   6. INSPECTORS[name]?                   — git, find, xargs, sed, docker, DB...
 *        └─ may call ctx.evaluate() for sub-commands → full recursion
 *   7. unknown → prompt
 */

import { basename, dirname, resolve, isAbsolute } from "path"
import { lstatSync, statSync } from "fs"
import type { CommandInfo } from "./parser.ts"
import { expandTilde, type HallPassConfig } from "./config.ts"
import { isInsideScratchDir, isScratchDir, gitTracksFile } from "./repo.ts"
import { SAFE_COMMANDS, DANGEROUS_COMMANDS, DB_CLIENTS, DANGEROUS_ENV_VARS, PIPE_SHELLS } from "./safelist.ts"
import { INSPECTORS, named, readShellOptions, ignoresPipedInput } from "./inspectors.ts"
import { unwrapCommand } from "./wrappers.ts"
import { isPathAwareCommand, checkCommandPaths, checkEveryWord, checkFilePath, checkNamedFiles, type PathDecision } from "./paths.ts"
import { injectsCode, isInteractive } from "./injection.ts"
import { checkCommandFeedback } from "./feedback.ts"
import { rootScope, landingsIn, throughMadeLink, type Scope } from "./places.ts"
import { isPublishingScript, runsItsArguments } from "./metamax-scripts.ts"
import { extractSqlFromArgs, isSqlReadOnly } from "./sql.ts"
import { detectExfilAddress } from "./network.ts"

export type EvalResult =
  /**
   * `grant` marks an allow that a setting in the user's own config gave
   * (`[op] readable_references`): decide.ts reports its reason for the line
   * instead of "all commands safe", so the setting shows where it acted.
   */
  | { decision: "allow"; reason: string; grant?: boolean }
  /**
   * `hard` marks a prompt that stands in every permission mode: protected
   * paths, code injection, pushes to protected branches. Every other prompt
   * is a judgment call about intent, and in a mode where Claude Code has its
   * own reviewer (auto mode's classifier) decide.ts hands it over instead of
   * forcing the user to answer — see DEFER_MODES there.
   */
  /**
   * `unreadable` marks the judgment call strictPlaceholders adds: a protected
   * check met a value nobody can read.
   */
  | { decision: "prompt"; reason: string; message: string; hard?: boolean; unreadable?: boolean; advice?: string }
  /** `form` marks a command hall-pass knows, in a form it does not allow (`tmux kill-server`): a variable that could make an allowed line one of these makes it unknown (decide.ts). */
  | { decision: "pass"; reason: string; form?: boolean; advice?: string }
  /** `advice` above is the same suggestion, on a command that something else has to approve. */
  | { decision: "feedback"; suggestion: string }

export interface EvalContext {
  config: HallPassConfig
  configSafe: Set<string>
  dbClients: Set<string>
  protectedBranches?: Set<string>
  safeSubcommands?: Set<string>
  shfmtBin: string
  /** Where the command runs (the hook's cwd); git rules that look at the repository use it. */
  cwd?: string
  /**
   * Where relative paths land and whether `$TMPDIR` is the hook's, given the
   * `cd`s and TMPDIR writes around the command (places.ts). throwawayRm and
   * repositoryScript read it instead of `cwd`.
   */
  scope: Scope
  pipelineCommands: CommandInfo[]
  /** The commands before this one, each as the words it could have; git reads the branch they leave the line on. */
  earlier: string[][][]
  /** Each of those has worked by the time this one runs (stopsAtFailure). */
  allWorked?: boolean
  /** The git commands run by or inside the current one (`bash -c`, `env`), each beside nothing at all: it may not have worked. */
  ranInside: string[][][]
  /**
   * Set when the words have had every value the line can pin down substituted
   * in (decide.ts). A `$` left in a word a protected check reads (a path
   * argument, a push target, a git config key) is then a value nobody can
   * read, and the check makes it a judgment call instead of passing it.
   */
  strictPlaceholders?: boolean
  /** Set inside a `bash -c` or `eval` script: its variables' values were not worked out, so no value check follows the rule that reads one. */
  nested?: boolean
  /** The functions the line defines: a call of one that functions.ts could not follow is unknown, whatever command its name also is. */
  functions: ReadonlySet<string>
  /** The line sets GIT_DIR or another variable of NAMES_REPOSITORY, so a git command may be about any repository. */
  gitMoved?: boolean
  /** Whether the line may set ENV, and the interactive shell on it that would run the file ENV names. Shared with the scripts inside it. */
  startupFile: { maySet: boolean; shell?: string }
  /** How many more scripts inside the line hall-pass reads before it asks. Shared like the one above. */
  scripts: { left: number }
  evaluate: (cmd: CommandInfo) => EvalResult
  /** The same context for commands that run in another scope: a `bash -c` script, `eval`, `find -execdir`. */
  within: (scope: Scope, commands?: CommandInfo[]) => EvalContext
}

/**
 * Create an evaluation context with a self-referential evaluate closure.
 */
export function createEvalContext(
  config: HallPassConfig,
  pipelineCommands: CommandInfo[],
  shfmtBin: string = "shfmt",
  cwd?: string,
  scope: Scope = rootScope(cwd),
): EvalContext {
  const configSafe = new Set(config.commands.safe)
  const dbClients = new Set([...DB_CLIENTS, ...config.commands.db_clients])
  const protectedBranches = config.git.protected_branches.length > 0
    ? new Set(config.git.protected_branches)
    : undefined
  const safeSubcommands = config.git.safe_subcommands.length > 0
    ? new Set(config.git.safe_subcommands)
    : undefined

  const ctx: EvalContext = {
    config,
    configSafe,
    dbClients,
    protectedBranches,
    safeSubcommands,
    shfmtBin,
    cwd,
    scope,
    pipelineCommands,
    earlier: [],
    ranInside: [],
    functions: new Set(),
    startupFile: { maySet: false },
    scripts: { left: 600 },
    evaluate: (cmd) => evaluateBashCommand(cmd, ctx),
    within: (inner, commands) => scopedContext(ctx, inner, commands),
  }

  return ctx
}

function scopedContext(outer: EvalContext, scope: Scope, commands: CommandInfo[] = []): EvalContext {
  const ctx: EvalContext = {
    ...outer,
    scope,
    pipelineCommands: [...outer.pipelineCommands, ...commands],
    nested: true,
    evaluate: (cmd) => evaluateBashCommand(cmd, ctx),
    within: (inner, more) => scopedContext(ctx, inner, more),
  }
  return ctx
}

/**
 * Evaluate a single command through the full pipeline.
 * Called for top-level commands and recursively for sub-commands.
 */
export function evaluateBashCommand(rawCmdInfo: CommandInfo, ctx: EvalContext): EvalResult {
  let unknownPath: string | undefined
  const result = evaluateSteps(rawCmdInfo, ctx, (arg) => { unknownPath = arg })
  // A path held in an unreadable variable only stops a command that would
  // otherwise go through; every other verdict already involves a review.
  if (unknownPath && (result.decision === "allow" || result.decision === "feedback")) {
    const name = unwrapCommand(rawCmdInfo, ctx.scope).name
    return {
      decision: "prompt",
      reason: `path-unknown: ${name} ${unknownPath}`,
      message: `"${name}" uses a path held in a variable hall-pass cannot read (${unknownPath})`,
      unreadable: true,
    }
  }
  const { name, path, expanded, program } = rawCmdInfo
  if (!expanded && !program && path === undefined && ctx.functions.has(name) && (result.decision === "allow" || result.decision === "feedback")) return { decision: "pass", reason: `unknown: ${name}`, form: true }
  return result
}

function evaluateSteps(rawCmdInfo: CommandInfo, ctx: EvalContext, onUnknownPath: (arg: string) => void): EvalResult {
  // 1. Unwrap transparent wrappers (nohup, nice, timeout, metamax's heavy-run
  //    script). First, so `bash scripts/heavy-run.sh <command>` is judged by
  //    the command; repositoryScript refuses a heavy-run.sh left wrapped.
  const cmdInfo = unwrapCommand(rawCmdInfo, ctx.scope)
  const { name } = cmdInfo

  // 1b. A shell a wrapper hands piped input to (`curl … | heavy-run.sh bash`)
  //     runs it as code: the same hard stop decide.ts gives `curl … | bash`,
  //     which reads the pipe target's own name and so sees only the wrapper.
  if (cmdInfo.stdinFromPipe && runsItsInput(cmdInfo) && !ignoresPipedInput(cmdInfo, ctx.scope)) return pipedInto(name)

  // 2. Check env var assignments for dangerous variables
  for (const assign of cmdInfo.assigns) {
    // In front of `read`, IFS changes only how that one read splits its input.
    if (assign.name === "IFS" && name === "read" && cmdInfo.path === undefined) continue
    const loadsCode = injectsCode(assign.name, assign.value)
    if (loadsCode || DANGEROUS_ENV_VARS.has(assign.name)) {
      return {
        decision: "prompt",
        reason: `dangerous env: ${assign.name}`,
        message: `Sets dangerous variable "${assign.name}"`,
        hard: loadsCode,
      }
    }
  }

  const service = detectExfilAddress(name, cmdInfo.args)
  if (service) return { decision: "prompt", reason: `exfil: ${service}`, message: `Command targets known data-exfiltration service "${service}"`, hard: true }

  // 3. Path checking (only for commands whose positional args are file paths)
  if (isPathAwareCommand(name)) {
    let pathDecision = checkCommandPaths(cmdInfo, ctx.config, ctx.strictPlaceholders, ctx.scope)
    // cp only reads its source: `cp .env /tmp/x.backup` is the read `cat .env` is.
    if (!pathDecision.allowed && name === "cp") pathDecision = copyToThrowaway(cmdInfo, ctx) ?? pathDecision
    if (!pathDecision.allowed) {
      return { decision: "prompt", reason: `path-blocked: ${name} ${pathDecision.reason}`, message: `"${name}" targets ${pathDecision.reason}`, hard: true }
    }
    if (pathDecision.unknown) onUnknownPath(pathDecision.unknown)
  } else {
    const pathDecision = checkEveryWord(cmdInfo, ctx.config, ctx.scope)
    if (!pathDecision.allowed) {
      return { decision: "prompt", reason: `path-blocked: ${name} ${pathDecision.reason}`, message: `"${name}" is given ${pathDecision.reason}`, hard: true }
    }
  }

  // 4. Per-command feedback rules
  const feedback = checkCommandFeedback(cmdInfo, ctx.pipelineCommands)
  if (feedback) {
    // Advice, not approval: the code it advises on is still judged.
    const judged = INSPECTORS[name]?.(cmdInfo, ctx)
    if (judged?.decision === "prompt" || judged?.decision === "pass") return { ...judged, advice: feedback }
    return { decision: "feedback", suggestion: feedback }
  }

  // 4a. A program run from a folder no install puts programs in is not the
  //     program its name says (`/tmp/x/grep`), and an option that runs a
  //     program makes a safe one unsafe: no opinion on either.
  if (cmdInfo.path !== undefined && !isInstalled(cmdInfo.path, ctx.scope)) return { decision: "pass", reason: `unknown: ${cmdInfo.path}` }
  const runsProgram = RUNS_A_PROGRAM[name]
  const option = runsProgram && cmdInfo.args.slice(1).find((a) => runsProgram.test(a))
  if (option) return { decision: "pass", reason: `unknown: ${name} ${option.split("=")[0]}` }
  const runner = runnerCommand(cmdInfo)
  if (runner) return ctx.evaluate(named(runner, cmdInfo.assigns, cmdInfo))
  // Options in front of a command no rule names: nobody here can say which word it is.
  const plain = RUNNERS[name]
  if (plain && !plain.runs && plain.verb.test(cmdInfo.args[1] ?? "") && cmdInfo.args[plain.words]?.startsWith("-")) return { decision: "pass", reason: `unknown: ${name} ${cmdInfo.args[1]}` }

  // 4b. metamax's scripts that push, merge or open a pull request wait for
  //     the user's yes, so bun, safe for any other file, does not run one
  //     unasked (`bun "$LANDING_SCRIPTS/open-pr.ts" …`, metamax-scripts.ts).
  if (name === "bun") {
    const file = cmdInfo.args.slice(1).find(isPublishingScript)
    if (file !== undefined) {
      return { decision: "prompt", reason: `bun: publishing script ${file}`, message: `"${file.split("/").pop()}" pushes, merges or opens a pull request, which waits for the user's yes` }
    }
  }

  // bun and deno are safe for a file, as node is; code on the line, or sent to them, is a judgment call for all three.
  if (name === "bun" || name === "deno") {
    const words = cmdInfo.args.slice(1)
    const front = mayStart(words).map((i) => words[i]!)
    if (front.some((a) => (name === "bun" ? /^(?:-e|-p|--eval|--print)(?:=|$)/ : /^eval$/).test(a))) return { decision: "prompt", reason: `${name}: inline code`, message: `"${name}" runs code written on the line` }
    const program = words.find((a) => a !== "run" && (a === "-" || !a.startsWith("-"))) ?? ""
    if (program.startsWith("<(") || (cmdInfo.stdinFromPipe && /^(?:-|\/dev\/(?:stdin|fd\/0))$/.test(program))) return { decision: "prompt", reason: `${name}: program from stdin`, message: `"${name}" is running a program supplied on standard input` }
  }

  // 4c. A package put on, or taken off, a public registry.
  const PUBLISHES = /^(?:publish|unpublish|deprecate)$/
  // A word after an option may be its value (`npm --access public publish`, `npm -w app publish`).
  const verb = cmdInfo.args.slice(1).filter((a, i) => !a.startsWith("-") && (/^(?:run|exec)$/.test(a) || PUBLISHES.test(a) || !/^(?:--.|-[wFC]$)/.test(cmdInfo.args[i]!)))
  if (name === "yarn") verb.splice(0, verb[0] === "workspace" || verb[0] === "workspaces" ? 2 : 0)   // `workspace app`, `workspaces foreach`
  const task = name === "yarn" && verb[0] === "npm" ? verb[1] : verb[0]
  if (/^(?:npm|pnpm|yarn|bun)$/.test(name) && PUBLISHES.test(task ?? "")) {
    return { decision: "prompt", reason: `${name}: ${task}`, message: `"${name} ${task}" changes what a public registry serves` }
  }

  if (PIPE_SHELLS.has(name) && isInteractive(cmdInfo.args)) ctx.startupFile.shell ??= name

  // 5. Safe commands — auto-approve
  if (SAFE_COMMANDS.has(name) || ctx.configSafe.has(name)) {
    return { decision: "allow", reason: `safe: ${name}` }
  }

  // 5b. Two rules that refine the prompts below by reading the operands:
  //     rm on throwaway paths, a shell running the repository's own script.
  //     Each allows or stays silent, so the messages below are unchanged.
  if (name === "rm") {
    const refined = throwawayRm(cmdInfo, ctx)
    if (refined) return refined
  } else if (SCRIPT_SHELLS.has(name)) {
    const refined = repositoryScript(cmdInfo, ctx)
    if (refined) return refined
  }

  // 6. Named inspectors (git, find, xargs, sed, docker, etc.)
  const inspector = INSPECTORS[name]
  if (inspector) {
    return inspector(cmdInfo, ctx)
  }

  // DB clients (built-in + config-added) get SQL inspection
  if (ctx.dbClients.has(name)) {
    // MySQL reads \' inside a string as a quote, which the parser does not.
    if (name === "mysql" && [...cmdInfo.args, cmdInfo.stdin ?? ""].some((a) => a.includes("\\"))) return { decision: "prompt", reason: "db client: mysql", message: "mysql reads a backslash as an escape hall-pass cannot follow" }
    return dbClientInspect(cmdInfo)
  }

  // 7. Dangerous commands — always prompt
  if (cmdInfo.stdinFromPipe && (name === "sudo" || name === "doas")) {
    const shell = sudoCommand(cmdInfo.args)[0]?.split("/").pop()
    if (shell && PIPE_SHELLS.has(shell)) return pipedInto(`${name} ${shell}`)
  }
  if (cmdInfo.fetched && (name === "sudo" || name === "doas")) {
    const words = sudoCommand(cmdInfo.args)
    const judged = words.length > 0 ? ctx.evaluate(named(words, [], cmdInfo)) : undefined
    if (judged?.decision === "prompt" && judged.hard) return judged
  }
  if (DANGEROUS_COMMANDS.has(name)) {
    return { decision: "prompt", reason: `dangerous: ${name}`, message: `"${name}" is a destructive command` }
  }

  // 8. A command named by a variable nobody can read (`$OP read op://…`)
  //    that is handed a 1Password address: it could be op reading any
  //    vault, out of the op inspector's sight, so it is the same hard stop.
  if (name.includes("$") && cmdInfo.args.slice(1).some((a) => a.includes("op://"))) {
    return { decision: "prompt", reason: "op: command held in a variable", message: `"${name}" is held in a variable hall-pass cannot read and is given a 1Password address; it asks every time`, hard: true }
  }

  // 9. A function of the line: what it runs is judged beside it (functions.ts).
  if (rawCmdInfo.expanded && name === rawCmdInfo.name) return { decision: "allow", reason: `function: ${name}` }

  // 10. Unknown command → pass (no opinion, let Claude Code decide)
  return { decision: "pass", reason: `unknown: ${name}` }
}

const pipedInto = (what: string): EvalResult =>
  ({ decision: "prompt", reason: `pipe to ${what}`, message: `Piping into "${what}" executes arbitrary piped content as code`, hard: true })

/** Whether a command that is piped into runs what it reads: a shell, or `source /dev/stdin`. */
function runsItsInput({ name, args }: CommandInfo): boolean {
  if (name === "source" || name === ".") return /^(?:\/dev\/(?:stdin|fd\/0)|-)$/.test(args[1] ?? "")
  // `eval "$x"` runs its words; only a bare one is left with the pipe.
  return PIPE_SHELLS.has(name) && !(name === "eval" && args.length > 1)
}

/** The command sudo or doas runs, past its options and assignments. */
function sudoCommand(args: string[]): string[] {
  for (let i = 1; i < args.length; i++) {
    const arg = args[i]!
    if (/^-[ugpCDhRTUrtc]$|^--(?:user|group|prompt|chdir|host|chroot|role|type|other-user|close-from|command-timeout)$/.test(arg)) i++
    else if (!arg.startsWith("-") && !/^\w+=/.test(arg)) return args.slice(i)
  }
  return []
}

/**
 * Where installs put programs. A path outside these, `/tmp/x/grep` or
 * `./grep`, names a file anyone could have written, so the name it ends in
 * says nothing about what it does. A path that starts with a variable was
 * judged by what the variable holds.
 */
const INSTALL_FOLDERS = [
  /^\/(?:bin|sbin|usr|opt|nix|Applications|System|Library)\//,
  // Under the home folder: version managers, caches, Xcode's tools.
  /\/\.(?:bun|local|cargo|deno|volta|fnm|nvm|rbenv|pyenv|asdf|mise|go|railway|metamax)\//,
  /\/(?:Library|Caches|Developer|share|installs|shims)\//,
  // A project's own tools: node_modules/.bin, a Python environment.
  /\/\.bin\//, /\/\.?venv[\w.-]*\/bin\//,
]
/** A project's bin/ counts too, but nothing in a temp folder does, wherever the line moved to. */
const isInstalled = (path: string, scope: Scope): boolean => {
  if (path.startsWith("$")) return true
  const full = expandTilde(path)
  const places = isAbsolute(full) ? ["/"] : scope.places ?? []
  if (places.some((place) => isScratchDir(dirname(resolve(place, full))))) return false
  // Only the path as written: the project itself may sit under ~/.local.
  return [...INSTALL_FOLDERS, /\/bin\/[\w-]+$/].some((folder) => folder.test(isAbsolute(full) ? full : `/${full}`))
}

/** Options of safe commands that name a program to run. */
const RUNS_A_PROGRAM: Record<string, RegExp> = {
  tar: /^--(?:to-command|checkpoint-action|use-compress-program|rsh-command|info-script|new-volume-script)|^-I/,
  zip: /^-TT|^--unzip-command/,
  sort: /^--compress-program/,
  rg: /^--(?:pre|hostname-bin)(?:=|$)/,
  less: /^\+.*!/,
}

/** Commands hall-pass has a rule for, wherever they stand. */
const RULED = /^(?:rm|python3?|bash|sh|zsh|git|node|perl|psql|mysql|sqlite3)$/

/** Tools that run another command, how many words come before it, and, in `runs`, the commands looked for when the rest is a project's own. */
const RUNNERS: Record<string, { verb: RegExp; words: number; runs?: RegExp }> = {
  uv: { verb: /^run$/, words: 2, runs: RULED },
  cmake: { verb: /^-E$/, words: 2, runs: /^(?:rm|remove|remove_directory|env|time|chdir)$/ },
  mise: { verb: /^(?:exec|x)$/, words: 2 },
  fnm: { verb: /^exec$/, words: 2 },
  volta: { verb: /^run$/, words: 2 },
  asdf: { verb: /^exec$/, words: 2 },
  direnv: { verb: /^exec$/, words: 3 },
}

/** Where a tool's own command may start: up to the first word that is neither an option nor, coming after one, perhaps its value. */
function mayStart(words: string[]): number[] {
  const end = words.findIndex((word, i) => !word.startsWith("-") && !words[i - 1]?.startsWith("-"))
  return words.slice(0, end < 0 ? words.length : end + 1).map((_, i) => i)
}

/** The command a version manager runs: `mise exec node@22 -- npm test`; null when it runs none. */
function runnerCommand({ name, args }: CommandInfo): string[] | null {
  const runner = RUNNERS[name]
  if (!runner?.verb.test(args[1] ?? "")) return null
  const dashes = args.indexOf("--")
  let command = args.slice(dashes > 0 ? dashes + 1 : runner.words)
  // An option in front (`fnm exec --using 22 git …`) may take a value: the command is the first word with a rule.
  const runs = runner.runs ?? (command[0]?.startsWith("-") ? RULED : undefined)
  if (runs) {
    const at = mayStart(command).find((i) => runs.test(command[i]!.split("/").pop()!))
    if (at === undefined) return null
    command = command.slice(at)
    if (name === "cmake" && command[0]!.startsWith("remove")) command[0] = "rm"
  }
  return command.length > 0 && !command[0]!.startsWith("-") ? command : null
}

/** Characters the shell would still expand, or that the parser left as a placeholder: no rule here can place such a path. */
const UNRESOLVABLE_PATH = /[*?\[\]{}$`]/

/** True when a path has a `..` segment: it may climb out of wherever its prefix put it. */
function climbsOut(path: string): boolean {
  return path.split("/").includes("..")
}

/**
 * `rm` judged by its targets rather than its name. Allowed when every
 * target is a literal path that lands strictly inside a throwaway root
 * (isInsideScratchDir: the OS tmpdir, $TMPDIR, /tmp, /var/folders, a
 * `scratchpad` directory) with no `..` segment; `-r` and `-f` change
 * nothing. A relative path has to land there from every directory the
 * line could be in (ctx.scope.places: the hook's cwd and each `cd` target).
 * `$TMPDIR/x` is read with the hook's own TMPDIR, since the command's shell
 * inherits the same one, unless the line may set TMPDIR itself. A bare
 * `rm -rf`, a root itself (`rm -rf /tmp`), a glob, any other variable, a
 * relative path after a `cd` that cannot be placed or with no cwd, a path
 * below a link the line makes (throughMadeLink), or a target anywhere else
 * keeps the dangerous-command prompt. A variable
 * the line itself set to a literal path (`S=/tmp/x; rm -rf $S`) arrives as
 * that path, which vars.ts allows only when nothing else on the line can
 * change it.
 */
function throwawayRm(cmdInfo: CommandInfo, ctx: EvalContext): EvalResult | null {
  const targets: string[] = []
  let optionsDone = false
  for (const arg of cmdInfo.args.slice(1)) {
    if (!optionsDone && arg === "--") { optionsDone = true; continue }
    if (!optionsDone && arg.startsWith("-") && arg !== "-") continue
    targets.push(arg)
  }
  if (targets.length === 0) return null
  // A link the line makes could lead out of the throwaway folder.
  if (targets.some((t) => throughMadeLink(t, ctx.scope))) return null

  for (const raw of targets) {
    let target = raw
    if (target.startsWith("=")) return null   // zsh reads `=ls` as the path of ls
    if (target === "$TMPDIR" || target.startsWith("$TMPDIR/")) {
      const tmp = process.env.TMPDIR
      if (!tmp || !ctx.scope.tmpdirTrusted) return null
      target = tmp.replace(/\/+$/, "") + target.slice("$TMPDIR".length)
    }
    if (UNRESOLVABLE_PATH.test(target) || climbsOut(target)) return null
    target = expandTilde(target)
    const landings = isAbsolute(target) ? [target] : ctx.scope.places?.map((place) => resolve(place, target))
    if (!landings || !landings.every((path) => isInsideScratchDir(path))) return null
  }
  return { decision: "allow", reason: "rm: throwaway paths" }
}

/**
 * `cp <file> <temp file>` judged as a read of the first, so `cp .env
 * /tmp/x.backup` is the read `cat .env` is. Null keeps the plain check,
 * every path as a write: any other shape, a target that is not strictly
 * inside a throwaway folder (isInsideScratchDir), a folder that is there,
 * since the copy then keeps the source's name, and a line that makes a link,
 * which could lead out of the throwaway folder.
 */
function copyToThrowaway(cmdInfo: CommandInfo, ctx: EvalContext): PathDecision | null {
  if (ctx.nested || ctx.pipelineCommands.some((c) => c.name === "ln")) return null
  const words = cmdInfo.args.slice(1)
  while (words[0] !== undefined && /^-[finpvX]+$/.test(words[0])) words.shift()
  if (words.length !== 2 || words[0]!.startsWith("-") || words[1]!.startsWith("-")) return null
  // A source nobody can read may be any file: the plain check stays.
  if (ctx.strictPlaceholders && words[0]!.includes("$")) return null
  const [source, target] = words as [string, string]
  const landings = landingsIn(target, ctx.scope)
  if (!landings || /(?:^|\/)\.?$/.test(target) || !landings.every((path) => isInsideScratchDir(path) && !isFolder(path))) return null
  // `mkdir -p /tmp/new/a && cp .env /tmp/new` copies into the folder it just made.
  const makesFolder = ctx.pipelineCommands.some((c) => (c.name === "mkdir" || c.name === "git") &&
    c.args.slice(1).some((a) => landingsIn(a, ctx.scope)?.some((made) => landings.some((path) => made === path || made.startsWith(path + "/")))))
  if (makesFolder) return null
  const read = checkNamedFiles(source, "read", ctx.config, ctx.scope)
  if (!read.allowed) return read
  return landings.map((path) => checkFilePath(path, "write", ctx.config)).find((d) => !d.allowed) ?? read
}

function isFolder(path: string): boolean {
  try { return statSync(path).isDirectory() } catch { return false }
}

const SCRIPT_SHELLS = new Set(["sh", "bash", "zsh"])

/**
 * `bash <file>` (`sh`, `zsh`) judged by the file it runs. Allowed when the
 * file is a regular file its repository tracks (gitTracksFile), named by a
 * literal path with no `..` segment, and is not itself a symlink (git never
 * tracks a path through one, so the file is in the tree). Running the repository's own script by name is the same act as
 * `./scripts/x.sh`, which the safelist never asked about. A `-c` string, a
 * script on stdin (`bash -`, a heredoc, a pipe), an option readShellOptions
 * does not read (`--rcfile x`), an untracked file, a file
 * outside the repository, or no cwd stays with the shell inspector. A
 * relative path has to name such a file from every directory the line could
 * be in (ctx.scope.places), so `cd /tmp/x && bash scripts/y.sh` is judged
 * by /tmp/x/scripts/y.sh. An absolute one is judged by the repository that
 * holds it, wherever the line stands: `cd <repo> && bash x.sh` was already
 * allowed, so typing the path out changes nothing. A leading
 * `$METAMAX_HOME` reads as the hook's own value (scope.metamaxHome, null
 * when the line may set it), so metamax's review and verify scripts count
 * as the tracked files they are. metamax's scripts that push, merge or open
 * a pull request (isPublishingScript) never pass here: publishing waits for
 * the user's yes, and auto mode's reviewer, which reads the conversation, is
 * the check that an agent had it.
 */
function repositoryScript(cmdInfo: CommandInfo, ctx: EvalContext): EvalResult | null {
  const run = readShellOptions(cmdInfo.args)
  if (run === "unclear" || !("file" in run) || !run.file) return null
  const home = ctx.scope.metamaxHome
  const script = home ? run.file.replace(/^\$(?:METAMAX_HOME(?!\w)|\{METAMAX_HOME\})(?=\/)/, () => home) : run.file
  // metamax's heavy-run, gate-slot and no-screen scripts run their arguments
  // as a command, so tracking says nothing about what they will run. A
  // recognized heavy-run.sh was unwrapped in step 1 and its command judged;
  // one that reaches here was not recognized (METAMAX_HOME unknown, or the
  // line may change it).
  if (runsItsArguments(script)) return null
  if (UNRESOLVABLE_PATH.test(script) || climbsOut(script)) return null
  if (script.startsWith("~") || script.startsWith(":")) return null   // not a plain path, or pathspec magic
  if (isPublishingScript(script)) return null
  const checks: Array<[dir: string, path: string]> | undefined = isAbsolute(script)
    ? [[dirname(script), `./${basename(script)}`]]   // `./`: a name starting with `:` is not pathspec magic
    : ctx.scope.places?.map((place) => [place, script])
  if (!checks) return null
  for (const [dir, path] of checks) {
    if (!gitTracksFile(dir, path)) return null
    try {
      if (!lstatSync(resolve(dir, path)).isFile()) return null
    } catch {
      return null
    }
  }
  return { decision: "allow", reason: `${cmdInfo.name}: repository script ${run.file}` }
}

/**
 * Generic DB client inspector — extracts SQL and checks read-only.
 *
 * SQL reaches a client two ways: inline on the command line (`-c`, `-e`, a
 * positional) or on standard input, which in practice means a heredoc:
 *
 *   psql "$DB" -X <<'EOF'
 *   select ... ;
 *   EOF
 *
 * Only the first was ever read. A heredoc is a redirect rather than an
 * argument, so extractSqlFromArgs returned null and every such command
 * prompted — not because the SQL looked risky, but because nothing looked
 * at it. Heredoc SQL is now checked by the same read-only rules.
 *
 * Both sources are checked when both are present.
 */
function dbClientInspect(cmdInfo: CommandInfo): EvalResult {
  const { name, args, stdin } = cmdInfo
  const inlineSql = extractSqlFromArgs(name, args)

  // What a command prints goes into the SQL when the line runs, a quote that ends the string included.
  if (inlineSql?.includes("$(...)")) return { decision: "prompt", reason: `db client: ${name}`, message: `"${name}" runs SQL a command writes` }

  const sources = [inlineSql, stdin].filter((s): s is string => s !== null && s !== undefined)
  if (inlineSql !== undefined && sources.length > 0 && sources.every(isSqlReadOnly)) {
    return { decision: "allow", reason: `db read-only: ${name}` }
  }
  return { decision: "prompt", reason: `db client: ${name}`, message: `"${name}" session may modify data` }
}
