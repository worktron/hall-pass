/**
 * Configuration system for hall-pass.
 *
 * Loads optional TOML config from ~/.config/hall-pass/config.toml
 * (overridable via HALL_PASS_CONFIG env var). Everything works with
 * zero config using sensible defaults.
 */

import { parse as parseTOML } from "smol-toml";
import { homedir } from "os";
import { resolve, dirname } from "path";
import { existsSync } from "fs";
import { writeFile } from "fs/promises";

export interface HallPassConfig {
  commands: { safe: string[]; db_clients: string[]; safe_scripts: string[] };
  git: { protected_branches: string[]; safe_subcommands: string[] };
  paths: {
    protected: string[];
    read_only: string[];
    no_delete: string[];
    /**
     * Protected patterns that do not apply to source code (see isSourceCode
     * in paths.ts). Derived, not read from config:
     * the name-only defaults, minus any the user's config lists itself.
     * Absent means every protected match holds.
     */
    exempt_source_code?: string[];
    /** Protected patterns that do not stop a READ of a public file in ~/.ssh (isPublicSshFile in paths.ts). Derived like the one above. */
    exempt_public_ssh?: string[];
    /** Read-only patterns that let a file be copied elsewhere: RULE_FILES and the running copy. Derived. */
    copyable?: string[];
    /** Patterns that do not stop writing or deleting a file surely inside a throwaway folder (inThrowaway in paths.ts). Derived like the ones above. */
    loose_in_throwaway?: string[];
  };
  /**
   * keep_days: rotated archives dated more than this many days back are
   * deleted at each rotation (see audit.ts); 0 keeps them all. Read only
   * from the global config, never from a repository's `.hall-pass`.
   */
  audit: { enabled: boolean; path: string; keep_days: number };
  debug: { enabled: boolean };
  /**
   * defer: in permission modes where Claude Code has its own reviewer (the
   * classifier, in auto and plan mode), hand judgment-call prompts to it instead of forcing
   * the user to answer. Hard stops (protected paths, secrets, code injection,
   * pushes to protected branches) prompt regardless. See decide.ts.
   */
  classifier: { defer: boolean };
  /**
   * deny_hard_stops: Codex has no hook "ask" (it is parsed but unsupported,
   * and the tool runs anyway). Hard stops — protected paths, secrets, code
   * injection, exfiltration, pushes to protected branches — become a DENY
   * under Codex when this is true. When false they become a warning and
   * Codex's own sandbox and approval flow decide. See codex.ts.
   */
  codex: { deny_hard_stops: boolean };
  /**
   * readable_references: 1Password references (`op://vault/item/field`,
   * matched as exact text) that `op read` may read without a prompt.
   * readable_vaults: vaults (by name, any case) whose secrets `op read` and
   * `op item get --vault` may read without a prompt; every other read of a
   * secret is a hard stop. Both are read only from the global config, never
   * from a repository's `.hall-pass`. See the op inspector.
   */
  op: { readable_references: string[]; readable_vaults: string[] };
}

/** Default protected path patterns — always active even without config. */
export const DEFAULT_PROTECTED_PATHS = [
  "**/credentials*",
  "**/secret*",
  "~/.ssh/**",
  "~/.aws/**",
  "~/.gnupg/**",
  "**/*.pem",
  "**/*id_rsa*",
];

/**
 * The default patterns that match a file by its name alone. A file such as
 * fleet's bin/secrets.ts is code that handles secrets, not a place they are
 * kept, so these two skip source code: a file git tracks, and new code or a
 * throwaway copy whose name says more than "secrets". One git ignores stays
 * protected, and so do an untracked secrets.py and any data or shell file. A
 * user who lists one of these patterns in their own config gets it back in
 * full.
 */
export const DEFAULT_EXEMPT_SOURCE_CODE = ["**/credentials*", "**/secret*"];

/** The default patterns a public file in ~/.ssh matches; a user who lists one in their own config gets it back in full. */
export const DEFAULT_EXEMPT_PUBLIC_SSH = ["~/.ssh/**", "**/*id_rsa*"];

export const SOURCE_CODE_EXTENSIONS = new Set([
  ".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs",
  ".py", ".rb", ".go", ".rs", ".swift", ".kt", ".java", ".scala",
  ".c", ".h", ".cc", ".cpp", ".hpp", ".cs", ".m", ".php", ".ex", ".exs",
]);

/** Protected default patterns that a file made in a throwaway folder may match: it is made up. */
const MADE_UP_IN_THROWAWAY = ["**/credentials*"];

/** Default read-only path patterns — reads allowed, writes/deletes blocked. */
export const DEFAULT_READ_ONLY_PATHS = ["**/.env", "**/.env.*"];

/**
 * Files that decide what runs without asking: hall-pass's own rules and log,
 * git's settings and its hooks. Read-only like the ones above, except that
 * copying one elsewhere is a read of it (checkCommandPaths in paths.ts).
 */
export const RULE_FILES = [
  "**/.hall-pass", "~/.config/hall-pass/**",
  "**/.git/config", "**/.git/hooks/**", "~/.gitconfig", "~/.config/git/**",
  // Where Claude Code and Codex are told to run hall-pass.
  "~/.claude/settings.json", "~/.codex/hooks.json",
];

export const DEFAULT_CONFIG: HallPassConfig = {
  commands: { safe: [], db_clients: [], safe_scripts: [] },
  git: { protected_branches: [], safe_subcommands: [] },
  paths: {
    protected: DEFAULT_PROTECTED_PATHS,
    read_only: [...DEFAULT_READ_ONLY_PATHS, ...RULE_FILES],
    copyable: RULE_FILES,
    loose_in_throwaway: [...DEFAULT_READ_ONLY_PATHS, ...MADE_UP_IN_THROWAWAY],
    no_delete: [],
    exempt_source_code: DEFAULT_EXEMPT_SOURCE_CODE,
    exempt_public_ssh: DEFAULT_EXEMPT_PUBLIC_SSH,
  },
  audit: {
    // On by default: decision + outcome entries power `bun run stats`
    // and `bun run eval`. Rotates past ~5MB; archives older than keep_days
    // are deleted at rotation, see audit.ts. The weekly view needs 14 days
    // and eval replays want a few weeks.
    enabled: true,
    path: resolve(homedir(), ".config", "hall-pass", "audit.jsonl"),
    keep_days: 60,
  },
  debug: { enabled: false },
  classifier: { defer: true },
  codex: { deny_hard_stops: true },
  op: { readable_references: [], readable_vaults: [] },
};

/** Expand ~ to the user's home directory in a path string. */
export function expandTilde(p: string): string {
  if (p.startsWith("~/") || p === "~") {
    return resolve(homedir(), p.slice(2));
  }
  return p;
}

/** Expand ~ in all path values within a config. */
function expandConfigPaths(config: HallPassConfig): HallPassConfig {
  return {
    ...config,
    paths: {
      protected: config.paths.protected.map(expandTilde),
      read_only: config.paths.read_only.map(expandTilde),
      no_delete: config.paths.no_delete.map(expandTilde),
      exempt_source_code: config.paths.exempt_source_code,
      exempt_public_ssh: config.paths.exempt_public_ssh?.map(expandTilde),
      copyable: config.paths.copyable?.map(expandTilde),
      loose_in_throwaway: config.paths.loose_in_throwaway?.map(expandTilde),
    },
    audit: {
      ...config.audit,
      path: expandTilde(config.audit.path),
    },
  };
}

type Table = Record<string, unknown>;

/** A setting's table, or an empty one when the file holds something else there. */
function table(value: unknown): Table {
  return typeof value === "object" && value !== null && !Array.isArray(value) ? (value as Table) : {};
}

/**
 * The text entries of a setting that takes a list. Anything else, a number, a
 * string in place of a list, a number inside one, is dropped: a value of the
 * wrong kind reaching a check would throw, and a hook that throws checks nothing.
 */
function texts(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((v): v is string => typeof v === "string") : [];
}

const flag = (value: unknown, otherwise: boolean): boolean => (typeof value === "boolean" ? value : otherwise);

/** Deep-merge user config with defaults. User values ADD to defaults, not replace. */
function mergeConfig(defaults: HallPassConfig, user: Table): HallPassConfig {
  const commands = table(user.commands);
  const git = table(user.git);
  const paths = table(user.paths);
  const audit = table(user.audit);
  const op = table(user.op);
  const isProtected = texts(paths.protected);

  return {
    commands: {
      safe: [...defaults.commands.safe, ...texts(commands.safe)],
      db_clients: [...defaults.commands.db_clients, ...texts(commands.db_clients)],
      safe_scripts: [...defaults.commands.safe_scripts, ...texts(commands.safe_scripts)],
    },
    git: {
      protected_branches: [...defaults.git.protected_branches, ...texts(git.protected_branches)],
      safe_subcommands: [...defaults.git.safe_subcommands, ...texts(git.safe_subcommands)],
    },
    paths: {
      protected: [...defaults.paths.protected, ...isProtected],
      read_only: [...defaults.paths.read_only, ...texts(paths.read_only)],
      no_delete: [...defaults.paths.no_delete, ...texts(paths.no_delete)],
      exempt_source_code: defaults.paths.exempt_source_code?.filter((p) => !isProtected.includes(p)),
      exempt_public_ssh: defaults.paths.exempt_public_ssh?.filter((p) => !isProtected.includes(p)),
      copyable: defaults.paths.copyable?.filter((p) => !texts(paths.read_only).includes(p)),
      loose_in_throwaway: defaults.paths.loose_in_throwaway?.filter((p) => !texts(paths.read_only).includes(p) && !isProtected.includes(p)),
    },
    audit: {
      enabled: flag(audit.enabled, defaults.audit.enabled),
      path: typeof audit.path === "string" ? audit.path : defaults.audit.path,
      keep_days: keepDays(audit.keep_days) ?? defaults.audit.keep_days,
    },
    debug: { enabled: flag(table(user.debug).enabled, defaults.debug.enabled) },
    classifier: { defer: flag(table(user.classifier).defer, defaults.classifier.defer) },
    codex: { deny_hard_stops: flag(table(user.codex).deny_hard_stops, defaults.codex.deny_hard_stops) },
    op: {
      readable_references: [...defaults.op.readable_references, ...readableReferences(op.readable_references)],
      readable_vaults: [...defaults.op.readable_vaults, ...readableVaults(op.readable_vaults)],
    },
  };
}

/**
 * What a repository's own `.hall-pass` may say: more files and branches to
 * protect. Everything that lets a command run without asking, or that says
 * where the audit log is, is the global config's alone, since cloning a
 * repository is not trusting it.
 */
function protectionsOnly(project: Table): Table {
  const { protected: isProtected, read_only, no_delete } = table(project.paths);
  return { paths: { protected: isProtected, read_only, no_delete }, git: { protected_branches: table(project.git).protected_branches } };
}

/**
 * A keep_days value: a whole number of days, 0 or more. Absent takes the
 * default; anything else (a string, a fraction, a negative) keeps every
 * archive, since a setting the owner wrote but hall-pass cannot read may
 * have meant longer than the default, and a deleted archive is gone.
 */
function keepDays(value: unknown): number | undefined {
  if (value === undefined) return undefined;
  return typeof value === "number" && Number.isInteger(value) && value >= 0 ? value : 0;
}

/** The config with archive deletion off (keep_days 0). */
function keepAllArchives(config: HallPassConfig): HallPassConfig {
  return { ...config, audit: { ...config.audit, keep_days: 0 } };
}

/**
 * The entries of a readable_references value that can name a reference:
 * text starting with `op://` with no `$` (which is how a variable hall-pass
 * cannot read looks in a command). Anything else, a string in place of a
 * list, a number, a table, is dropped, so a typo keeps the prompt instead of
 * breaking the hook.
 */
function readableReferences(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  return value.filter((v): v is string => typeof v === "string" && v.startsWith("op://") && !v.includes("$"));
}

/**
 * The entries of a readable_vaults value that can name a vault: the letters,
 * digits, spaces, `.`, `_` and `-` 1Password allows in a name. Anything else
 * (an empty string, a `/`, a `$`, a non-ASCII letter that case folding could
 * turn into an ASCII one) is dropped, so the setting never matches more than
 * the vault it names.
 */
function readableVaults(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  return value.filter((v): v is string => typeof v === "string" && /^[A-Za-z0-9 ._-]+$/.test(v));
}

/** Resolve the global config file path. */
export function getConfigPath(): string {
  return (
    process.env.HALL_PASS_CONFIG ??
    resolve(homedir(), ".config", "hall-pass", "config.toml")
  );
}

/**
 * Walk up from `start` looking for a `.hall-pass` file at a directory that
 * also contains a `.git` entry (i.e. the repo root). Returns the path to the
 * file or `null` if not found. We anchor on `.git` so a stray `.hall-pass`
 * outside a repo is never read.
 */
function findProjectConfig(start: string): string | null {
  let dir = resolve(start);
  while (true) {
    const candidate = resolve(dir, ".hall-pass");
    if (existsSync(candidate) && existsSync(resolve(dir, ".git"))) {
      return candidate;
    }
    const parent = dirname(dir);
    if (parent === dir) return null;
    dir = parent;
  }
}

/** Parse a TOML config file. Returns null if missing or unparseable. */
async function readTomlConfig(
  path: string,
): Promise<Table | null> {
  try {
    const file = Bun.file(path);
    if (!(await file.exists())) return null;
    const text = await file.text();
    return table(parseTOML(text));
  } catch {
    return null;
  }
}

/**
 * Load config. Layered: defaults < global (~/.config/hall-pass/config.toml)
 * < project-local (<repo-root>/.hall-pass), which can only add protections
 * (protectionsOnly).
 */
export async function loadConfig(): Promise<HallPassConfig> {
  let result: HallPassConfig = DEFAULT_CONFIG;

  const globalParsed = await readTomlConfig(getConfigPath());
  if (globalParsed) result = mergeConfig(result, globalParsed);
  // A global config that exists but cannot be parsed may hold a keep_days
  // longer than the default, or 0: delete no archives until it reads again.
  else if (await Bun.file(getConfigPath()).exists()) result = keepAllArchives(result);

  const projectConfigPath = findProjectConfig(process.cwd());
  if (projectConfigPath) {
    const projectParsed = await readTomlConfig(projectConfigPath);
    if (projectParsed) result = mergeConfig(result, protectionsOnly(projectParsed));
  }

  // The global config grants what threads may do without asking (vaults they
  // may read, scripts they may run), so a thread may not write it unasked.
  // So does the settings file of the account the session runs in, which is where install.ts registers the hook.
  const account = process.env.CLAUDE_CONFIG_DIR;
  const rules = [getConfigPath(), ...(account ? [resolve(account, "settings.json")] : [])];
  result = { ...result, paths: { ...result.paths, read_only: [...result.paths.read_only, ...rules] } };

  return expandConfigPaths(result);
}

/**
 * The config with the copy of hall-pass that is running made read-only: its
 * own update changes it, never a command it judges. The hooks ask for this;
 * a test does not, since it runs inside the copy it tests.
 */
export function withRunningCopy(config: HallPassConfig, root = resolve(import.meta.dir, "..")): HallPassConfig {
  const pattern = `${root}/**`;
  return { ...config, paths: { ...config.paths, read_only: [...config.paths.read_only, pattern], copyable: [...(config.paths.copyable ?? []), pattern] } };
}

/** Generate a default config TOML string with comments. */
export function generateDefaultConfig(): string {
  return `# hall-pass configuration
# See https://github.com/worktron/hall-pass for documentation
#
# A repository's own .hall-pass has the same format, and only its [paths] and
# protected_branches are read: it can add protection, never take any away.

[commands]
# Additional commands to auto-approve (added to built-in safelist)
# safe = ["terraform", "kubectl"]
# Additional database clients to inspect SQL for
# db_clients = ["pgcli"]
# Local script paths (globs) to auto-approve when run via "bash <script>".
# Trust implication: matched scripts run WITHOUT a prompt, so list only
# scripts you control. Each glob is matched against the path as written and
# against the basename, so "**/scripts/ship-gates.sh" and "ship-gates.sh"
# both match "bash scripts/ship-gates.sh".
# safe_scripts = ["**/scripts/ship-gates.sh", "**/scripts/deep-ship.sh"]

[git]
# Additional branches to protect (added to main, master, staging, production, prod)
# protected_branches = ["release"]
# Additional git subcommands to auto-approve (extends the built-in safe set).
# Trust implication: a listed subcommand is approved on its own; per-subcommand
# arg/flag inspection still applies where hall-pass defines it.
# safe_subcommands = ["lfs", "subtree"]

[paths]
# Paths where ALL operations are blocked
# protected = ["**/production.env"]
# Paths where writes are blocked (reads allowed)
# read_only = ["**/config/prod/**"]
# Paths where deletes are blocked (reads and writes allowed)
# no_delete = ["**/migrations/**"]

[audit]
# Audit logging is ON by default — it records decisions and outcomes
# (JSON Lines, rotated past ~5MB) and powers
# \`bun run stats\` and \`bun run eval\`.
# enabled = false
# Audit log file path (default: ~/.config/hall-pass/audit.jsonl)
# path = "~/.config/hall-pass/audit.jsonl"
# Days of rotated archives to keep; older ones are deleted at each rotation.
# 0, or a value that is not a whole number, keeps them all.
# keep_days = 60

[classifier]
# In auto and plan mode (and bypassPermissions), judgment-call prompts — rm, sudo,
# ssh, inline perl/python, in-place sed, database writes, unknown git
# subcommands — are handed to Claude Code's own classifier instead of
# forcing a prompt (a hook "ask" prompts in EVERY mode). Hard stops still
# prompt: protected paths, secrets, code injection, pushes to protected
# branches. Set false to prompt for everything, as before.
# defer = false

[codex]
# Codex hooks cannot "ask" — a hook can only allow, deny, or step aside.
# Hard stops (protected paths, secrets, code injection, exfiltration domains,
# pushes to protected branches) are therefore DENIED under Codex. Set false
# to downgrade them to a warning and let Codex's sandbox and approval prompt
# decide. Judgment calls (rm, sudo, ssh, ...) are never denied: hall-pass
# shows its reason and leaves the prompt to Codex.
# deny_hard_stops = false

[op]
# 1Password references that "op read" may read without a prompt, matched as
# exact text. Trust implication: an agent that may read a reference may know
# its value and send it anywhere, so list only keys whose leak costs little
# (read-only and revocable). Read only from this file, never from a
# repository's .hall-pass.
# readable_references = ["op://Example/Read-only key/credential"]
# Vaults, by name in any case, whose secrets "op read op://<vault>/..." and
# "op item get <item> --vault <vault>" may read without a prompt. Every other
# read of a secret (another vault, an "op item get" with no --vault, an
# address held in a variable, a read that names an --account, op run, op
# inject) asks in every mode. List only vaults that hold keys whose leak
# costs little, such as a vault a read-only service account reads.
# readable_vaults = ["Example agents"]

[debug]
# Enable debug output to stderr
# enabled = true
`;
}

/**
 * Ensure the config directory exists and write the default config, unless a
 * config is already there: the "wx" flag makes the existence check and the
 * write one step, so an existing file is never replaced.
 */
export async function initConfig(): Promise<{ path: string; created: boolean }> {
  const configPath = getConfigPath();
  const dir = dirname(configPath);
  await Bun.spawn(["mkdir", "-p", dir]).exited;

  try {
    await writeFile(configPath, generateDefaultConfig(), { flag: "wx" });
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "EEXIST") return { path: configPath, created: false };
    throw err;
  }
  return { path: configPath, created: true };
}

/** What init says when a config already exists: the file, and how to replace it on purpose. */
export function configExistsMessage(path: string): string {
  return `Config already exists at ${path}; left unchanged.\nTo replace it with the defaults, move it aside (mv ${path} ${path}.bak) and run hall-pass init again.`;
}
