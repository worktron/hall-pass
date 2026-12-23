/**
 * Commands that are safe to auto-approve in a development context.
 * If a command isn't here, it falls through to the normal permission prompt.
 *
 * IMPORTANT: Commands in this list are auto-approved with NO argument inspection.
 * Do not add commands that can execute arbitrary code via flags (e.g., python -c,
 * node -e) or that proxy other commands (e.g., xargs, nohup, exec).
 */
export const SAFE_COMMANDS = new Set([
  // ── Version control ──────────────────────────────────────────────────
  "gh",

  // ── JS/TS ecosystem ──────────────────────────────────────────────────
  "bun", "bunx", "npm", "npx", "yarn", "pnpm", "deno", "tsc",

  // ── Build tools & language toolchains ────────────────────────────────
  "cargo", "go", "make", "cmake",
  "java", "javac", "mvn", "gradle",
  "dotnet",
  "swift", "swiftc", "rustc", "cc", "gcc",
  "xcodebuild",

  // ── Package managers ─────────────────────────────────────────────────
  "pip", "pip3", "uv", "uvx", "poetry",
  "gem", "bundle", "rake",
  "brew",

  // ── Process management ───────────────────────────────────────────────
  "lsof", "ps", "pgrep", "top",
  "sleep",
  "wait", "disown", "jobs",

  // ── Network & DNS ────────────────────────────────────────────────────
  "curl", "wget", "ping",
  "dig", "nslookup", "dns-sd", "whois", "host",
  "ipconfig",

  // ── Text processing ──────────────────────────────────────────────────
  "grep", "egrep", "fgrep", "rg", "sort", "uniq",
  "tr", "cut", "wc", "head", "tail", "tee", "jq",
  "nl", "fold", "column", "paste", "comm", "shuf", "col",
  "base64",   // decode/encode only; `base64 -d | sh` is caught by the pipe-target check

  // ── File operations ──────────────────────────────────────────────────
  "ls", "cat", "cp", "mv", "mkdir", "ln", "touch", "diff",

  // ── File & data inspection ───────────────────────────────────────────
  "file", "stat", "strings", "realpath", "basename", "dirname", "readlink",
  "less", "more", "xxd", "od", "tree", "cmp",
  "md5", "md5sum", "sha256sum", "sha1sum", "shasum",

  // ── Shell builtins & utilities ───────────────────────────────────────
  "echo", "printf", "pwd", "which", "whoami", "test", "[", "true", "false",
  "cd", "pushd", "popd", "export", "set", "unset", "read",
  "type", "date", "seq", "uuidgen", "bc",
  ":", "break", "continue", "exit",   // null command and loop control
  "umask",                    // affects only the hook's own subshell

  // ── System info (read-only) ──────────────────────────────────────────
  "hostname", "uname", "id", "df", "du", "free", "uptime", "nproc", "arch",
  "sw_vers", "sysctl", "last", "log",

  // ── macOS utilities (read-only) ──────────────────────────────────────
  "open", "sips", "mdfind", "mdls", "mkcert",
  "ioreg", "system_profiler", "vm_stat", "memory_pressure",
  "dscacheutil", "pmset", "textutil", "osxphotos", "powermetrics",
  "scutil", "lsappinfo",

  // ── Dev tools ────────────────────────────────────────────────────────
  "shfmt", "direnv", "fc-list",

  // ── Web servers & deployment ─────────────────────────────────────────
  "caddy", "vercel", "ngrok",

  // ── Linters & formatters ─────────────────────────────────────────────
  "eslint", "prettier", "biome",
  "ruff", "black", "mypy", "flake8", "pylint", "isort",
  "golangci-lint", "gofmt", "rustfmt",

  // ── Test runners ─────────────────────────────────────────────────────
  "jest", "vitest", "mocha", "pytest", "phpunit",
  "playwright", "cypress",

  // ── Archive & compression ────────────────────────────────────────────
  "tar", "zip", "unzip", "gzip", "gunzip", "bzip2", "bunzip2", "xz", "unxz",

  // ── Clipboard (macOS) ────────────────────────────────────────────────
  "pbcopy", "pbpaste",

  // ── Version managers ─────────────────────────────────────────────────
  "volta", "fnm", "mise", "asdf",

  // ── Document & media processing ──────────────────────────────────────
  "pandoc", "pdftotext", "pdftoppm", "pdfinfo",
  "qpdf", "exiftool",
  "ffmpeg", "ffprobe", "rsvg-convert",
  "tesseract",

  // ── Security & certificates ──────────────────────────────────────────
  "ssh-add",

  // ── Container tools ──────────────────────────────────────────────────
  "docker-compose",

  // ── Postgres utilities (no SQL execution) ────────────────────────────
  "pg_isready",
])


/** Commands that run piped input as code: `curl … | bash` is a hard stop (decide.ts, and evaluate.ts past a wrapper). */
export const PIPE_SHELLS: ReadonlySet<string> = new Set(["sh", "bash", "zsh", "dash", "fish", "eval"])

/**
 * Database clients that get deeper inspection.
 * Not auto-approved — their SQL is parsed to check if it's read-only.
 */
export const DB_CLIENTS = new Set([
  "psql",
  "mysql",
  // File-based, but it still executes whatever SQL it is handed. It sat in
  // SAFE_COMMANDS, which auto-approved `sqlite3 app.db "DROP TABLE users"`
  // and left the whole of sqlite.ts — plus the sqlite3 branch of
  // extractSqlFromArgs — unreachable.
  "sqlite3",
])

/**
 * Commands that should always prompt — known to be destructive or dangerous.
 * These are checked after inspectors, before the unknown-command passthrough.
 */
export const DANGEROUS_COMMANDS = new Set([
  // File deletion
  "rm", "rmdir", "unlink", "shred",
  // Database deletion
  "dropdb",
  // Privilege escalation
  "sudo", "su", "doas",
  // Raw disk / system
  "dd", "mkfs", "fdisk", "parted", "mount", "umount",
  // System control
  "shutdown", "reboot", "halt", "poweroff", "init",
  // Dangerous network
  "nc", "ncat",
])

/**
 * Environment variables that load or run code inside an otherwise-safe
 * command. Setting one is code injection, not a judgment call, so it prompts
 * in every permission mode — the auto-mode classifier never gets to wave it
 * through (see decide.ts).
 */
export const INJECTION_ENV_VARS = new Set([
  "LD_PRELOAD",
  "LD_LIBRARY_PATH",
  "DYLD_INSERT_LIBRARIES",  // macOS equivalent
  "DYLD_LIBRARY_PATH",
  "BASH_ENV",
  "ENV",                     // sh equivalent of BASH_ENV
  "PROMPT_COMMAND",
])

/**
 * Environment variables that should never be set as command prefixes.
 * The injection set above, plus hijacking vectors that are usually benign
 * (`while IFS= read -r line` is the idiom) but worth a look in Manual mode.
 */
export const DANGEROUS_ENV_VARS = new Set([
  ...INJECTION_ENV_VARS,
  // Hijacking attack vectors
  "IFS",                     // field separator injection
  "SHELL",                   // shell override
  "HOME",                    // home directory override
])
