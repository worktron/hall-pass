/**
 * Key-shaped text blanked out before a command is kept in a log.
 *
 * The audit log (audit.ts) and the diagnostic log (diag.ts) keep commands as
 * typed, and a key typed into one sat there in plain text for as long as the
 * archives are kept. Every match becomes the one mark `[redacted]`: no space
 * in it, so a command still splits into the same words.
 *
 * Copied from metamax's server/lib/redact-secrets.ts: metamax joins its
 * permission rows to this log by the command's text, so both must blank the
 * same way. A rule added here is added there too, and the other way round.
 *
 * A key is found by its PREFIX and blanked to the next separator, whatever its
 * length. Scanners match exact lengths, which is right for detecting and wrong
 * for blanking: GitHub's app tokens changed shape in 2026 (`ghs_<app>_<jwt>`,
 * with dots), 1Password service account tokens are base64 with `+`, `/` and
 * `=`, and the log cuts long text partway through a key, leaving a fragment no
 * exact-length rule matches. So the separator set leaves out `.`, `+`, `/` and
 * `=`. The cost is over-blanking a harmless word that starts with a prefix,
 * which only makes a logged command a little harder to read.
 *
 * Which prefixes exist: gitleaks' default rules (config/gitleaks.toml) and
 * GitHub's supported secret scanning patterns
 * (docs.github.com/en/code-security/secret-scanning/introduction/supported-secret-scanning-patterns),
 * both read 2026-11-02. Use them for the list of prefixes, not their regexes.
 */

export const REDACTED = '[redacted]'

/** Not part of a token: a match never starts in the middle of a word. A hyphen
 *  before it is no word (`${KEY:-sk-…}`), and neither is the letter of a
 *  typed `\n`, `\r` or `\t` (`printf 'x\nsk-…'`). */
const START = '(?:(?<![A-Za-z0-9_])|(?<=\\\\[nrt]))'
/** A key runs to the next of these: space, quotes, shell punctuation, `@`. */
const TAIL = '[^\\s\'"`;,)|&<>\\\\@]*'

const PREFIXES = [
  'sk-ant-', // Anthropic, every kind (api03, admin01, oat01, usr, ...)
  'sk-proj-', 'sk-svcacct-', 'sk-admin-', // OpenAI
  'gh[pousr]_', 'github_pat_', // GitHub
  'ops_', // 1Password service account
  'xox[a-z]-', 'xapp-', // Slack
  'AIza', 'ya29\\.', 'GOCSPX-', // Google
  'whsec_', '(?:sk|rk|pk)_(?:live|test|prod)_', // Stripe, Clerk
  '(?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{4}', // AWS access key ids
]

/** A name that says it holds a secret, kept as it is: `ANTHROPIC_API_KEY`,
 *  `--token`, `x-api-key`. Bounded either side of the word: with no bound, a
 *  long run of `key-key-key-…` took a time cubic in its length, and the hook
 *  runs these before it answers. */
const NAME = '[A-Za-z0-9_.-]{0,64}(?:key|token|secret|password|passwd)[A-Za-z0-9_.-]{0,64}'
const NAMED = `(?<![A-Za-z0-9_])(${NAME})`
/** Where a secret lives, not the secret: a `$VARIABLE` or an `op://` reference. */
const REFERENCE = '(?!\\\\?\\$|op://)'
/** A quoted value that is not a reference, a path or an address: 16 or more
 *  characters of any kind but a space, so punctuation in a password counts. */
const QUOTED = `(\\\\?['"])${REFERENCE}(?![~./]|[a-z]+://)[^\\s'"\\\\]{16,}`

/** In order: each runs on what the ones before it left. */
const RULES: Array<[RegExp, string]> = [
  // With no END line the key was cut short: it runs to the closing quote, so a
  // command that only prints the header does not hide what follows it.
  [/-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----(?:[\s\S]*?-----END [A-Z ]*PRIVATE KEY(?: BLOCK)?-----|[^'"]*)/g, REDACTED],
  [new RegExp(`${START}(?:${PREFIXES.join('|')})${TAIL}`, 'g'), REDACTED],
  // Every other `sk-` key: OpenAI's older ones, 48 letters and digits, and
  // vendors with a prefix of their own (`sk-or-v1-`). A fragment under 20 is
  // under half a key, and a shorter rule would blank `sk-learn`.
  [new RegExp(`${START}sk-[A-Za-z0-9][A-Za-z0-9_-]{19,}${TAIL}`, 'g'), REDACTED],
  [new RegExp(`(hooks\\.slack\\.com/services/)${TAIL}`, 'g'), `$1${REDACTED}`],
  [/(\bbearer\s+)[A-Za-z0-9._~+/=-]{8,}/gi, `$1${REDACTED}`],
  // A password in a web address: the user name stays.
  [/(:\/\/[^/\s:@'"]+:)[^/\s@'"]+@/g, `$1${REDACTED}@`],
  // A value given to a name that says what it is, in quotes: to the closing
  // one, since a space or `&` inside is part of it. A value that opens with a
  // space or shell punctuation and holds a space is the text between two
  // strings (`"key="; rm x; echo "`), and stays.
  [new RegExp(`${NAMED}=(['"])${REFERENCE}(?:(?:\\\\.|(?!\\2)[^\\s\\\\])+|(?![\\s;|&)<>])(?:\\\\.|(?!\\2)[^\\n\\\\])+)\\2`, 'gi'), `$1=$2${REDACTED}$2`],
  // The same with its quotes escaped, inside another string.
  [new RegExp(`${NAMED}=(\\\\['"])${REFERENCE}(?![\\s;|&)<>])(?:(?!\\2)[^\\n])+\\2`, 'gi'), `$1=$2${REDACTED}$2`],
  // Bare, or in quotes that never close.
  [new RegExp(`${NAMED}=(\\\\?['"]?)${REFERENCE}[^\\s'"\`;,)|&<>\\\\]+`, 'gi'), `$1=$2${REDACTED}`],
  // After a colon (a header, YAML) only a value shaped like a token: the same
  // colon is prose in hall-pass's own reasons ("secret: GitHub token") and in
  // a script's output labels ("keyLength: 64"), and blanking those would
  // hide what the review reads the log for. A landing review's finding id
  // alone is no key: the actions ledger writes `<thread's branch>: <ids>`, and
  // a branch is often named for keys (`back-forward-keys: 20261215123456-1`).
  // Only that shape: the review's time to the second and a count under 1,000.
  [new RegExp(`${NAMED}:(\\s*)(['"]?)(?!20\\d{12}-\\d{1,3}(?![A-Za-z0-9._~+/=-]))[A-Za-z0-9._~+/=-]{16,}`, 'gi'), `$1:$2$3${REDACTED}`],
  // The same token shape where a quote or spaces stand between the name and
  // its value: JSON (`"auth_token": "…"`, its quotes escaped or not) and a
  // spaced assignment (`API_KEY = "…"`).
  [new RegExp(`${NAMED}(\\\\?['"]\\s*[:=]\\s*|\\s+=\\s*|=\\s+)(\\\\?['"]?)(?!op://)[A-Za-z0-9._~+/=-]{16,}`, 'gi'), `$1$2$3${REDACTED}`],
  // After a flag and a space (`--api-key <value>`), the same token shape, and
  // it must start with a letter or digit: `--key-file ~/x.json`, `$VAR` and a
  // short word like `--user worktron` stay.
  [new RegExp(`(?<![A-Za-z0-9_-])(-{1,2}${NAME})(\\s+)(['"]?)(?!op://)[A-Za-z0-9][A-Za-z0-9._~+/=-]{15,}`, 'gi'), `$1$2$3${REDACTED}`],
  // A quoted value after a colon, a spaced `=` or a flag, punctuation and all.
  [new RegExp(`${NAMED}(\\\\?['"]?\\s*[:=]\\s*)${QUOTED}`, 'gi'), `$1$2$3${REDACTED}`],
  [new RegExp(`(?<![A-Za-z0-9_-])(-{1,2}${NAME})(\\s+)${QUOTED}`, 'gi'), `$1$2$3${REDACTED}`],
]

/** `text` with every key-shaped run replaced by `[redacted]`. */
export function redactSecrets(text: string): string {
  let out = text
  for (const [re, by] of RULES) out = out.replace(re, by)
  return out
}

/** More of the text than a log line shows, so a key that crosses the cut is
 *  seen whole, and little enough that a huge command costs nothing here. */
const LOOKAHEAD_CHARS = 4_000

/** The first `max` characters for a log line, blanked before the cut: a key
 *  cut short can be too short for a rule to know it. A hook's input is whatever
 *  the agent sent (Codex can send a command as a list of words), so any value
 *  is read as text rather than failing the hook. */
export function redactedStart(text: unknown, max: number): string {
  return redactSecrets(String(text).slice(0, max + LOOKAHEAD_CHARS)).slice(0, max)
}
