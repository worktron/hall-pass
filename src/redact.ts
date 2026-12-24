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

/** A run of name characters that holds a secret's word, kept as it is:
 *  `ANTHROPIC_API_KEY`, `--token`, `x-api-key`. It starts only where a run
 *  starts, so a long `key-key-key-…` is read once and not once per word: the
 *  hook runs these rules before it answers. */
const NAMED = '(?<![A-Za-z0-9_.-])(?=[A-Za-z0-9_.-]*?(?:key|token|secret|password|passwd))([A-Za-z0-9_.-]+)'
/** Where a secret lives, not the secret: a `$VARIABLE` or an `op://` reference. */
const REFERENCE = '(?!\\\\?\\$|op://)'

/** A secret's name and its value in quotes, plain or escaped (`\"…\"`), read to
 *  the closing one: a space or `&` inside is part of the value, and so is an
 *  escaped quote. A `\'` where a word ends is not one: a backslash is itself in
 *  a single-quoted shell string, so the string ends there. The name is followed
 *  by `=`, a colon, JSON's quote and colon, or a space after a flag. */
const QUOTED = new RegExp(`${NAMED}(\\\\?['"]?\\s*[:=]\\s*|\\s+)(\\\\?)(['"])${REFERENCE}((?:(?!\\3\\4)(?:\\\\(?:[^\\n']|'(?!\\s|[;|&)]|$))|\\\\(?='(?:\\s|[;|&)]|$))|[^\\n\\\\]))+)\\3\\4`, 'gi')

/** Whether a quoted value is really the text between two strings, taken for one
 *  because the first one's closing quote looks like an opening quote:
 *  `"key="; rm x; echo "done"`. It opens with a space, or a separator and a
 *  space, and holds what a command line holds, or it holds shell punctuation and
 *  leads up to the next string: it ends in a space, or opens and ends on
 *  punctuation. A passphrase of words does none of these, and one cut short by a
 *  quote inside `$(…` ends where the command does. */
function betweenStrings(value: string, next: string): boolean {
  const after = value.replace(/^\[redacted\]/, '')
  if (/^[;|&)<>,+]{1,2}\s/.test(after)) return /\s$/.test(after) || /[;|&()<>,+=$/-]/.test(after.slice(2))
  // Words alone, a space at each end: arguments when a string opens right after.
  if (/^\s/.test(after)) return /[;|&()<>,+=$/]/.test(after) || (/\s$/.test(after) && /[^\s;|&)]/.test(next))
  if (!/[;|&()<>,+=]/.test(value)) return false
  if (value !== value.trimEnd()) return value.lastIndexOf('$(') <= value.lastIndexOf(')')
  return /^[;|&)<>,+]/.test(after) && /\s/.test(value) && /[;|&(<>,+=]$/.test(value.slice(-1))
}

/** A command run inside a value: `$(…)` or a pair of backticks, or a `$(…`
 *  whose own quote cut the value short. It is no secret, and the log must show
 *  it. A lone backtick or `$(` in a password is neither. */
const COMMAND = /\$\((?:[^()]|\([^()]*\))*\)|`[^`]*`|\$\([A-Za-z_.~/][\w.~/-]*\s[^]*$/g

/** `text` with the quoted values of secret names blanked. */
function redactQuoted(text: string): string {
  let out = ''
  let done = 0
  const quoted = new RegExp(QUOTED)
  for (let m = quoted.exec(text); m; m = quoted.exec(text)) {
    const [, name, sep, escape, quote, value] = m as unknown as string[]
    const from = m.index + name!.length + sep!.length + escape!.length + 1
    // Read on from inside the value, so a secret nested in one that stays is seen.
    quoted.lastIndex = from
    if (!/[:=]/.test(sep!) && !name!.startsWith('-')) continue
    // Anywhere but straight after `=`, only a value long enough for a key:
    // `{"key": "name"}` stays, and so does a path or an address.
    if (sep !== '=' && (value!.length < 16 || /^(?:[~./]|[a-z]+:\/\/)/.test(value!))) continue
    if (betweenStrings(value!, text.charAt(from + value!.length + escape!.length + 1))) continue
    let blanked = ''
    let at = 0
    for (const run of value!.matchAll(COMMAND)) {
      // In single quotes a pair of backticks round one word is part of the password.
      if (quote === "'" && /^`\S*$/.test(run[0])) continue
      blanked += (run.index > at ? REDACTED : '') + redactQuoted(run[0])
      at = run.index + run[0].length
    }
    out += text.slice(done, from) + blanked + (at < value!.length ? REDACTED : '')
    done = from + value!.length
    quoted.lastIndex = done
  }
  return out + text.slice(done)
}

/** Keys known by their own shape. In order: each runs on what the ones before
 *  it left, here and in NAMED_RULES. */
const SHAPES: Array<[RegExp, string]> = [
  // With no END line the key was cut short: it runs to the closing quote or a
  // separator, neither of which a key holds, and over the next line only while
  // that is key material, so a command that only prints the header does not
  // hide what follows it.
  [/-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----(?:[\s\S]*?-----END [A-Z ]*PRIVATE KEY(?: BLOCK)?-----|[^'"`;|&\n]*(?:[ \t\r]*\n[ \t]*(?:[A-Za-z0-9+/=]{16,}|[A-Z][\w-]*:[^'"`;|&\n]*|)(?=\s|$|['"`;|&]))*)/g, REDACTED],
  [new RegExp(`${START}(?:${PREFIXES.join('|')})${TAIL}`, 'g'), REDACTED],
  // Every other `sk-` key: OpenAI's older ones, 48 letters and digits, and
  // vendors with a prefix of their own (`sk-or-v1-`). A fragment under 20 is
  // under half a key, and a shorter rule would blank `sk-learn`.
  [new RegExp(`${START}sk-[A-Za-z0-9][A-Za-z0-9_-]{19,}${TAIL}`, 'g'), REDACTED],
  [new RegExp(`(hooks\\.slack\\.com/services/)${TAIL}`, 'g'), `$1${REDACTED}`],
  [/(\bbearer\s+)[A-Za-z0-9._~+/=-]{8,}/gi, `$1${REDACTED}`],
  // A password in a web address: the user name stays.
  [/(:\/\/[^/\s:@'"]+:)[^/\s@'"]+@/g, `$1${REDACTED}@`],
]

/** A value that is a secret by the name before it, bare or in quotes that
 *  never close. */
const NAMED_RULES: Array<[RegExp, string]> = [
  [new RegExp(`${NAMED}=(\\\\?['"]?)${REFERENCE}(?:(?!\\$\\()[^\\s'"\`;,)|&<>\\\\])+`, 'gi'), `$1=$2${REDACTED}`],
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
  [new RegExp(`(?=-)${NAMED}(\\s+)(['"]?)(?!op://)[A-Za-z0-9][A-Za-z0-9._~+/=-]{15,}`, 'gi'), `$1$2$3${REDACTED}`],
]

/** `text` with every key-shaped run replaced by `[redacted]`. A blanked value
 *  can move where a quote opens, so the rules read again until nothing changes:
 *  metamax blanks both sides of its join, and blanking twice must be blanking
 *  once. Text with no key is read once, and a crafted text a few times at most. */
export function redactSecrets(text: string): string {
  let out = text
  for (let pass = 0; pass < 4; pass++) {
    const before = out
    for (const [re, by] of SHAPES) out = out.replace(re, by)
    out = redactQuoted(out)
    for (const [re, by] of NAMED_RULES) out = out.replace(re, by)
    if (out === before) break
  }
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
