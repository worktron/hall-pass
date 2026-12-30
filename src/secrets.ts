/**
 * Secret detection — scans strings for hardcoded credentials.
 *
 * Used for:
 *   - Bash command strings (catch `curl -H "Authorization: Bearer sk-..."`)
 *   - Write/Edit content (catch secrets being written to files)
 *
 * Returns the first match found, or null if clean.
 */

interface SecretMatch {
  type: string
  /** Short redacted preview: first 4 chars + "..." */
  preview: string
}

const SECRET_PATTERNS: { type: string; pattern: RegExp }[] = [
  // AWS access keys
  { type: "AWS access key", pattern: /\b(AKIA|ASIA)[0-9A-Z]{16}\b/ },
  // GitHub tokens (classic + fine-grained)
  { type: "GitHub token", pattern: /\b(ghp_|ghs_|gho_|ghu_|ghr_)[0-9a-zA-Z]{36}\b/ },
  { type: "GitHub PAT", pattern: /\bgithub_pat_[0-9a-zA-Z_]{22,}\b/ },
  // Anthropic API keys
  { type: "Anthropic API key", pattern: /\bsk-ant-[0-9a-zA-Z_-]{20,}\b/ },
  // OpenAI API keys (sk-proj-..., sk-svcacct-..., etc.)
  { type: "OpenAI API key", pattern: /\bsk-(?:proj|svcacct|[a-zA-Z0-9])[a-zA-Z0-9_-]{20,}\b/ },
  // Slack tokens
  { type: "Slack token", pattern: /\bxox[baprs]-[0-9a-zA-Z-]{10,}\b/ },
  // Generic "Bearer" tokens in headers (common in curl commands)
  { type: "Bearer token", pattern: /Bearer\s+[0-9a-zA-Z_.-]{20,}/ },
  { type: "Bearer token", pattern: /authorization['"]?\s*[:=]\s*['"]?bearer\s+[\w.-]{20,}/i },
]

const KEY_HEADER = /-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----/g

/** How far past its header a key's own text starts, an encrypted key's two header lines included. */
const NEAR_HEADER = 200

/** The letters every real private key starts with, and more of the key after them. */
const KEY_START = /(?:MI[IGH]|MC4C|MHcC|b3BlbnNzaC1rZXkt)[A-Za-z0-9+/=]{40,}/

/**
 * A private key's header with key text after it, whole or cut off, or with a
 * key's text anywhere else. The header alone is prose or a test of redaction,
 * and holds no secret. Line breaks, indents, quotes and escapes all end a run
 * of key text, so none of them has to be known here.
 */
function holdsPrivateKey(text: string): boolean {
  const headers = [...text.matchAll(KEY_HEADER)]
  if (headers.length > 0 && KEY_START.test(text)) return true
  return headers.some((header) => {
    const after = text.slice(header.index + header[0].length).replace(/[ \t]+/g, " ").slice(0, NEAR_HEADER)
    return /[A-Za-z0-9+/=]{16,}/.test(after)
  })
}

/**
 * What the agent is told when a command holds a key: how to leave it out next
 * time. The user's yes never reaches the agent, so without this it writes the
 * same key again. Takes the kind of key and nothing else, so that no part of
 * the key can reach the note.
 */
export function keepKeyOut(type: string): string {
  const form = type.startsWith("GitHub")
    ? 'GH_TOKEN=$(gh auth token --user <login>) gh …, or $(op read "op://<vault>/<item>/<field>") for a token kept in 1Password'
    : 'KEY=$(op read "op://<vault>/<item>/<field>"), then "$KEY"'
  return `hall-pass: The user was asked because this command has a key written in it (${type}), and the command is saved in this session's transcript. A real key stays out when the shell fetches it: ${form}. A value a script fills in (\${key} in a template, .env({ … })) is written into the command as text, so the fetch belongs inside the shell command itself.`
}

/**
 * Scan a string for hardcoded secrets.
 * Returns the first match found, or null.
 */
export function detectSecret(text: string): SecretMatch | null {
  for (const { type, pattern } of SECRET_PATTERNS) {
    const match = pattern.exec(text)
    if (match) {
      const value = match[0]
      const preview = value.slice(0, 8) + "..."
      return { type, preview }
    }
  }
  if (holdsPrivateKey(text)) return { type: "PEM private key", preview: "-----BEG..." }
  return null
}
