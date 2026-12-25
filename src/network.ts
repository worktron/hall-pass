/**
 * Network exfiltration prevention — detects URLs targeting known
 * data-exfiltration services in command strings.
 *
 * Checks both explicit URLs and arguments to curl/wget.
 */

/** Domains commonly used to exfiltrate data from compromised systems. */
const EXFIL_DOMAINS = new Set([
  "pastebin.com",
  "hastebin.com",
  "dpaste.org",
  "ghostbin.com",
  "webhook.site",
  "requestbin.com",
  "pipedream.net",
  "hookbin.com",
  "transfer.sh",
  "file.io",
  "0x0.st",
  "ix.io",
  "sprunge.us",
  "termbin.com",
])

/**
 * Check if any URL in the given text targets a known exfiltration domain.
 * Returns the matched domain, or null if clean.
 */
export function detectExfilDomain(text: string): string | null {
  // Match URLs with http(s):// or plain domain references
  const urlPattern = /https?:\/\/([a-z0-9.-]+)/gi
  let match: RegExpExecArray | null
  while ((match = urlPattern.exec(text)) !== null) {
    const domain = exfilDomain(match[1]!)
    if (domain) return domain
  }
  return null
}

/** The listed service a host is, or is under (sub.pastebin.com → pastebin.com). */
function exfilDomain(host: string): string | null {
  const name = host.toLowerCase().replace(/\.$/, "")
  return [...EXFIL_DOMAINS].find((domain) => name === domain || name.endsWith("." + domain)) ?? null
}

/** Options whose value is a file, a header or data, never the address. */
const TEXT_OR_FILE = /^--(?:output|output-document|data[\w-]*|header|form|user-agent|referer|user|request|cookie|upload-file|post-data|post-file)$/

/** Commands whose words are addresses, with or without `https://` in front, and their short options with such a value. */
const TAKES_ADDRESS: Record<string, RegExp> = {
  curl: /^-[a-zA-Z]*[odHFAeuXbcTwm]$/, wget: /^-[a-zA-Z]*[oOaUe]$/, http: /^-[a-zA-Z]*[oa]$/, https: /^-[a-zA-Z]*[oa]$/, xh: /^-[a-zA-Z]*[oa]$/, nc: /^-[a-zA-Z]*[ipsw]$/, ncat: /^-[a-zA-Z]*[ipsw]$/,
}

/** The listed service one of a command's own words is the address of: `curl -T notes.txt transfer.sh/x`. */
export function detectExfilAddress(name: string, args: string[]): string | null {
  const short = Object.hasOwn(TAKES_ADDRESS, name) ? TAKES_ADDRESS[name] : undefined
  if (!short) return null
  for (const [i, arg] of args.entries()) {
    if (i === 0 || TEXT_OR_FILE.test(args[i - 1]!) || short.test(args[i - 1]!)) continue
    const host = arg.match(/^(?:--url=)?(?:[a-z][a-z0-9+.-]*:\/\/)?(?:[^@/\s]*@)?([a-z0-9.-]+)(?::\d+)?(?:[/?#]|$)/i)?.[1]
    const domain = host && exfilDomain(host)
    if (domain) return domain
  }
  return null
}
