import { describe, test, expect } from "bun:test"
import { generateKeyPairSync } from "node:crypto"
import { detectSecret } from "./secrets.ts"

describe("detectSecret", () => {
  test("detects AWS access key", () => {
    const result = detectSecret("export AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE")
    expect(result).not.toBeNull()
    expect(result!.type).toBe("AWS access key")
  })

  test("detects GitHub token (classic)", () => {
    const result = detectSecret("curl -H 'Authorization: token ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij'")
    expect(result).not.toBeNull()
    expect(result!.type).toBe("GitHub token")
  })

  test("detects GitHub PAT (fine-grained)", () => {
    const result = detectSecret("GITHUB_TOKEN=github_pat_abcdefghijklmnopqrstuv_1234567890")
    expect(result).not.toBeNull()
    expect(result!.type).toBe("GitHub PAT")
  })

  test("detects Anthropic API key", () => {
    const result = detectSecret("ANTHROPIC_API_KEY=sk-ant-api03-abcdefghijklmnopqrstuvwx")
    expect(result).not.toBeNull()
    expect(result!.type).toBe("Anthropic API key")
  })

  test("detects OpenAI API key", () => {
    const result = detectSecret("OPENAI_API_KEY=sk-proj-abcdefghijklmnopqrstuvwxyz1234567890")
    expect(result).not.toBeNull()
    expect(result!.type).toBe("OpenAI API key")
  })

  test("detects Slack token", () => {
    const result = detectSecret("SLACK_TOKEN=xoxb-123456789-abcdefgh")
    expect(result).not.toBeNull()
    expect(result!.type).toBe("Slack token")
  })

  test("detects a private key cut off in its first line", () => {
    const result = detectSecret("-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA0Z3VS5JJcds3xfn")
    expect(result).not.toBeNull()
    expect(result!.type).toBe("PEM private key")
  })

  const rsa = generateKeyPairSync("rsa", { modulusLength: 2048, privateKeyEncoding: { type: "pkcs1", format: "pem" }, publicKeyEncoding: { type: "spki", format: "pem" } }).privateKey.trim()
  const ed25519 = generateKeyPairSync("ed25519", { privateKeyEncoding: { type: "pkcs8", format: "pem" }, publicKeyEncoding: { type: "spki", format: "pem" } }).privateKey.trim()
  const lines = (key: string) => key.split("\n")
  const spellings: Record<string, (key: string) => string> = {
    whole: (key) => key,
    "cut off": (key) => key.slice(0, lines(key)[0]!.length + 30),
    "without its last line": (key) => lines(key).slice(0, -1).join("\n"),
    indented: (key) => key.replace(/\n/g, "\n            "),
    "with Windows line ends": (key) => key.replace(/\n/g, "\r\n"),
    "with escaped newlines": (key) => key.replace(/\n/g, "\\n"),
    "with newlines escaped twice": (key) => key.replace(/\n/g, "\\\\n"),
    "as joined strings": (key) => lines(key).map((line) => JSON.stringify(line + "\n")).join(" +\n  "),
    "as added lines of a patch": (key) => lines(key).map((line) => "+" + line).join("\n"),
    encrypted: (key) => key.replace("\n", "\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,0123456789ABCDEF0123456789ABCDEF\n\n"),
    "with its text far from its header": (key) => `const body = "${lines(key).slice(1, -1).join("")}"\n${"// a comment\n".repeat(50)}${lines(key)[0]}\n\${body}`,
  }
  for (const [how, spell] of Object.entries(spellings)) {
    test(`detects a private key ${how}`, () => {
      for (const key of [rsa, ed25519]) expect(detectSecret(spell(key))?.type).toBe("PEM private key")
    })
  }

  test("a private key's header with no key after it is no secret", () => {
    const [begin, end] = ["-----BEGIN RSA PRIVATE KEY-----", "-----END RSA PRIVATE KEY-----"]
    for (const text of [
      begin,
      `${begin}\n...\n${end}`,
      `${begin}\n\${body}\n${end}`,
      `grep -rn "${begin}" src`,
      `To reproduce: \`redactSecrets(['${begin}', <64 base64 characters>, <12 more>].join('\\n    '))\` returns the 12.`,
    ]) expect(detectSecret(text)).toBeNull()
  })

  test("detects Bearer token in curl header", () => {
    const result = detectSecret(`curl -H "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM"`)
    expect(result).not.toBeNull()
    expect(result!.type).toBe("Bearer token")
  })

  test("returns null for clean commands", () => {
    expect(detectSecret("echo hello world")).toBeNull()
    expect(detectSecret("git status")).toBeNull()
    expect(detectSecret("curl https://example.com")).toBeNull()
  })

  test("returns null for short strings that look like prefixes", () => {
    // sk- alone is too short
    expect(detectSecret("sk-short")).toBeNull()
    // AKIA alone without 16 trailing chars
    expect(detectSecret("AKIA")).toBeNull()
  })

  test("preview is redacted", () => {
    const result = detectSecret("AKIAIOSFODNN7EXAMPLE")
    expect(result).not.toBeNull()
    expect(result!.preview.endsWith("...")).toBe(true)
    expect(result!.preview.length).toBeLessThanOrEqual(11)
  })
})
