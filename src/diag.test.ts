import { afterAll, describe, expect, test } from "bun:test"
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { createDiag } from "./diag.ts"
import { printable } from "./printable.ts"

const dir = mkdtempSync(join(tmpdir(), "hall-pass-diag-"))
afterAll(() => rmSync(dir, { recursive: true, force: true }))
const mode = (path: string) => statSync(path).mode & 0o777

describe("the diagnostic log", () => {
  test("only this user can read it, and one left open to others is closed", () => {
    const fresh = join(dir, "new", "diag.log")
    createDiag("[codex]", fresh)("start tool=Bash")
    expect(readFileSync(fresh, "utf8")).toContain("[codex] start tool=Bash\n")
    expect(mode(fresh)).toBe(0o600)

    const open = join(dir, "open.log")
    writeFileSync(open, "before\n")
    chmodSync(open, 0o644)
    createDiag("", open)("after")
    expect(readFileSync(open, "utf8")).toMatch(/^before\n.*after\n$/)
    expect(mode(open)).toBe(0o600)
  })

  test("a link in its place is not written through", () => {
    const target = join(dir, "target")
    const link = join(dir, "link.log")
    symlinkSync(target, link)
    createDiag("", link)("secret command")
    expect(existsSync(target)).toBe(false)
  })

  test("past its size only the recent lines are kept, and logging goes on", () => {
    const path = join(dir, "big.log")
    writeFileSync(path, Array.from({ length: 30_000 }, (_, i) => `line ${i} ${"x".repeat(30)}`).join("\n") + "\n")
    createDiag("", path)("newest")
    const text = readFileSync(path, "utf8")
    expect(text).toContain("line 29999 ")
    expect(text).not.toContain("line 100 ")
    expect(text.trimEnd().endsWith("newest")).toBe(true)
  })
})

test("a logged command prints without its control characters", () => {
  const escape = String.fromCodePoint(0x1b), reversed = String.fromCodePoint(0x202e)
  expect(printable(`echo ${escape}]0;title${escape}[2J ${reversed}abc`)).toBe("echo <1b>]0;title<1b>[2J <202e>abc")
  expect(printable("naïve 日本 ✓")).toBe("naïve 日本 ✓")
})
