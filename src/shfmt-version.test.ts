import { describe, expect, test } from "bun:test"
import { createHash } from "node:crypto"
import { mkdtempSync, readdirSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { findShfmt } from "./decide"
import { ensurePinnedShfmt, SHFMT_VERSION, shfmtReleaseUrl, shfmtVersion } from "./shfmt-install"

/** Every rule reads the tree this program prints, so it is held to one version here. */
describe("bundled shfmt", () => {
  test("is the version shfmt-install.ts pins", () => {
    const actual = shfmtVersion(findShfmt())
    expect(actual).toBe(SHFMT_VERSION.replace(/^v/, ""))
  })

  test("is never looked for on the PATH, where another program could answer for it", () => {
    expect(findShfmt()).toBe(join(import.meta.dir, "..", "bin", "shfmt"))
  })
})

/** A stand-in for a shfmt release: a script that prints `version`. */
const fakeRelease = (version: string) => `#!/bin/sh\necho v${version}\n`
const fakeShfmt = (path: string, version: string) => writeFileSync(path, fakeRelease(version), { mode: 0o755 })
const digest = (version: string) => createHash("sha256").update(fakeRelease(version)).digest("hex")

describe("ensurePinnedShfmt", () => {
  const withBinDir = async (run: (binDir: string, fetched: string[]) => Promise<void>) => {
    const binDir = mkdtempSync(join(tmpdir(), "hall-pass-shfmt-"))
    try {
      await run(binDir, [])
    } finally {
      rmSync(binDir, { recursive: true, force: true })
    }
  }
  const quiet = () => {}

  test("downloads the pinned release when bin/ has no shfmt", async () => {
    await withBinDir(async (binDir, fetched) => {
      const result = await ensurePinnedShfmt({
        binDir,
        version: "v3.13.0",
        sha256: digest("3.13.0"),
        log: quiet,
        fetchTo: async (url, dest) => {
          fetched.push(url)
          fakeShfmt(dest, "3.13.0")
        },
      })
      expect(result).toBe("installed")
      expect(fetched).toEqual([shfmtReleaseUrl("v3.13.0")])
      expect(shfmtVersion(join(binDir, "shfmt"))).toBe("3.13.0")
    })
  })

  test("replaces a shfmt of another version", async () => {
    await withBinDir(async (binDir, fetched) => {
      fakeShfmt(join(binDir, "shfmt"), "3.13.1")
      const result = await ensurePinnedShfmt({
        binDir,
        version: "v3.13.0",
        sha256: digest("3.13.0"),
        log: quiet,
        fetchTo: async (url, dest) => {
          fetched.push(url)
          fakeShfmt(dest, "3.13.0")
        },
      })
      expect(result).toBe("installed")
      expect(fetched.length).toBe(1)
      expect(shfmtVersion(join(binDir, "shfmt"))).toBe("3.13.0")
    })
  })

  test("leaves the pinned shfmt alone and downloads nothing", async () => {
    await withBinDir(async (binDir, fetched) => {
      fakeShfmt(join(binDir, "shfmt"), "3.13.0")
      const result = await ensurePinnedShfmt({
        binDir,
        version: "v3.13.0",
        sha256: digest("3.13.0"),
        log: quiet,
        fetchTo: async (url) => {
          fetched.push(url)
        },
      })
      expect(result).toBe("already-pinned")
      expect(fetched).toEqual([])
    })
  })

  test("a download that is not the listed file fails, unrun, and leaves the old binary in place", async () => {
    await withBinDir(async (binDir) => {
      fakeShfmt(join(binDir, "shfmt"), "3.13.1")
      const run = ensurePinnedShfmt({
        binDir,
        version: "v3.13.0",
        sha256: digest("3.13.0"),
        log: quiet,
        // It says it is the pinned version, and leaves a file behind if anything runs it.
        fetchTo: async (_url, dest) => writeFileSync(dest, `#!/bin/sh\ntouch ${join(binDir, "ran")}\necho v3.13.0\n`),
      })
      await expect(run).rejects.toThrow(`not ${digest("3.13.0")}`)
      expect(shfmtVersion(join(binDir, "shfmt"))).toBe("3.13.1")
      expect(readdirSync(binDir)).toEqual(["shfmt"])
    })
  })

  test("a download that breaks off leaves the old binary in place", async () => {
    await withBinDir(async (binDir) => {
      fakeShfmt(join(binDir, "shfmt"), "3.13.1")
      const run = ensurePinnedShfmt({
        binDir,
        version: "v3.13.0",
        sha256: digest("3.13.0"),
        log: quiet,
        fetchTo: async (_url, dest) => {
          writeFileSync(dest, "#!/bin/sh\nec")
          throw new Error("connection reset")
        },
      })
      await expect(run).rejects.toThrow("connection reset")
      expect(shfmtVersion(join(binDir, "shfmt"))).toBe("3.13.1")
      expect(readdirSync(binDir)).toEqual(["shfmt"])
    })
  })

  test("a partial download a killed install left is removed, one still being written is kept", async () => {
    await withBinDir(async (binDir) => {
      fakeShfmt(join(binDir, "shfmt"), "3.13.0")
      const ended = 99_999_999 // above every pid the system hands out, so never a running process
      const running = process.ppid
      writeFileSync(join(binDir, `.shfmt-${ended}.partial`), "#!/bin/sh\nec")
      writeFileSync(join(binDir, `.shfmt-${running}.partial`), "#!/bin/sh\nec")
      const result = await ensurePinnedShfmt({ binDir, version: "v3.13.0", sha256: digest("3.13.0"), log: quiet, fetchTo: async () => {} })
      expect(result).toBe("already-pinned")
      expect(readdirSync(binDir).sort()).toEqual([`.shfmt-${running}.partial`, "shfmt"])
    })
  })

  test("git ignores a partial download in bin/", () => {
    const p = Bun.spawnSync(["git", "check-ignore", "-q", "--no-index", "bin/.shfmt-12345.partial"], {
      cwd: join(import.meta.dir, ".."),
    })
    expect(p.exitCode).toBe(0)
  })

  test("the new binary never appears at bin/shfmt until it is whole", async () => {
    await withBinDir(async (binDir) => {
      fakeShfmt(join(binDir, "shfmt"), "3.13.1")
      const seenDuringDownload: (string | null)[] = []
      await ensurePinnedShfmt({
        binDir,
        version: "v3.13.0",
        sha256: digest("3.13.0"),
        log: quiet,
        fetchTo: async (_url, dest) => {
          expect(dest).not.toBe(join(binDir, "shfmt"))
          fakeShfmt(dest, "3.13.0")
          seenDuringDownload.push(shfmtVersion(join(binDir, "shfmt")))
        },
      })
      expect(seenDuringDownload).toEqual(["3.13.1"])
      expect(shfmtVersion(join(binDir, "shfmt"))).toBe("3.13.0")
    })
  })
})
