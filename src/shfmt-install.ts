/**
 * Puts the pinned shfmt in hall-pass's bin/, where findShfmt looks first.
 *
 * parser.ts reads its operator tables off this one shfmt version, so hall-pass
 * must run it and not whichever shfmt happens to be on PATH. Both setup
 * (install.ts) and a new worktree's setup (metamax.json) call this.
 *
 * Run directly: `bun src/shfmt-install.ts`.
 */

import { createHash } from "node:crypto"
import { chmodSync, existsSync, mkdirSync, readdirSync, readFileSync, renameSync, rmSync } from "node:fs"
import { resolve } from "node:path"

export const SHFMT_VERSION = "v3.15.0"

/**
 * SHA-256 of each platform's binary of SHFMT_VERSION, as GitHub lists it on
 * the release. Every hook runs this program, so a download is checked by what
 * it is, not by the version it says it is. Changes together with the version.
 */
const SHFMT_SHA256: Record<string, string> = {
  darwin_amd64: "443074cbeda9421d3733e33f2600f918f92a0e3386dfd012379a7c933f06e89d",
  darwin_arm64: "f47c095e05b61181986ae2043ff5025b6b7232ac194a75f519ab3f8e364653a9",
  linux_amd64: "f2492d84c0608cccadabf7b1f94f0b669352f17c5d19ecac5f1418b6835f5e41",
  linux_arm64: "80d76b688845a088c186a33842ab92678de473535e8c4a52a8777d0c69bd435a",
}

const PLATFORM = `${process.platform === "darwin" ? "darwin" : "linux"}_${process.arch === "arm64" ? "arm64" : "amd64"}`

export const BUNDLED_SHFMT_DIR = resolve(import.meta.dir, "..", "bin")

/** The version a shfmt binary reports, without its leading "v", or null when it does not run. */
export function shfmtVersion(bin: string): string | null {
  if (!existsSync(bin)) return null
  try {
    const p = Bun.spawnSync([bin, "--version"])
    if (p.exitCode !== 0) return null
    return p.stdout.toString().trim().replace(/^v/, "")
  } catch {
    return null
  }
}

export function shfmtReleaseUrl(version = SHFMT_VERSION): string {
  return `https://github.com/mvdan/sh/releases/download/${version}/shfmt_${version}_${PLATFORM}`
}

/** Writes the binary at `url` to `dest`. Throws when the download fails. */
async function download(url: string, dest: string): Promise<void> {
  const resp = await fetch(url)
  if (!resp.ok) throw new Error(`Failed to download shfmt: ${resp.status} ${resp.statusText} (${url})`)
  await Bun.write(dest, resp)
}

export const sha256 = (path: string): string => createHash("sha256").update(readFileSync(path)).digest("hex")

export type EnsureResult = "already-pinned" | "installed"

const PARTIAL = /^\.shfmt-(\d+)\.partial$/

function isRunning(pid: number): boolean {
  try {
    process.kill(pid, 0)
    return true
  } catch (err) {
    // EPERM: the process exists but belongs to someone else.
    return (err as NodeJS.ErrnoException).code === "EPERM"
  }
}

/**
 * Removes the half-downloaded files an install left in `binDir` when it was
 * killed mid-download. A file whose process is still running is another
 * install at work, and is left to it.
 */
export function clearLeftoverPartials(binDir: string, log: (line: string) => void = console.log): string[] {
  let names: string[]
  try {
    names = readdirSync(binDir)
  } catch {
    return []
  }
  const removed: string[] = []
  for (const name of names) {
    const pid = Number(PARTIAL.exec(name)?.[1])
    if (!pid || pid === process.pid || isRunning(pid)) continue
    rmSync(resolve(binDir, name), { force: true })
    removed.push(name)
  }
  if (removed.length) log(`Removed leftover partial downloads: ${removed.join(", ")}`)
  return removed
}

/**
 * Makes `<binDir>/shfmt` the pinned binary: leaves it when it already is,
 * else downloads the pinned release over it. Throws, before running it, when
 * the downloaded file is not the one the release lists.
 */
export async function ensurePinnedShfmt(opts: {
  binDir?: string
  version?: string
  sha256?: string
  fetchTo?: (url: string, dest: string) => Promise<void>
  log?: (line: string) => void
} = {}): Promise<EnsureResult> {
  const binDir = opts.binDir ?? BUNDLED_SHFMT_DIR
  const version = opts.version ?? SHFMT_VERSION
  const fetchTo = opts.fetchTo ?? download
  const log = opts.log ?? console.log
  const dest = resolve(binDir, "shfmt")
  const want = opts.sha256 ?? SHFMT_SHA256[PLATFORM]!

  clearLeftoverPartials(binDir, log)
  if (existsSync(dest) && sha256(dest) === want) {
    log(`shfmt ${version} already at ${dest}`)
    return "already-pinned"
  }

  const have = shfmtVersion(dest)
  log(have ? `shfmt at ${dest} is ${have}, replacing it with the pinned ${version}` : `Downloading shfmt ${version}...`)
  mkdirSync(binDir, { recursive: true })
  // Every hook runs bin/shfmt, so the new binary is written beside it, checked,
  // and renamed over it: no hook sees a partial file, and a failed download
  // leaves the old binary in place.
  const partial = resolve(binDir, `.shfmt-${process.pid}.partial`)
  try {
    await fetchTo(shfmtReleaseUrl(version), partial)
    const got = sha256(partial)
    if (got !== want) throw new Error(`downloaded shfmt has SHA-256 ${got}, not ${want}; ${dest} left as it was`)
    chmodSync(partial, 0o755)
    renameSync(partial, dest)
  } finally {
    rmSync(partial, { force: true })
  }
  log(`Installed shfmt ${version} to ${dest}`)
  return "installed"
}

if (import.meta.main) {
  try {
    await ensurePinnedShfmt()
  } catch (err) {
    console.error(err instanceof Error ? err.message : String(err))
    process.exit(1)
  }
}
