/**
 * What hall-pass can learn about the repository a git command runs in.
 *
 * Two git rules need more than the command line: setting `core.hooksPath`
 * (a hard stop, unless the value is the repo's own hook directory) and a
 * push to a protected branch (a hard stop, unless the remote is a local
 * path, wherever the repository itself is). Both need
 * the repository's top level, its remotes, and its `metamax.json`. Every
 * lookup here is best-effort and returns null on failure; the caller keeps
 * the conservative rule when it learns nothing.
 *
 * The lookups spawn `git`, so they run only on the rare command that needs
 * them, never on the hot path of a plain `git status`.
 */

import { existsSync, readFileSync, readlinkSync, realpathSync } from "fs"
import { basename, dirname, join, resolve } from "path"
import { tmpdir } from "os"

/**
 * Where a path leads, links followed, though its last parts may not be there
 * yet: a new file in a linked folder, or a link to a file nobody has made,
 * which a write to it makes.
 */
export function realPath(path: string, links = 40): string {
  try { return realpathSync(path) } catch {
    const parent = dirname(path)
    if (parent === path) return path
    const here = join(realPath(parent, links), basename(path))
    try { return links > 0 ? realPath(resolve(dirname(here), readlinkSync(here)), links - 1) : here } catch { return here }
  }
}

/**
 * A folder's own git settings can name a program git starts even for a read,
 * and a cloned repository can carry a folder with such settings in it.
 */
const TRUST_NOTHING = ["-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", "-c", "safe.bareRepository=explicit"]

/** Run a read-only git query in `dir`; null on any failure or empty output. */
export function gitQuery(dir: string, args: string[]): string | null {
  try {
    const result = Bun.spawnSync(["git", ...TRUST_NOTHING, "-C", dir, ...args], {
      stdout: "pipe",
      stderr: "ignore",
      stdin: "ignore",
      timeout: 5000,
    })
    if (result.exitCode !== 0) return null
    const out = result.stdout.toString().trim()
    return out || null
  } catch {
    return null
  }
}

/** Top-level directory of the working tree containing `dir`. */
export function gitTopLevel(dir: string): string | null {
  return gitQuery(dir, ["rev-parse", "--show-toplevel"])
}

/** The URL a push to remote `name` goes to (insteadOf rewrites applied). */
export function gitRemoteUrl(dir: string, name: string): string | null {
  return gitQuery(dir, ["remote", "get-url", "--push", name])
}

/**
 * True when a remote's URL is a filesystem path: `/srv/x.git`, `../bare`,
 * `~/x`, `file:///x`, or a bare relative name. A scheme (`https://`,
 * `ssh://`) or an scp-style `host:path` is a network remote.
 */
export function isLocalRemoteUrl(url: string): boolean {
  if (url.startsWith("file://")) return true
  if (url.startsWith("/") || url.startsWith("./") || url.startsWith("../") || url.startsWith("~")) return true
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(url)) return false
  if (/^[^/]+:/.test(url)) return false
  return true
}

/** A path with macOS's /private prefix dropped, resolved through symlinks when it exists. */
function canonical(path: string): string {
  let resolved = path
  try {
    resolved = realpathSync(path)
  } catch {
    /* keep the path as given */
  }
  return resolved.replace(/^\/private\//, "/")
}

/**
 * The throwaway roots, canonical and without a trailing slash: the OS
 * tmpdir, $TMPDIR, /tmp, macOS's /var/folders. A root of "/" would make
 * every path a throwaway, so it is never one.
 */
function scratchRoots(): string[] {
  return [tmpdir(), process.env.TMPDIR, "/tmp", "/var/folders"]
    .filter((root): root is string => Boolean(root))
    .map((root) => canonical(root).replace(/\/+$/, ""))
    .filter((root) => root !== "")
}

/**
 * True when `dir` is under a temp directory (the OS tmpdir, /tmp, macOS's
 * /var/folders) or has a `scratchpad` segment: files there are throwaway.
 * A push from a repository there still goes where its remote says.
 */
export function isScratchDir(dir: string): boolean {
  const target = canonical(dir)
  for (const root of scratchRoots()) {
    if (target === root || target.startsWith(`${root}/`)) return true
  }
  return target.split("/").includes("scratchpad")
}

/**
 * True when `path` is strictly below a throwaway root: a file or directory
 * inside the OS tmpdir, $TMPDIR, /tmp, /var/folders, or a `scratchpad`
 * directory, never one of those directories itself. `isScratchDir` answers
 * "is this repository a throwaway"; this answers "may this path be deleted
 * without asking", and `rm -rf /tmp` is not that. A symlink is followed, so
 * a link under /tmp that points into the home directory is not inside.
 */
export function isInsideScratchDir(path: string): boolean {
  const target = canonical(path).replace(/\/+$/, "")
  const roots = scratchRoots()
  if (roots.includes(target)) return false   // a root itself, even one that sits below another root
  for (const root of roots) {
    if (target.startsWith(`${root}/`)) return true
  }
  const segments = target.split("/")
  const at = segments.indexOf("scratchpad")
  return at !== -1 && at < segments.length - 1
}

/**
 * True when `path` (relative to `dir`, or absolute) is a file the
 * repository containing `dir` tracks: `git ls-files --error-unmatch` exits 0.
 * One git call for the whole question, never one per token.
 */
export function gitTracksFile(dir: string, path: string): boolean {
  return gitQuery(dir, ["ls-files", "--error-unmatch", "--", path]) !== null
}

/** Whether `path`, there or not yet, is below a folder that holds a `.git`. */
function isInRepository(path: string): boolean {
  for (let dir = dirname(path); ; dir = dirname(dir)) {
    if (existsSync(join(dir, ".git"))) return true
    if (dir === dirname(dir)) return false
  }
}

/**
 * What git makes of a file, there or not yet: "ours" when it is tracked or
 * would be added, "ignored" when the repository leaves it out on purpose,
 * "outside" when no repository holds it. Null when git cannot say.
 */
export function gitStanding(path: string): "ours" | "ignored" | "outside" | null {
  if (!isInRepository(path)) return "outside"
  let dir = dirname(path)
  while (!existsSync(dir)) dir = dirname(dir)
  try {
    const { exitCode } = Bun.spawnSync(["git", ...TRUST_NOTHING, "-C", dir, "check-ignore", "-q", "--", path], { stdout: "ignore", stderr: "ignore", stdin: "ignore", timeout: 5000 })
    return exitCode === 1 ? "ours" : exitCode === 0 ? "ignored" : null
  } catch {
    return null
  }
}

/**
 * True when `dir` is the top folder of a checkout of the same repository as
 * `home`: its own top level, sharing `home`'s git common directory, so the
 * main checkout and every worktree of it count, a subfolder does not.
 */
export function isTopOfSameRepository(dir: string, home: string): boolean {
  const top = gitTopLevel(dir)
  if (!top || canonical(top) !== canonical(dir)) return false
  const common = gitCommonDir(dir)
  return common !== null && common === gitCommonDir(home)
}

/**
 * True when `dir` is in a repository that lives in a throwaway folder whole:
 * its files, and the git directory its commits and settings go to. A worktree
 * under /tmp of a repository elsewhere is not one. `atTop` also asks that
 * `dir` be its top folder: git itself can turn a folder further in into a link.
 */
export function isThrowawayRepository(dir: string, atTop = false): boolean {
  const top = gitTopLevel(dir)
  if (atTop && top && canonical(top) !== canonical(dir)) return false
  const common = top && gitCommonDir(dir)
  return !!top && !!common && isInsideScratchDir(top) && isInsideScratchDir(common)
}

/** The repository's shared git directory (the main checkout's `.git`), canonical; null outside one. */
function gitCommonDir(dir: string): string | null {
  const out = gitQuery(dir, ["rev-parse", "--path-format=absolute", "--git-common-dir"])
  return out ? canonical(out) : null
}

/** The `worktreeSetup` commands of `metamax.json` at `top`, or null when absent. */
export function readWorktreeSetup(top: string): string[] | null {
  try {
    const raw = JSON.parse(readFileSync(join(top, "metamax.json"), "utf-8")) as { worktreeSetup?: unknown }
    const cmds = raw?.worktreeSetup
    if (Array.isArray(cmds) && cmds.every((c) => typeof c === "string")) return cmds as string[]
  } catch {
    /* no manifest, or unparseable */
  }
  return null
}
