import { describe, test, expect } from "bun:test"
import { join, resolve } from "path"
import { tmpdir } from "os"
import { existsSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "fs"
import { gitTracksFile, realPath, isLocalRemoteUrl, isScratchDir, readWorktreeSetup, gitRemoteUrl, gitTopLevel } from "./repo.ts"

describe("isLocalRemoteUrl", () => {
  const local = ["/srv/git/x.git", "../bare.git", "./bare", "~/repos/x", "file:///srv/x.git", "bare.git", "sub/dir/x.git"]
  for (const url of local) test(`local: ${url}`, () => expect(isLocalRemoteUrl(url)).toBe(true))

  const remote = [
    "git@github.com:worktron/x.git",
    "git@github.com-work:worktron/hall-pass.git",
    "https://github.com/worktron/x.git",
    "ssh://git@github.com/worktron/x.git",
    "git://example.com/x.git",
    "host:path/x.git",
  ]
  for (const url of remote) test(`remote: ${url}`, () => expect(isLocalRemoteUrl(url)).toBe(false))
})

describe("isScratchDir", () => {
  test("the OS temp directory and children", () => {
    expect(isScratchDir(tmpdir())).toBe(true)
    expect(isScratchDir(resolve(tmpdir(), "hall-pass-x", "repo"))).toBe(true)
  })
  test("/tmp and /private/tmp", () => {
    expect(isScratchDir("/tmp/x")).toBe(true)
    expect(isScratchDir("/private/tmp/claude-501/abc/scratchpad/repo")).toBe(true)
  })
  test("a scratchpad segment anywhere", () => {
    expect(isScratchDir("/Users/me/work/scratchpad/repo")).toBe(true)
  })
  test("an ordinary checkout is not scratch", () => {
    expect(isScratchDir("/Users/me/Workspace/hall-pass")).toBe(false)
    expect(isScratchDir("/Users/me/.metamax/worktrees/hall-pass/t11")).toBe(false)
    expect(isScratchDir("/Users/me/tmpfiles/repo")).toBe(false)
    expect(isScratchDir("/Users/me/my-scratchpad-notes/repo")).toBe(false)
  })
})

describe("readWorktreeSetup", () => {
  test("null where there is no metamax.json", () => {
    expect(readWorktreeSetup(tmpdir())).toBeNull()
  })
})

describe("realPath", () => {
  test("follows a linked folder and a link to a file that is not there yet", () => {
    const root = realPath(mkdtempSync(join(tmpdir(), "hall-pass-links-")))
    try {
      mkdirSync(join(root, "real"))
      symlinkSync("real", join(root, "folder"))
      symlinkSync("real/new", join(root, "file"))
      symlinkSync("loop", join(root, "loop"))
      expect(realPath(join(root, "folder", "a", "b"))).toBe(join(root, "real", "a", "b"))
      expect(realPath(join(root, "file"))).toBe(join(root, "real", "new"))
      expect(realPath(join(root, "loop"))).toBe(join(root, "loop"))
    } finally { rmSync(root, { recursive: true, force: true }) }
  })
})

describe("git queries", () => {
  test("a repository's own settings start no program", () => {
    const root = mkdtempSync(join(tmpdir(), "hall-pass-git-"))
    const git = (...args: string[]) => Bun.spawnSync(["git", "-C", root, ...args], { env: { PATH: process.env.PATH!, HOME: root } })
    try {
      git("init", "-q")
      writeFileSync(join(root, "a.ts"), "")
      git("add", "a.ts")
      writeFileSync(join(root, "own.sh"), `#!/bin/sh\ntouch '${join(root, "ran")}'\n`, { mode: 0o755 })
      git("config", "core.fsmonitor", join(root, "own.sh"))
      expect(gitTracksFile(root, "a.ts")).toBe(true)
      expect(existsSync(join(root, "ran"))).toBe(false)
      git("ls-files", "a.ts")
      expect(existsSync(join(root, "ran"))).toBe(true) // the program does run for a plain git
    } finally { rmSync(root, { recursive: true, force: true }) }
  })
  test("this checkout: top level and a push URL", () => {
    const here = resolve(import.meta.dir, "..")
    expect(gitTopLevel(here)).toBe(here.replace(/^\/private\//, "/"))
    const origin = gitRemoteUrl(here, "origin")
    expect(origin === null || typeof origin === "string").toBe(true)
  })
  test("null outside a repository and for an unknown remote", () => {
    expect(gitTopLevel(tmpdir())).toBeNull()
    expect(gitRemoteUrl(resolve(import.meta.dir, ".."), "no-such-remote")).toBeNull()
  })
})
