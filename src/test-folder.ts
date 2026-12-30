/** For tests of commands that name `.`: the checkout's own folder may have a protected name, such as a worktree called `secret-notes`. */
import { mkdtempSync, rmSync } from "fs"
import { tmpdir } from "os"
import { join } from "path"

/** Runs `run` with the working folder an empty one of its own, then goes back. */
export async function inPlainFolder<T>(run: () => Promise<T>): Promise<T> {
  const before = process.cwd()
  const folder = mkdtempSync(join(tmpdir(), "hall-pass-plain-"))
  process.chdir(folder)
  try {
    return await run()
  } finally {
    process.chdir(before)
    rmSync(folder, { recursive: true })
  }
}
