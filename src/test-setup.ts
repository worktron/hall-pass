/**
 * Test preload, loaded once per test process by bunfig.toml's `[test] preload`.
 *
 * A test here can start shfmt, git or a whole hook, and on a Mac running many
 * threads those can take longer than bun's 5000ms default. A test past its limit
 * has its processes killed, so it can also fail on a wrong answer: the parser it
 * was waiting for is gone. Keep a test to a few such starts.
 *
 * bun does NOT honor `[test] timeout` in bunfig.toml, and on 1.5.0 the call here
 * reaches only the first test file, so package.json's test script passes
 * --timeout: run `bun run test`.
 */
import { setDefaultTimeout } from "bun:test"
import { ensurePinnedShfmt } from "./shfmt-install.ts"

setDefaultTimeout(20_000)

// bin/ is not in git, so a checkout that only installs packages may hold an
// older shfmt, whose trees these tests are not written for.
await ensurePinnedShfmt({ log: () => {} })
