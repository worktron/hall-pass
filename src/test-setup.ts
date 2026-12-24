/**
 * Test preload, loaded once per test process by bunfig.toml's `[test] preload`.
 *
 * Some tests judge dozens of lines in one test, and each line starts shfmt, and
 * git for a push: "a push that names no branch goes where the line left the
 * repository" (stated-rules.test.ts) and "a tracked or trusted file named as an
 * option's value" (evaluate.test.ts). They take under a second alone and more
 * than bun's 5000ms default on a Mac running many threads. A test past its limit has
 * its processes killed, so the second one then failed on a wrong answer: the
 * parser it was waiting for was gone.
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
