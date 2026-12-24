/**
 * Test preload — loaded once per test process via bunfig.toml `[test] preload`.
 *
 * The hook integration tests (hook.test.ts, adversarial.test.ts) spawn a fresh
 * `bun src/hook.ts` subprocess per case (~300 total). A cold bun spawn is ~0.4s
 * normally, but balloons past bun's 5000ms default per-test timeout when the
 * machine is under load (e.g. overlapping test runs), causing spurious
 * "timed out after 5000ms" failures. The fail count tracked wall-clock time,
 * not code. 20s gives ample headroom so transient slow spawns don't flake.
 *
 * Note: bun does NOT honor `[test] timeout` in bunfig.toml, and on 1.5.0 a call
 * here reaches only the first test file, so package.json's test script passes
 * --timeout too. A test past its limit has its processes killed, which can
 * change the answer it checks.
 */
import { setDefaultTimeout } from "bun:test"
import { ensurePinnedShfmt } from "./shfmt-install.ts"

setDefaultTimeout(20_000)

// bin/ is not in git, so a checkout that only installs packages may hold an
// older shfmt, whose trees these tests are not written for.
await ensurePinnedShfmt({ log: () => {} })
