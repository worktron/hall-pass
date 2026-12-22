import { afterAll, describe, test, expect } from "bun:test"
import { resolve } from "path"
import { existsSync, mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "fs"
import { tmpdir } from "os"
import { decide, reasonOf, type HookDecision } from "./decide.ts"
import { loadConfig, type HallPassConfig } from "./config.ts"
import { literalVariables } from "./vars.ts"
import { findLandingEvals, isPublishingScript } from "./metamax-scripts.ts"

/**
 * metamax's own scripts, run from another project's thread: the review
 * (`bash "$METAMAX_HOME/scripts/review-branch.sh"`), the verifier by its
 * full path, and the landing steps after the landing eval
 * (`eval "$(bun "$METAMAX_HOME/scripts/landing-skills/landing.ts" --land)"
 * && bash "$LANDING_SCRIPTS/gates.sh"`). Each is the tracked file of
 * metamax's repository, so it is allowed like `bash scripts/x.sh` inside a
 * repository; the landing scripts that push or merge stay with auto mode.
 */

const bundledShfmt = resolve(import.meta.dir, "..", "bin", "shfmt")
const shfmtBin = existsSync(bundledShfmt) ? bundledShfmt : "shfmt"

let _config: HallPassConfig | undefined
async function getConfig(): Promise<HallPassConfig> {
  return (_config ??= await loadConfig())
}

function git(dir: string, ...args: string[]): void {
  const r = Bun.spawnSync(["git", "-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.com", ...args], { stdout: "ignore", stderr: "pipe" })
  if (r.exitCode !== 0) throw new Error(`git ${args.join(" ")}: ${r.stderr.toString()}`)
}

const LANDING = [
  "landing.ts", "gates.sh", "rebase-onto-base.sh", "review.sh", "sync-local.sh",
  "push-branch.sh", "merge-pr.sh", "run-land-main.sh", "land-and-wait.sh", "land-local.sh", "land-remote.sh",
  "push-staging.sh", "open-pr.ts", "may-merge.ts",
]

/** A stand-in for metamax's checkout: its scripts, the landing ones, and heavy-run.sh, all tracked. */
function metamaxRepository(dir: string): void {
  mkdirSync(resolve(dir, "scripts", "landing-skills"), { recursive: true })
  for (const name of ["review-branch.sh", "verify-branch.sh", "heavy-run.sh", "gate-slot.sh", "no-screen.sh", "land-main.sh", "land-slot.sh", "release.sh"]) writeFileSync(resolve(dir, "scripts", name), "#!/bin/bash\n")
  for (const name of LANDING) writeFileSync(resolve(dir, "scripts", "landing-skills", name), "#!/bin/bash\n")
  git(dir, "init", "-q")
  git(dir, "add", "scripts")
  git(dir, "commit", "-q", "-m", "init")
}

// metamax, another project the thread works in, a copy of metamax's layout
// that no repository tracks, a metamax whose landing.ts is untracked, and
// one whose landing.ts is a symlink to the untracked copy.
const root = realpathSync(mkdtempSync(resolve(tmpdir(), "hall-pass-metamax-scripts-")))
afterAll(() => rmSync(root, { recursive: true, force: true }))
const home = resolve(root, "metamax")
const project = resolve(root, "project")
const loose = resolve(root, "loose")
const untrackedLanding = resolve(root, "metamax-untracked-landing")
const symlinkedLanding = resolve(root, "metamax-symlinked-landing")
metamaxRepository(home)
writeFileSync(resolve(home, "scripts", "untracked.sh"), "#!/bin/bash\n")
mkdirSync(project)
git(project, "init", "-q")
mkdirSync(resolve(loose, "scripts", "landing-skills"), { recursive: true })
for (const name of ["review-branch.sh", "verify-branch.sh"]) writeFileSync(resolve(loose, "scripts", name), "#!/bin/bash\n")
for (const name of LANDING) writeFileSync(resolve(loose, "scripts", "landing-skills", name), "#!/bin/bash\n")
metamaxRepository(untrackedLanding)
git(untrackedLanding, "rm", "-q", "--cached", "scripts/landing-skills/landing.ts")
metamaxRepository(symlinkedLanding)
rmSync(resolve(symlinkedLanding, "scripts", "landing-skills", "landing.ts"))
symlinkSync(resolve(loose, "scripts", "landing-skills", "landing.ts"), resolve(symlinkedLanding, "scripts", "landing-skills", "landing.ts"))

interface Where { cwd?: string; metamaxHome?: string | null; landingScripts?: string }

/** The line as the hook judges it in auto mode: allowed, or handed to auto mode's reviewer. */
async function run(command: string, where: Where = {}): Promise<HookDecision> {
  return decide("Bash", { command }, {
    config: await getConfig(),
    shfmtBin,
    debug: () => {},
    audit: { log: () => {}, event: () => {} },
    mode: "auto",
    cwd: "cwd" in where ? where.cwd : project,
    metamaxHome: where.metamaxHome === null ? undefined : where.metamaxHome ?? home,
    landingScripts: where.landingScripts,
  })
}

async function allowed(command: string, where?: Where): Promise<void> {
  const d = await run(command, where)
  expect({ command, decision: d.decision, reason: reasonOf(d) }).toEqual({ command, decision: "allow", reason: "all commands safe" })
}

async function handedOver(command: string, where?: Where): Promise<void> {
  const d = await run(command, where)
  expect({ command, decision: d.decision }).toEqual({ command, decision: "pass" })
}

const EVAL = 'eval "$(bun "$METAMAX_HOME/scripts/landing-skills/landing.ts" --land)"'

describe("metamax's review and verify scripts from another project", () => {
  test("bash \"$METAMAX_HOME/scripts/review-branch.sh\" → allow, in every spelling of the variable", async () => {
    await allowed('bash "$METAMAX_HOME/scripts/review-branch.sh"')
    await allowed('bash "${METAMAX_HOME}/scripts/review-branch.sh"')
    await allowed("bash $METAMAX_HOME/scripts/review-branch.sh")
    await allowed('bash "$METAMAX_HOME/scripts/review-branch.sh" 2>&1 | tail -40')
  })

  test("bash /abs/path/to/metamax/scripts/verify-branch.sh from another repository's cwd → allow, with no cwd too", async () => {
    await allowed(`bash ${home}/scripts/verify-branch.sh`)
    await allowed(`bash ${home}/scripts/verify-branch.sh`, { cwd: undefined })
    await allowed(`bash ${home}/scripts/verify-branch.sh`, { metamaxHome: null })
  })

  test("a line that writes METAMAX_HOME by a brace or glob → handed over", async () => {
    await handedOver(`read -r METAMAX_{HOME,} <<< ${loose}; bash "$METAMAX_HOME/scripts/review-branch.sh"`)
    await handedOver(`export METAMAX_{HOME,}=${loose}; bash "$METAMAX_HOME/scripts/review-branch.sh"`)
    await handedOver(`read -r METAMAX_HOM? <<< ${loose}; bash "$METAMAX_HOME/scripts/review-branch.sh"`)
  })

  test("a line that sets METAMAX_HOME first → handed over", async () => {
    await handedOver(`METAMAX_HOME=${loose}; bash "$METAMAX_HOME/scripts/review-branch.sh"`)
    await handedOver(`export METAMAX_HOME=${loose}; bash "$METAMAX_HOME/scripts/review-branch.sh"`)
    await handedOver(`METAMAX_HOME=${untrackedLanding}; bash "$METAMAX_HOME/scripts/untracked.sh"`)
  })

  test("an untracked script under $METAMAX_HOME, or a file no repository tracks → handed over", async () => {
    await handedOver('bash "$METAMAX_HOME/scripts/untracked.sh"')
    await handedOver(`bash ${loose}/scripts/verify-branch.sh`)
  })

  test("no METAMAX_HOME where hall-pass runs → handed over", async () => {
    await handedOver('bash "$METAMAX_HOME/scripts/review-branch.sh"', { metamaxHome: null })
  })
})

describe("metamax's landing eval", () => {
  test("the eval alone, and bun of a script in the folder it names → allow", async () => {
    await allowed(EVAL)
    await allowed('eval "$(bun "$METAMAX_HOME/scripts/landing-skills/landing.ts")"')
    await allowed(`${EVAL} && bun "$LANDING_SCRIPTS/may-merge.ts"`)
  })

  test("bash \"$LANDING_SCRIPTS/<x>.sh\" after it → allow, for the scripts that neither push nor merge", async () => {
    for (const name of ["gates.sh", "rebase-onto-base.sh", "review.sh", "sync-local.sh"]) {
      await allowed(`${EVAL} && bash "$LANDING_SCRIPTS/${name}" land`)
    }
    await allowed(`cd ${project} && ${EVAL} && bash "$LANDING_SCRIPTS/rebase-onto-base.sh" land; echo "exit=$?"; git log --oneline -3`)
    await allowed(`${EVAL}\nnohup bash "$LANDING_SCRIPTS/gates.sh" > /tmp/gates.log 2>&1 &`)
  })

  test("the scripts that push, merge or open a pull request → handed over, however their path is spelled", async () => {
    const folder = resolve(home, "scripts", "landing-skills")
    for (const name of ["push-branch.sh", "merge-pr.sh", "run-land-main.sh", "land-and-wait.sh", "land-local.sh", "land-remote.sh", "push-staging.sh"]) {
      await handedOver(`${EVAL} && bash "$LANDING_SCRIPTS/${name}" "$BASE"`)
      await handedOver(`bash "$METAMAX_HOME/scripts/landing-skills/${name}"`)
      await handedOver(`bash "$METAMAX_HOME/scripts/landing-skills/./${name}"`)
      await handedOver(`bash "$METAMAX_HOME/scripts/landing-skills//${name}"`)
      await handedOver(`bash ${home}/scripts/landing-skills/${name}`)
      await handedOver(`bash scripts/landing-skills/${name}`, { cwd: home })
      await handedOver(`bash landing-skills/${name}`, { cwd: resolve(home, "scripts") })
      await handedOver(`bash ${name}`, { cwd: folder })
      await handedOver(`cd ${folder} && bash ${name}`)
    }
    for (const name of ["land-main.sh", "land-slot.sh", "release.sh"]) {
      await handedOver(`bash "$METAMAX_HOME/scripts/${name}"`)
      await handedOver(`bash ${home}/scripts/./${name}`)
    }
  })

  test("bun of open-pr.ts, which opens a pull request → handed over; other landing scripts by bun → allow", async () => {
    await handedOver(`${EVAL} && bun "$LANDING_SCRIPTS/open-pr.ts" "$BASE" "title" /tmp/pr-body.md`)
    await handedOver('bun "$METAMAX_HOME/scripts/landing-skills/open-pr.ts" main title /tmp/body.md')
    await handedOver('bun run "$METAMAX_HOME/scripts/landing-skills/open-pr.ts" main title /tmp/body.md')
    await handedOver(`${EVAL} && bun --cwd /tmp "$LANDING_SCRIPTS/open-pr.ts" "$BASE" title /tmp/body.md`)
    await handedOver(`${EVAL} && bun --silent run "$LANDING_SCRIPTS/open-pr.ts" "$BASE" title /tmp/body.md`)
    await handedOver(`${EVAL} && bun run --cwd /tmp "$LANDING_SCRIPTS/open-pr.ts" "$BASE" title /tmp/body.md`)
    await allowed(`${EVAL} && bun "$LANDING_SCRIPTS/may-merge.ts"`)
  })

  test("metamax's scripts that run their arguments as a command → handed over, however they are reached", async () => {
    for (const name of ["gate-slot.sh", "no-screen.sh"]) {
      await handedOver(`bash "$METAMAX_HOME/scripts/${name}" rm -rf ~/Workspace/x`)
      await handedOver(`bash ${home}/scripts/${name} echo hi`)
      await handedOver(`bash scripts/${name} echo hi`, { cwd: home })
    }
    // heavy-run.sh is looked through to its command when recognized
    // (wrappers.ts); unrecognized, as with no METAMAX_HOME, it is not a
    // tracked script either.
    await handedOver(`bash ${home}/scripts/heavy-run.sh echo hi`, { metamaxHome: null })
    await handedOver(`bash scripts/heavy-run.sh echo hi`, { cwd: home, metamaxHome: null })
  })

  test("the names it writes are values the line cannot pin down: an earlier BASE does not stand for the pushed branch", async () => {
    // This checkout has an origin, so the push rule reads its target.
    const checkout = resolve(import.meta.dir, "..")
    expect(reasonOf(await run(`BASE=feature; git push origin "HEAD:$BASE"`, { cwd: checkout }))).toBe("all commands safe")
    const d = await run(`BASE=feature; ${EVAL} && git push origin "HEAD:$BASE"`, { cwd: checkout })
    expect({ decision: d.decision, reason: reasonOf(d) }).toEqual({ decision: "pass", reason: "deferred to classifier: git: push target in a variable" })
  })

  test("a line that can change what bun or eval runs → the eval is not recognized", async () => {
    for (const before of [
      "bun() { echo 'git push --force origin main'; }; ",
      "eval() { :; }; ",
      "hash -p /tmp/evil bun; ",
      "builtin hash -p /tmp/evil bun; ",
      "PATH=/tmp/evil:$PATH; ",
      "export PATH=/tmp/evil:$PATH; ",
      "read -r PA\\TH <<< /tmp/evil; ",
      "read -r 'PA'TH <<< /tmp/evil; ",
      "read -r P{A,}TH <<< /tmp/evil; ",
    ]) {
      await handedOver(`${before}${EVAL} && bash "$LANDING_SCRIPTS/gates.sh"`)
      await handedOver(`${before}${EVAL}`)
    }
  })

  test("braces inside quotes or a heredoc are not expanded, and leave the eval recognized", async () => {
    await allowed(`${EVAL} && bash "$LANDING_SCRIPTS/gates.sh" && echo "checked {a,b}"`)
    await allowed(`${EVAL} && cat <<'EOF'\nimport { a, b } from "x"\nEOF`)
  })

  test("it leaves the line's own variables readable", async () => {
    await allowed(`S=/tmp/hall-pass-landing-x && ${EVAL} && rm -rf $S`)
  })

  test("a read of $LANDING_SCRIPTS before the eval → handed over", async () => {
    await handedOver(`bash "$LANDING_SCRIPTS/gates.sh"; ${EVAL}`)
  })

  test("another flag, a redirect inside, or more words → the eval is not recognized", async () => {
    for (const inner of ["--branch", "--land 2>/dev/null", "--land extra"]) {
      await handedOver(`eval "$(bun "$METAMAX_HOME/scripts/landing-skills/landing.ts" ${inner})" && bash "$LANDING_SCRIPTS/gates.sh"`)
    }
    await handedOver('eval $(bun "$METAMAX_HOME/scripts/landing-skills/landing.ts" --land)')
    await handedOver('eval "$(bun $METAMAX_HOME/scripts/landing-skills/landing.ts --land)"')
    await handedOver('eval "$(bun "$METAMAX_HOME/scripts/landing-skills/landing.ts" --land)" x')
  })

  test("a line that sets METAMAX_HOME → not recognized", async () => {
    await handedOver(`METAMAX_HOME=${home}; ${EVAL} && bash "$LANDING_SCRIPTS/gates.sh"`)
    await handedOver(`${EVAL} && export METAMAX_HOME=${home} && bash "$LANDING_SCRIPTS/gates.sh"`)
  })

  test("landing.ts that is untracked or a symlink, or no METAMAX_HOME → not recognized", async () => {
    await handedOver(`${EVAL} && bash "$LANDING_SCRIPTS/gates.sh"`, { metamaxHome: untrackedLanding })
    await handedOver(EVAL, { metamaxHome: untrackedLanding })
    await handedOver(EVAL, { metamaxHome: symlinkedLanding })
    await handedOver(EVAL, { metamaxHome: null })
  })

  test("an inherited LANDING_SCRIPTS that names another folder → handed over; the same folder → allow", async () => {
    await handedOver(`${EVAL} && bash "$LANDING_SCRIPTS/gates.sh"`, { landingScripts: resolve(loose, "scripts", "landing-skills") })
    await allowed(`${EVAL} && bash "$LANDING_SCRIPTS/gates.sh"`, { landingScripts: resolve(home, "scripts", "landing-skills") })
  })

  test("heavy-run.sh after the eval is looked through to its command, as without it", async () => {
    await allowed(`${EVAL} && bash "$METAMAX_HOME/scripts/heavy-run.sh" bun test`)
    expect((await run(`${EVAL} && bash "$METAMAX_HOME/scripts/heavy-run.sh" rm -rf ~`)).decision).not.toBe("allow")
  })
})

describe("the parts", () => {
  function parse(command: string): unknown {
    const r = Bun.spawnSync([shfmtBin, "-ln", "bash", "--tojson"], { stdin: new TextEncoder().encode(command) })
    return JSON.parse(r.stdout.toString())
  }
  const folder = resolve(home, "scripts", "landing-skills")
  const known = (command: string, inherited?: string) => {
    const ast = parse(command)
    const vars = literalVariables(ast, { evals: findLandingEvals(ast, home, command), folder, inherited })
    return Object.fromEntries([...vars].map(([k, v]) => [k, v.value]))
  }

  test("the eval sets LANDING_SCRIPTS to its folder and drops the other names it writes", () => {
    expect(known(`S=/tmp/a; ${EVAL}`)).toEqual({ S: "/tmp/a", LANDING_SCRIPTS: folder })
    expect(known(`BASE=/tmp/a; ${EVAL}`)).toEqual({ LANDING_SCRIPTS: folder })
    expect(known(`LANDING_SCRIPTS=/tmp/a; ${EVAL}`)).toEqual({})
    expect(known(EVAL, "/elsewhere")).toEqual({})
  })

  test("any other eval keeps the line unreadable", () => {
    expect(known("S=/tmp/a; eval x")).toEqual({})
  })

  test("the scripts that publish are known by their file name, whatever the folder", () => {
    expect(isPublishingScript("/x/scripts/landing-skills/merge-pr.sh")).toBe(true)
    expect(isPublishingScript("scripts/landing-skills/./push-branch.sh")).toBe(true)
    expect(isPublishingScript("merge-pr.sh")).toBe(true)
    expect(isPublishingScript("$LANDING_SCRIPTS/open-pr.ts")).toBe(true)
    expect(isPublishingScript("/x/scripts/release.sh")).toBe(true)
    expect(isPublishingScript("/x/scripts/landing-skills/gates.sh")).toBe(false)
    expect(isPublishingScript("/x/scripts/landing-skills/may-merge.ts")).toBe(false)
  })
})
