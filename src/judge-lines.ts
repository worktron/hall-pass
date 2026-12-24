/**
 * Judges a list of command lines in a process of its own, for
 * harmless-commands.test.ts and stated-rules.test.ts: the home folder is read once, when a process
 * starts, so a test that needs its own ~/.ssh and simulators sets HOME here.
 *
 * Input, as JSON on stdin: {cwd, lines}. Output: one word per line, what the
 * hook does with it in auto mode.
 */
import { decide, findShfmt } from "./decide.ts"
import { loadConfig } from "./config.ts"

/** `stopped` asks the user in every mode, or is refused; `reviewed` leaves it to Claude Code's own review. */
export type Judgment = "allowed" | "reviewed" | "stopped"

export interface JudgePlace {
  home: string
  temp: string
  cwd: string
  /** Put before the PATH's own folders. */
  firstOnPath?: string
}

/** What the hook, started in `cwd` with a home and temp folder of its own, does with each line. */
export async function judgeLines({ home, temp, cwd, firstOnPath }: JudgePlace, lines: string[]): Promise<Judgment[]> {
  const proc = Bun.spawn([process.execPath, import.meta.path], {
    cwd,
    env: { PATH: [...(firstOnPath ? [firstOnPath] : []), process.env.PATH].join(":"), HOME: home, TMPDIR: temp },
    stdin: new Response(JSON.stringify({ cwd, lines })),
    stdout: "pipe",
    stderr: "inherit",
  })
  return (await new Response(proc.stdout).json()) as Judgment[]
}

if (import.meta.main) {
  const { cwd, lines } = (await Bun.stdin.json()) as { cwd: string; lines: string[] }
  const deps = { config: await loadConfig(), shfmtBin: findShfmt(), debug: () => {}, audit: { log() {}, event() {} }, cwd, mode: "auto" }
  const judgments: Judgment[] = []
  for (const command of lines) {
    const { decision } = await decide("Bash", { command }, deps)
    judgments.push(decision === "allow" ? "allowed" : decision === "ask" || decision === "deny" ? "stopped" : "reviewed")
  }
  console.log(JSON.stringify(judgments))
}
