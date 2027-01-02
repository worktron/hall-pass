# hall-pass

A [PreToolUse hook](https://code.claude.com/docs/en/hooks-guide) for [Claude Code](https://claude.com/claude-code) that auto-approves safe commands, blocks dangerous ones, and protects sensitive files. It also runs under [Codex](https://developers.openai.com/codex) — see [Codex](#codex).

## The problem

Claude Code's built-in permission system can't match through pipes. `Bash(grep *)` approves `grep -r foo /path` but **not** `grep -r foo /path | head -20`. Every piped command prompts you, and one-off approvals create a bloated settings file that never generalizes.

## How it works

hall-pass has five layers of inspection, each using a real parser — not regex.

### Layer 1: Bash commands

Uses [shfmt](https://github.com/mvdan/sh) to parse commands into a proper shell AST, then walks the tree to find every command invocation. If every command is in the safelist, it auto-approves.

This correctly handles:
- Pipes: `grep foo | head -20`
- Chains: `git add . && git commit -m "msg"`
- Env var prefixes: `TEST_URL=http://localhost:3334 bun test`
- For/while/if loops: `for f in *.ts; do echo "$f"; done`
- Subshells and command substitution: `echo $(whoami)`
- Redirects: `bun run build 2>&1`
- Nested commands: `echo $(cat $(find . -name foo))`
- Scripts inside a command: `bash -c '…'`, `eval '…'`, `env -S '…'`, `npx -c '…'`, `git rebase --exec '…'`, with their redirects and pipes

Every command on a line is judged, and the strictest answer wins: a judgment call or a nudge about one command never hides a hard stop in another. The checks for keys and for upload sites read the raw text first, so they hold for a line nobody can parse. Claude Code runs commands in zsh, so a line bash cannot read is read as zsh: a hard stop in it still stops, and anything else in it is left to review, never allowed.

A command is trusted for its name only when the name finds the program a package manager or the system installed. `./cat`, `/tmp/x/grep` and any other program in a folder nothing installs into is an unknown command; a project's own `bin/` and `node_modules/.bin` count as installed. A tool that runs another command (`xargs`, `find -exec`, `timeout`, `env`, `mise exec`) is judged by the command it runs; `bunx` and `npx` are allowed whatever package they run. Code written on the line or sent to the program (`bun -e`, `node -e`, `python3 -c`, `curl … | python3 -`) is a judgment call.

If hall-pass itself fails (an unreadable input, its parser missing), it asks, and under Codex refuses, saying what went wrong.

Two commands are judged by their operands rather than their name. `rm` is auto-approved when every target is a literal path strictly inside a throwaway root (the OS temp directory, `$TMPDIR`, `/tmp`, `/var/folders`, or a `scratchpad` directory) with no `..` segment: `rm /tmp/edit.py`, `rm -rf $TMPDIR/build`, `rm -f <scratchpad>/dbg.test.ts`. A variable the line sets to a fixed path is read as that path (see below), so `S=<scratchpad>/mt2; rm -rf $S; mkdir -p $S` passes. A target anywhere else, a bare `rm -rf`, a root itself (`rm -rf /tmp`), a glob, any other variable, or a symlink that points out of the root keeps the prompt. So does a path below a link the line itself makes, moves or copies, or may make where hall-pass cannot tell (a wildcard or variable, `env ln`, a `bash -c` script that copies); deleting the link itself passes. A folder copied or unpacked with a link already inside it is not looked into. `bash <file>` (`sh`, `zsh`) is auto-approved when the file is a regular file tracked by its repository, reached by a path with no `..`: `bash scripts/ship-gates.sh` from a checkout is the same act as `./scripts/ship-gates.sh`. A relative path is judged by the repository the command runs in, a full path by the repository that holds the file, wherever the command runs, and a leading `$METAMAX_HOME` reads as the hook's own value unless the line can set it, so `bash "$METAMAX_HOME/scripts/review-branch.sh"` from any project is metamax's tracked script. An untracked file, a file no repository tracks, a tracked symlink out of the tree, `-c`, and a script on stdin (`bash -`, a heredoc, `curl … | bash`) keep the prompt. So do metamax's scripts that push, merge or open a pull request (`push-branch.sh`, `merge-pr.sh`, `run-land-main.sh`, `land-and-wait.sh`, `land-local.sh`, `land-remote.sh`, `push-staging.sh`, `open-pr.ts`, `land-main.sh`, `land-slot.sh`, `release.sh`), by any runner including `bun`, matched by file name in any repository: publishing waits for the user's yes, and auto mode's reviewer reads the conversation. Both rules follow the line's own moves. A relative path has to pass from every directory the line could be standing in: where it starts plus each `cd` or `pushd` target, so `cd ~/proj && rm -rf src` from a scratchpad prompts and `cd /tmp/x && bash scripts/y.sh` is judged by `/tmp/x/scripts/y.sh`. A line that is one `cd /dir && …` chain runs only in `/dir`, so `cd <scratchpad> && rm -rf out` passes from anywhere. A `cd` hall-pass cannot place (a variable it cannot resolve, a relative path, `-`, `popd`) and `find -execdir` leave relative paths unplaced, and they prompt. `$TMPDIR` is read as the hook's own only when nothing on the line can set it (`TMPDIR=…`, `export`, `read`, a prefix assignment). `bash -c '…'` and `eval '…'` scripts start where the line is and add their own moves.

Some commands are known by what they are asked to do, because one form reads and another changes something:

| Auto-approved | Left to review, or a hard stop |
|---|---|
| `man <page>`, `man -P cat` | `man -P <program>` or a pager the line sets, `man ./file` |
| `simctl list`, `get_app_container`, `io … screenshot <file>` | `simctl boot`, `erase`, `spawn`, … |
| `devicectl list` | `devicectl device …` |
| `axe` screen reads, taps and typing when `--udid` is a simulator on this Mac | the same on a phone, or a device the line does not name |
| `dev status`, `logs`, `log`, `which` | `dev up`, `restart`, …, and a repository's own `bin/dev` |
| `tmux capture-pane -p`, `display-message -p`, `list-*` | any other tmux command, a second one after `;`, a `#(…)` format |
| `PlistBuddy -c Print` | `-c Set`, `Add`, `Delete`, … |
| `mktemp` | `mktemp` in a protected folder |
| `bash -n` | `bash -n -i`, which runs its input |
| `op … --help`, a variable in it set by the line to plain words | `op $c --help` with `c` unknown |
| `IFS=, read …` | `IFS=` in front of any other command |

A file one of these writes or reads (a screenshot, a plist) is judged like any other path, from every folder the line could be in and with symlinked folders followed: `cd ~/.ssh && xcrun simctl io booted screenshot config` is a hard stop. A simulator is recognized by its folder under `~/Library/Developer/CoreSimulator/Devices`, not by the shape of its id, which a phone's id can share.

### Layer 2: Git safety

Git commands get deeper inspection of subcommands and flags. Safe operations are auto-approved; destructive ones prompt.

| Auto-approved | Prompts |
|---|---|
| `git status`, `log`, `diff`, `show`, `branch` | `git push --force`, `push -f` |
| `git symbolic-ref <ref>` (read) | `git symbolic-ref HEAD <ref>` (repoints HEAD) |
| `git add`, `commit`, `stash`, `fetch`, `pull` | `git reset --hard` (outside a throwaway copy) |
| `git rm`, `mv`, `apply`, `init`, `clone` | `git clean -f` |
| `git push` (feature branches) | `git checkout .`, `restore .` (outside a throwaway copy) |
| `git checkout <branch>`, `switch` | `git branch -D` |
| `git merge`, `merge-file`, `cherry-pick`, `revert` | `git push origin main` (protected branches) |

A push to a protected branch name (`main`, `staging`, …) is judged by where it goes. A remote whose URL is a local path is a throwaway and the push passes; a GitHub (or any network) remote keeps the stop, from a copy in a temp folder too, because such a copy can still point at the real repository. `git -C <dir>` and `cd <dir> && …` say which repository it is, and a push hall-pass cannot place (no cwd, `git -C $DIR`, a `cd` that may have failed) keeps the stop. Every form that reaches the branch counts: `HEAD:main`, `refs/heads/main`, `+main`, a wildcard, `--all`, `--mirror`, and a plain `git push` or `git push origin HEAD` while standing on it, a `git switch main` earlier on the line included. When hall-pass cannot tell which branch a push that names none stands on, it is a judgment call.

A git setting that names a program (`core.pager`, `core.sshCommand`, `alias.*`, `filter.*`, `hook.*`, …) is a hard stop however it is set: `-c`, `--config-env`, `git config`, `clone -c`, a `GIT_*` variable. Turning one off, or naming `cat`, `less`, `more` or `true`, is fine. A setting hall-pass does not know is a judgment call.

`core.hooksPath` is the one executable config key with allowances. The first is the repository's own hook directory. `git -c core.hooksPath=scripts/git-hooks commit` and `git config core.hooksPath scripts/git-hooks` pass when the value is a relative path inside the repository that exists and is either `scripts/git-hooks` or the directory the repository's `metamax.json` `worktreeSetup` sets. An absolute path, a path that escapes the repository, a directory that does not exist, or a `--global` write still stops. The second is `/dev/null`, which runs no hooks, in a repository that sits in a throwaway folder whole: `git -C <scratchpad>/copy -c core.hooksPath=/dev/null commit` passes. A worktree there of a repository elsewhere still stops, and so do a push given that setting and a line that could put another repository in the copy's place (`rm`, `ln`, `core.worktree`, `git clone`, a script, a `.git` or a `GIT_*` variable, or any word with a variable, a wildcard or braces in it, which could turn into one). Set with `git config`, it stays in the copy, so a later push from it runs no hooks either.

`git checkout .`, `git restore .` and `git reset --hard` pass in a throwaway copy: a repository whose files and git directory both sit inside a throwaway folder (Layer 1's `rm` rule), links followed, with the command run at its top folder by `git -C <scratchpad>/copy`, by `cd <scratchpad>/copy && …` or because the session stands there. They keep the prompt in a real checkout, in a worktree under a temp folder of a repository elsewhere, through a link that leads out, after a `cd` that may have failed, and wherever hall-pass cannot tell, which includes every line that could put another repository in the copy's place (the list above). `git clean`, a `reset` without `--hard`, and the forms that also force or move a branch (`checkout -f`, `-B`) are judged as before.

`git merge-file` passes. With `-p` or `--stdout` it prints the merge, and its files are judged as reads. Without, it is a write to its first file, judged as `cp` onto that file is, so `git merge-file .env b c` stops. With a wildcard, a brace list, a variable the line does not set to a fixed path, an option hall-pass does not know by that spelling, or a `git -C` before it, it is a judgment call.

A variable in the command line keeps its place: `git -C $DIR reset --hard` is read as a `reset --hard`, not as bare `git`. (Expansions render as `$NAME` / `$(...)` placeholders in the parsed arguments, which can never match a protected path or branch name.)

A variable cannot hide a protected value. The checks for protected paths, protected branches, git's executable config keys and exfiltration domains run against every value the line could give a variable, plus the hook's own `$HOME` and `$TMPDIR`: `E=.env; echo x > $E`, `B=main; git push -f origin $B`, `V=core.hooksPath; git config $V /tmp/h` and `H=pastebin.com; curl https://$H/x` stop exactly like their typed-out forms. A value the line cannot pin down (from `$(...)`, a loop over command output, `read`, or the shell profile) sitting where one of those checks looks (a redirect target, a path argument of a file command, a push target, a config key being written, a URL's host) is a judgment call: the classifier in auto and plan mode, a prompt elsewhere.

Each word is judged as the command will get it, after the shell removes its quoting: `git push origin ma\in` and `git push origin $'m\x61in'` are pushes to `main`, and `echo x > .e\nv` writes `.env`. A backslash the shell keeps (inside single quotes, or before an ordinary character inside double quotes) stays in the word.

A variable the line sets to a fixed path is read as that path by every check, as if it were typed out: `f=<scratchpad>/pr-body.md && sed -i '' 's/a/b/' $f` edits that file, `PSQL=/opt/homebrew/opt/postgresql@17/bin/psql; $PSQL "$DB" -c "SELECT 1"` is a read-only psql, and `SH=/bin/bash; curl … | $SH` is a pipe into bash. That holds only when nothing else could change the variable: it is assigned exactly once, to a literal absolute path with no spaces, wildcards, `~` or backslashes, as its own top-level statement or at the start of a top-level `&&` chain (`f=x && …`, `f=x && g=y && …`), and it is read after that assignment. A prefix assignment (`S=x rm $S`), an assignment later in a chain, after `||`, or inside `if`, a loop, a subshell or a function, a second write of any kind (`for S in`, `read S`, `export S=…`, `${S:=x}`), or a line that runs `eval`, `source`, arithmetic or anything else that could assign a variable it does not name leaves `$S` unresolved. The one `eval` read is metamax's landing line, `eval "$(bun "$METAMAX_HOME/scripts/landing-skills/landing.ts" --land)"` (or with no flag), when the hook knows `METAMAX_HOME`, the line cannot set it, and `landing.ts` is the file metamax's repository tracks: it sets only `BASE`, `MERGE_FLAG`, `LINKED_WORKTREE`, `LANDING_SCRIPTS`, `SUBTHREAD_OF` and `TRAILER`, so the line's other variables stay readable, and `$LANDING_SCRIPTS` after it reads as metamax's `scripts/landing-skills` folder when the hook's own `LANDING_SCRIPTS` is unset or the same. A command the shell can only run as a file, such as `$S/loop.sh` or `./$X`, is a separate process and cannot change `S`. `$X/foo` can, because `X='eval S=/ #'` splits it into `eval` and `S=/`, and so can `{eval,S=/}`.

A function the line defines and calls is judged by what it runs, with the call's own words in place of `$1`, `$@`, `$*` and `$#`: `f() { ls "$@"; }; f -la` is `ls -la`, `g() { git "$@"; }; g push origin main` is a push to `main`, and several calls get the strictest answer among them. Defaults (`"${2:-x}"`), `"${@:2}"`, a `shift` that is a statement of its own and functions that call each other are followed. A call nobody can follow for certain stays unknown, whatever command the function is named after: a function that calls itself, is defined twice, in a branch or later in a chain, or may have been removed or replaced (`unset -f`, `eval`), a variable set in front of the call, a file or a heredoc fed to it, a pipe into the loop it stands in, words whose number or splitting depends on the running shell, and more than 50 calls. Functions defined on another line or in a file stay unknown too.

### Layer 3: SQL safety

Database clients (`psql`, `mysql`, `sqlite3`) get SQL-level inspection using [pgsql-ast-parser](https://github.com/oguimbal/pgsql-ast-parser). Read-only queries are auto-approved; writes prompt.

| Auto-approved | Prompts |
|---|---|
| `psql -c "SELECT * FROM users"` | `psql -c "DROP TABLE users"` |
| `psql -c "SHOW search_path"` | `psql -c "DELETE FROM users"` |
| `psql -c "WITH cte AS (...) SELECT ..."` | `psql -c "INSERT INTO ..."` |
| | `psql` (interactive session, no `-c`) |

A `SELECT` that calls a function is auto-approved only when the function is known to do nothing but read; any other is a judgment call, since a function can write a file or change a setting. An option, a dot command, a backslash command or a `PRAGMA` that runs a program, writes a file or changes the database is judged as what it does.

### Layer 4: File path protection

Blocks Write/Edit tool calls and Bash commands that target sensitive files. Even safe commands like `cat` can't read protected files. The words of every command are checked, not only those of the usual file commands: `grep`, `sed`, `base64`, `tar`, `rsync`, `curl -T` and a program hall-pass does not know. A word is read as the shell and the disk will: relative to the folder the line is in, braces and wildcards expanded, letter case ignored, links followed. Words that are text (`echo`, a commit message, the pattern `grep` looks for) are not paths.

Default protected paths (always active):
- `**/credentials*`, `**/secret*` — credential files. Source code named for secrets is code that handles them, not a place they are kept, so these two skip a source code file git tracks (`bin/secrets.ts`, `pkg/credentials.go`). They also skip one whose name says more than that one word (`secret_controller_test.rb`) when git would add it, or when it sits in a throwaway folder outside any repository. A file git ignores stays protected, and so does an untracked `secrets.py` or `secret.rs`, one after a `cd` that cannot be read, and one on a line that may make links. In a throwaway folder a `credentials*` file may also be written and deleted, by the rules a `.env` has there; reading, copying, moving or linking one still stops, and so does a line that might. Listing either pattern in your own config protects every match again.
- `~/.ssh/**`, `~/.aws/**`, `~/.gnupg/**` — key directories
- `**/*.pem`, `**/*id_rsa*` — key files

Default read-only paths (reading is allowed, every write and delete stops):
- `**/.env`, `**/.env.*` — environment files. Agents read them to run a project; list them under `protected` in your config to stop that too. In a throwaway folder (the temp folders and `scratchpad` of Layer 1's `rm` rule) they may be written and deleted too, links followed. Such a write still stops when hall-pass cannot say where the file lands: a relative path after a `cd` that may have failed, a `..`, or a line that also makes or copies links (`ln`, `cp -R`, `git clone`, `tar -x`, a script). So does copying a project's own `.env` there under that name; the last paragraph of this layer has the copy that passes. Listing either pattern under `read_only` in your own config protects it everywhere again.
- `**/.hall-pass`, `~/.config/hall-pass/**` and the folder the hook runs from — hall-pass's own rules, log and code
- `~/.claude/settings.json`, the `settings.json` in `$CLAUDE_CONFIG_DIR`, and `~/.codex/hooks.json` — where Claude Code and Codex are told to run hall-pass
- `**/.git/config`, `**/.git/hooks/**`, `~/.gitconfig`, `~/.config/git/**` — git settings that can run a program. `git config` is judged by Layer 2 instead.

Reading a file directly in `~/.ssh` that holds no key is allowed: `*.pub`, `known_hosts*`, `config` and `*.config`, unless it is a symlink. Every write to one still stops, `ssh-keygen -R` included, and so does reading `authorized_keys` or a private key. Listing `~/.ssh/**` in your own config protects every file there again.

A command that reads everything under a folder (`grep -r`, `cp -R`, `tar -c`, `rsync`, `zip -r`, `rg --hidden`) stops when a key directory is somewhere under it, so `grep -r x ~` stops and `grep -r x src` does not. A link counts as the file it leads to, for Write, Edit and Codex patches too, even when that file is not there yet.

`cp <file> <new file>` into a temp or `scratchpad` folder is judged as a read of its source, so `cp .env $TMPDIR/env.backup` passes as `cat .env` does. The copy needs a new name: a target that is a folder, or that the same line makes one, keeps the source's name and stops, and so does a copy into the project.

Configurable protection levels:
- **protected** — blocks all operations (read/write/delete)
- **read_only** — allows reads, blocks writes and deletes
- **no_delete** — allows reads and writes, blocks deletes

### Layer 5: Audit logging + outcome monitoring

A JSON Lines audit log (on by default; past ~5MB it rotates to timestamped archives that `stats`/`eval` still read, and archives older than `keep_days`, 60 by default, are deleted at each rotation) records every decision with timestamp, tool, input, decision, reason, and which layer made the call. Each entry also carries the session, permission mode, and `tool_use_id` from Claude Code. A key typed into a command is written as `[redacted]`: known vendors' keys by their prefix, private key blocks, bearer tokens, passwords in web addresses, and the value of anything named like a secret (`API_KEY=…`, and from 16 characters `--token …` and `"auth_token": "…"`). `eval` and `jev` skip those lines.

Two observe-only hooks close the loop: a PostToolUse hook records when a tool call actually ran (same `tool_use_id` as its decision), and a Notification hook records when Claude Code shows a native permission prompt. Joining decisions to completions tells you whether the user approved each prompt hall-pass raised:

```bash
bun run stats   # decision mix, approval rate per prompt reason, safelist gap candidates
bun run stats --weekly   # the last 7 days against the 7 before; --until <time> pins the end
bun run eval    # replay recorded traffic through the current decide() and diff
```

`eval` turns the audit log into a labeled regression corpus for policy changes: edit the safelist/inspectors (or point `HALL_PASS_CONFIG` at a candidate config), replay every recorded decision, and see exactly which real prompts disappear (wins), which allows start prompting (regressions), and — the failure condition — whether any prompt the user did NOT approve would now auto-allow, or any refusal is now something weaker (exit 1). On an unchanged working tree the diff is empty.

`stats --weekly` is the view for a weekly check-in: calls judged, the decision mix, hall-pass and native prompts per 1,000 calls, the top prompt and pass reasons with how many went on to run, and the audit log's size, each beside the week before. The log records only "unknown commands in pipeline", not which command was unknown, so those lines are replayed through today's `decide()` to name the commands (about a minute for two busy weeks); a line today's rules now handle counts as "now decided".

A prompt reason that is always approved is a safelist gap; one that is frequently declined is earning its keep. ("Not run" conflates user-denied with interrupted — Claude Code has no hook that reports the user's actual choice.)

`bun run jev` labels the logged commands with Jev, TypeSafe AI's command-kind classifier, offline, so a person can grow the rules from the result: unknown commands it reads as inspect or build every time are safelist candidates, and allowed commands it reads as delete, remote, credentials or system are possible holes. It never decides anything at runtime. `--plan` shows the request count, the cost and sample requests without sending anything; what is sent is redacted (see `src/jev.ts`), answers are stored in `~/.local/share/hall-pass/jev/` and paid for once.

## Auto mode: judgment calls go to the classifier

A hook that answers `ask` forces a permission prompt in **every** permission mode — Claude Code's docs say so, and auto mode makes no exception. In auto mode Claude Code has its own reviewer, a classifier that reads the command and the conversation around it and approves routine work silently. So in auto mode an `ask` from hall-pass for a judgment call — is this `rm`, `sudo`, `ssh`, inline `perl`, in-place `sed`, database write, or unknown git subcommand what you meant? — is a prompt that would not otherwise exist.

The audit log from a month of real use said it plainly: in auto mode, a hall-pass `ask` was followed by a visible prompt 76% of the time and a hall-pass `pass` (no opinion) 2% of the time; both ran 96% of the time. hall-pass was the source of nine prompts in ten, and the user approved nearly all of them.

So hall-pass is mode-aware. In `auto` mode, `plan` mode (which runs shell commands through the same classifier while Claude Code's `useAutoModeDuringPlan` setting is on, its default), and `bypassPermissions` (the user saying "don't ask"), it hands judgment calls to the classifier — it answers nothing, and Claude Code proceeds through its own review. It still answers `ask` for the **hard stops**, in every mode:

- reads of protected paths (`~/.ssh`, `*.pem`, …), and writes, deletes or redirects to those and to read-only ones (`.env`, hall-pass's own files, …), except the reads and copies in Layer 4
- a hardcoded secret in a command or in file content. A private key counts when some of its text is there, whole or cut off; its `-----BEGIN` line alone does not. For a command, Claude Code's agent also gets a note saying how to leave the key out next time: have the shell fetch it, with `op read` or `gh auth token`. Codex refuses the command and says why, with no note
- a known data-exfiltration domain
- piping downloaded content into a shell (`curl … | bash`), however the shell is started (`| (bash)`, `| sudo bash`, `| source /dev/stdin`). A shell that does not run what the pipe sends is judged like the same command without a pipe: `… | bash -n` checks syntax, `… | bash ./script.sh` runs that file, when it is there
- code-injecting environment variables (`LD_PRELOAD`, `DYLD_INSERT_LIBRARIES`, `BASH_ENV`, …), and ones that name a program (`GIT_SSH_COMMAND`, `PAGER`, `PSQLRC`, …) unless it is `cat`, `less`, `more` or `true`
- git config keys that execute commands (`core.hooksPath`, …), except `core.hooksPath` set to the repository's own hook directory, or to `/dev/null` in a throwaway repository (see Layer 2)
- `git push` to a protected branch (`main`, `staging`, …) of a network remote — the classifier approves pushes to any branch of the working repo, and a human checkpoint before those branches is the whole point of listing them. A local-path remote is not protected (see Layer 2)

One thing is **refused** instead of asked about, in every mode and under Codex too: writing metamax's permission gate, `PUT /api/settings/gate` on its node (port 6201 or `METAMAX_PORT`, by any host name). That setting decides whether hall-pass reviews the threads metamax starts afterwards, so only the user changes it, in metamax's Settings. `curl` and `wget` are read as the shell will run them: flags in any order, variables, arrays and function arguments, a wrapper, a `bash -c` or `eval` script, any body. Reading the gate, metamax's other routes and a scratch metamax on another port are unaffected, and a write whose path or method nobody can read is a judgment call. A program that builds the request in its own code (`bun -e`, `python -c`, a script file) and a `curl -K` or `wget -i` file are not read (see `src/metamax-gate.ts`).

In `default` (Manual) and `acceptEdits` mode nothing changes: Claude Code would prompt natively for the same command, so hall-pass's `ask` costs nothing and carries a better message. `allow` decisions are unchanged in every mode — a safelisted command never waits on the classifier.

Deferred decisions are recorded in the audit log as `pass` with reason `deferred: <original reason>`, so `bun run stats` shows what would have prompted in Manual mode and whether the classifier let it through, and `bun run eval` lists what a policy change hands over. To turn this off and prompt for everything as before, set `[classifier] defer = false` in the config.

To take hall-pass out of a single session entirely — every decision left to Claude Code, no audit entries — start that session with `HALL_PASS=off` in its environment. The hook stays installed for everything else. This is the switch for a launcher that runs many hands-off sessions and wants Claude Code's own review alone.

## Codex

Codex's hook protocol is a clone of Claude Code's (same stdin fields, same `hookSpecificOutput` shape), so the whole decision pipeline runs unchanged. What differs is what a hook may say back, and hall-pass adapts at the edge (`src/codex.ts`):

- **Codex has no hook "ask".** `permissionDecision: "ask"` is parsed but unsupported: Codex marks the hook failed and runs the tool anyway. So under Codex, **hard stops are denied** — protected paths, hardcoded secrets, code injection (`curl | bash`, `LD_PRELOAD`), exfiltration domains, pushes to protected branches. Set `codex.deny_hard_stops = false` to downgrade them to a warning and let Codex's sandbox and approval prompt decide.
- **Judgment calls are never denied.** `rm`, `sudo`, `ssh`, inline `perl`, an unknown command: hall-pass shows its reason as a warning and leaves the prompt to Codex.
- **Skipping the prompt happens on `PermissionRequest`.** That event fires only when Codex is about to ask you (a sandbox escalation, network access). hall-pass answers "allow" for commands it judges safe, "deny" for hard stops, and stays silent otherwise so the native prompt stands.
- **File edits arrive as `apply_patch`.** There is no Write or Edit tool; hall-pass parses the patch (`src/patch.ts`) and applies the same path protection and secret scan to every file in it — including `apply_patch <<'EOF'` sent through the shell.
- **Outcome monitoring works the same.** Audit entries carry `host: "codex"`; a `PermissionRequest` hall-pass leaves alone is recorded as a native prompt.

Codex skips a new or changed hook until you trust it: after installing, open a Codex session and run `/hooks`.

## Setup

### Prerequisites

- [Bun](https://bun.sh)

### Install (npm)

```bash
bun add -g hall-pass
hall-pass-install
```

### Install (from source)

```bash
git clone https://github.com/worktron/hall-pass.git
cd hall-pass
bun install
bun run setup
```

This downloads [shfmt](https://github.com/mvdan/sh) (used to parse Bash commands, a fixed version whose SHA-256 is checked before it runs; a shfmt on your PATH is never used), registers hooks for Bash, Write, and Edit tools in `~/.claude/settings.json`, and sets up non-Bash tool permissions (Read, Glob, Grep, WebFetch, WebSearch).

The hook starts with bun's `--no-env-file --config=/dev/null --tsconfig-override=/dev/null`, so nothing in the project an agent works in can configure it. An install from before those options were added has a plainer start line: run `bun run setup` again (and `bun run setup:codex` for Codex) after updating.

Setup also runs `bun link`, which puts the `hall-pass` command on your PATH (in bun's global bin directory), pointing at this checkout.

If you run more than one Claude account via `CLAUDE_CONFIG_DIR`, the hooks are registered in that directory's `settings.json` instead. Run setup once per account, from a session of that account. hall-pass's own config and audit log live in `~/.config/hall-pass/` and are shared by every account.

### Install for Codex

```bash
bun run setup:codex        # or: hall-pass-install --codex
```

Registers `PreToolUse`, `PermissionRequest`, and `PostToolUse` hooks for `Bash` and `apply_patch` in `~/.codex/hooks.json`. Both installs can coexist; they share the config file and the audit log. Then run `/hooks` inside Codex to trust the new hook definition.

### Uninstall

```bash
bun run uninstall            # Claude Code
bun run uninstall:codex      # Codex
```

### Verify

```bash
bun run test
```

## Configuration

Configuration is **optional** — everything works with zero config. To customize, create a config file:

```bash
# Generate default config with comments
hall-pass-init
# Or with the setup command
bun run setup --init
```

Neither replaces a config that already exists: both leave it as it is and say how to replace it on purpose (move it aside, then run init again). A bare `hall-pass` only prints the usage.

Config location: `~/.config/hall-pass/config.toml` (override with `HALL_PASS_CONFIG` env var).

```toml
[commands]
# Additional commands to auto-approve (extends built-in safelist)
safe = ["terraform", "kubectl"]
# Additional database clients for SQL inspection
db_clients = ["pgcli"]

[git]
# Additional protected branches (extends main, master, staging, production, prod)
protected_branches = ["release"]
# Additional git subcommands to auto-approve (extends the built-in safe set)
safe_subcommands = ["lfs", "subtree"]

[paths]
# Block ALL operations on these paths
protected = ["**/production.env"]
# Allow reads, block writes and deletes
read_only = ["**/config/prod/**"]
# Allow reads and writes, block deletes
no_delete = ["**/migrations/**"]

[audit]
# Audit logging is on by default; set false to disable
enabled = true
# Log file path (default: ~/.config/hall-pass/audit.jsonl)
path = "~/.config/hall-pass/audit.jsonl"
# Days of rotated archives to keep; older ones are deleted at each rotation
# (0, or a value that is not a whole number, keeps all).
keep_days = 60

[classifier]
# In auto and plan mode (and bypassPermissions), hand judgment calls to Claude Code's
# classifier instead of forcing a prompt. Hard stops always prompt. Default true.
defer = true

[codex]
# Codex hooks cannot "ask", so hard stops are denied there. Set false to
# downgrade them to a warning and let Codex's sandbox and prompt decide.
# Judgment calls are never denied. Default true.
deny_hard_stops = true

[op]
# 1Password references "op read" may read without a prompt, as exact text.
readable_references = ["op://Example/Read-only key/credential"]
# Vaults, by name in any case, whose secrets may be read without a prompt.
readable_vaults = ["Example agents"]

[debug]
# Enable debug output to stderr
enabled = true
```

User config values **extend** built-in defaults — they never replace them. A value of the wrong kind (a number where a list belongs) is ignored.

### A repository's own rules

A `.hall-pass` file at the top of a repository, in the same format, can only add protection there: `[paths]` (`protected`, `read_only`, `no_delete`) and `[git] protected_branches`. Everything else in it is ignored. A repository you cloned does not get to say which scripts run unasked, which commands are safe, which secrets may be read, or whether the audit log is kept; put those in the global config.

### Reading 1Password secrets

hall-pass treats every `op` command that can hand a secret to the agent as a hard stop: it asks in every permission mode, auto mode included, and Codex refuses it. That covers `op read`, `op item get`, `op document get`, `op run`, `op inject`, `op item share`, `op signin --raw`, commands that print a new token, and any `op` command whose words hall-pass cannot follow (a flag it does not know before the command, a command name held in a variable that is given an `op://` address). Metadata that returns no secret (`op whoami`, `op signin`, `op vault list`, `op item list`, `op item template get`, `op account get`, `--help`) is allowed, and changes to a vault (`op item create`, `edit`, `delete`, `move`) are a judgment call like `rm`.

Two settings in the global config let reads through without asking.

`[op] readable_vaults` lists vaults, by name in any case, that may be read freely: `op read 'op://Example agents/Key/credential'` and `op item get Key --vault 'Example agents'` are allowed, alone, inside `$(...)` or piped onward, with the reason `op read: vault listed in [op] readable_vaults`. The rest of the line is judged as usual. A read of a listed vault still asks when hall-pass cannot prove where it lands:
- an address or item held in a variable (`op read "$REF"`, `op read "op://Example agents/$ITEM/credential"`);
- an `op item get` with no `--vault`, two of them, an item read from input (`-`) or given as a link;
- `--account`, `--config`, `--session` or an `OP_` variable set in front of the command (`OP_ACCOUNT=x op read …`, `env OP_ACCOUNT=x op read …`), since the same vault name can belong to another account (an `OP_` variable exported earlier or inherited by the session is not seen);
- a word the shell would expand into more words (`{a,b}`, `*`, `[…]`, `~`), which could add a second `--vault`;
- `--out-file`/`-o`, `--file-mode`, `--force`, `--share-link`, or any flag hall-pass does not know.

`[op] readable_references` lists single references, written out in full and matched as exact text, that `op read` may read without asking in any vault: `op read 'op://Example/Read-only key/credential'` is allowed, with the reason `op read: listed in [op] readable_references`. It keeps its prompt for a reference in another spelling (case, an extra path segment, a `?attribute=` suffix), a reference held in a variable, a second reference, an `--account` value the shell could expand, and any flag other than `--account <plain name>`, `-n`/`--no-newline`, `--no-color`, `--cache` and `--iso-timestamps`.

Listing a vault or a reference means agents may know what it holds. A listed read's output can go anywhere the line sends it (any host, a pipe, a `>` redirect), and a bare read shows the value to the agent. So list only vaults and keys whose leak costs little: a vault a read-only service account reads, or a revocable key. Both lists are read only from the global config file; a repository's `.hall-pass` cannot add to them. A direct write to the global config file (an Edit or Write, a `>` redirect, `sed -i`, `cp` or `mv` onto it) is itself a hard stop; a script, or moving its folder, is judged like any other command.

hall-pass sees only the command line. A script or an inline program that runs `op` itself is judged as that script, not as the read inside it.

## Debug mode

Enable debug output to see exactly how hall-pass makes decisions:

```bash
# Via env var (one-off)
HALL_PASS_DEBUG=1 claude

# Via config (persistent)
# Set debug.enabled = true in config.toml
```

Debug output goes to stderr so it never interferes with the hook's exit code. Format:

```
[hall-pass] input: {"toolName":"Bash","toolInput":{"command":"git status"}}
[hall-pass] commands: ["git"]
[hall-pass] git: {"args":"git status","safe":true}
```

## Audit log

When enabled, writes one JSON line per decision to `~/.config/hall-pass/audit.jsonl`:

```json
{"ts":"2025-01-15T10:30:00.000Z","tool":"Bash","input":"git status","decision":"allow","reason":"all commands safe","layer":"safelist"}
{"ts":"2025-01-15T10:30:01.000Z","tool":"Write","input":"/project/.env","decision":"prompt","reason":"matches protected path **/.env","layer":"paths"}
```

Fields: `ts` (ISO 8601), `tool` (Bash/Write/Edit), `input` (command or file path), `decision` (allow/prompt/pass/feedback, or block for a refusal), `reason` (human-readable; a judgment call handed to the auto-mode classifier is a `pass` with reason `deferred: <what would have prompted>`), `layer` (safelist/git/sql/paths/classifier/unknown), plus `session`, `mode` (Claude Code's permission mode), and `tool_use_id`.

### Asking hall-pass from another program

Programs that want hall-pass's answers ask the `hall-pass` command instead of reading its files:

```bash
hall-pass decision toolu_01ABC   # {"decision":"prompt","layer":"git","reason":"git: push to protected branch main"}
hall-pass codex-hook             # bun --no-env-file --config=/dev/null --tsconfig-override=/dev/null /path/to/hall-pass/src/codex-hook.ts
```

`decision` prints the last decision recorded for that tool call, from the live audit log or its newest archive. An id it has no decision for exits 1 with nothing on stdout; a missing id exits 2. `codex-hook` prints the command `bun run setup:codex` registers, for a program that writes a Codex hooks file of its own.

## How the hook decides

```
Input from Claude Code: { tool_name, tool_input }
         |
         v
   Load config + init debug/audit
         |
         +-- Write/Edit tool?
         |     Check file path against protection rules
         |     Protected → prompt | Safe → allow
         |
         +-- Bash tool?
               Parse command with shfmt
               |
               Writes metamax's permission gate? → refuse, in every mode
               |
               Holds a key, or names an upload site? → prompt
               |
               For each command invocation:
               |
               +-- Path args match protected files? → prompt
               |
               +-- In safelist? → allow
               |
               +-- git? → inspect subcommand + flags
               |          safe op? → allow
               |          destructive? → prompt
               |
               +-- psql/mysql/sqlite3? → parse SQL
               |          read-only? → allow
               |          write? → prompt
               |
               +-- unknown → pass (no opinion; Claude Code decides)
               |
               Then, in auto / plan / bypassPermissions mode:
                 hard stop (protected path, secret, injection,
                 push to protected branch)? → prompt, as in every mode
                 any other prompt?          → pass — the classifier judges it
```

## Project structure

```
src/
  hook.ts        Claude Code entry point — reads stdin, emits the decision
  codex-hook.ts  Codex entry point — same pipeline, Codex's output protocol
  codex.ts       Decision → Codex output mapping (deny hard stops, no "ask")
  decide.ts      The decision: pre-parse hard stops, per-command evaluation,
                 auto-mode deferral (DEFER_MODES)
  metamax-gate.ts  Refuses a curl or wget that writes metamax's permission gate
  patch.ts       apply_patch parser + path/secret checks over each file
  diag.ts        Diagnostic log shared by the entry points (~/.config/hall-pass/diag.log)
  parser.ts      AST walker — extracts command names from shfmt JSON
  safelist.ts    Safe commands, inspected commands, DB clients
  injection.ts   Says whether a variable set to a value loads or runs code
  git.ts         Git subcommand + flag safety checker
  sql.ts         SQL statement read-only checker
  config.ts      TOML config loading with defaults and merging
  paths.ts       File path protection with glob matching
  debug.ts       Debug logging to stderr
  printable.ts   Logged text without control characters, for the terminal reports
  audit.ts       Audit logging to JSON Lines file
  stats.ts       Audit log report (bun run stats)
  weekly.ts      This week against last week (bun run stats --weekly)
  eval.ts        Replay the audit log through decide() (bun run eval)
  jev.ts         Offline command kinds with Jev; jev-label.ts is bun run jev
  cli.ts         The hall-pass command: decision, codex-hook; bare prints the usage
  init.ts        hall-pass init and hall-pass-init: writes the default config, never over an existing one
  hook-command.ts  The command a host registers to run the hook
  install.ts     Registers hooks in ~/.claude/settings.json (--codex: ~/.codex/hooks.json)
  uninstall.ts   Removes hooks (--codex for Codex)
  *.test.ts      Tests
```

## License

MIT
