#!/bin/sh
# Starts the hook when hall-pass is installed as a Claude Code plugin. The three
# options keep bun from reading the project's own .env, bunfig.toml and tsconfig.json.
ROOT="$(cd "$(dirname "$0")/.." && pwd)"

if command -v bun >/dev/null 2>&1; then
  exec bun --no-env-file --config=/dev/null --tsconfig-override=/dev/null "$ROOT/src/hook.ts" "$@"
fi
echo '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"ask","permissionDecisionReason":"hall-pass: bun was not found. Install it from https://bun.sh"}}'
