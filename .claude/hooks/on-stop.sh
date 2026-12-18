#!/usr/bin/env bash
# Stop hook: keep a cloud session from finishing until scripts/check.sh passes.
# Exit 0 lets Claude stop. Exit 2 blocks the stop and feeds stderr back to Claude.
# Any other exit code reads as a broken hook, so Claude would just stop: never exit 1 here.

# Local sessions skip the check: hooks run outside the sandbox, so local test runs could reach the whole machine.
[ "${CLAUDE_CODE_REMOTE:-}" = "true" ] || exit 0

# Silence cd's own "No such file or directory": with it on stderr and stdout empty,
# Claude Code reads the hook as a missing script and lets Claude stop.
if [ -z "${CLAUDE_PROJECT_DIR:-}" ] || ! cd "$CLAUDE_PROJECT_DIR" 2>/dev/null; then
  echo "on-stop.sh: cannot enter CLAUDE_PROJECT_DIR='${CLAUDE_PROJECT_DIR:-}'" >&2
  echo "Checks failed"
  exit 2
fi

# State files are keyed by checkout and session, so a counter left by an interrupted
# session can't use up the next session's retries.
input=$(cat)
session_id=$(printf '%s' "$input" | sed -n 's/.*"session_id"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)
state_dir="${TMPDIR:-/tmp}"
key=$(printf '%s|%s' "$CLAUDE_PROJECT_DIR" "${session_id:-none}" | cksum | cut -d' ' -f1)
tries_file="$state_dir/claude-check-tries-$key"
log_file="$state_dir/claude-check-$key.log"
max_retries=3

if bash scripts/check.sh >"$log_file" 2>&1 </dev/null; then
  rm -f "$tries_file"
  exit 0
fi

echo fail >>"$tries_file"
tries=$(wc -l <"$tries_file" | tr -d ' ')
if [ "$tries" -gt "$max_retries" ]; then
  # Give up so a check that can never pass can't hold the session for hours; CI still gates the merge.
  rm -f "$tries_file"
  echo "{\"systemMessage\": \"scripts/check.sh still fails after $max_retries retries, stopping anyway\"}"
  exit 0
fi

{
  echo "scripts/check.sh failed (attempt $tries, $max_retries retries allowed):"
  tail -n 80 "$log_file" | tail -c 8000
  echo "If a check is wrong or something you need is unreachable, don't work around it. Say what is blocking you; this hook stops blocking after $max_retries retries."
} >&2
# Non-empty stdout keeps Claude Code from reading a 'No such file' line in the log as a missing hook script.
echo "Checks failed"
exit 2
