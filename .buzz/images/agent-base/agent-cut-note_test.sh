#!/bin/bash
# Runs agent-cut-note against a fake turn log, transcript and buzz CLI: an open
# channel-thread turn posts to its thread (the full root recovered from the
# transcript) with the worktree and branch in it and a mention of the agent
# itself, a conversation turn posts to the channel, an unmatchable root falls
# back to a top-level post, other labels are skipped, ended turns post
# nothing, every open channel turn is recorded for agent-cut-resume, and a
# failing buzz CLI never fails the script. Needs bash, git and python3, as the
# agent image has:
#   podman run --rm -v "$PWD/.buzz/images/agent-base:/t:ro" alpine:3.20 sh -c \
#     'apk add -q bash git python3 && bash /t/agent-cut-note_test.sh'
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
mkdir -p "$W/bin" "$W/cfg/projects/-chan"
cp "$HERE/agent-cut-note" "$W/bin/"; chmod +x "$W/bin/"*
export PATH="$W/bin:$PATH" OUT="$W/out"; mkdir -p "$OUT"
export AGENT_RESTART_DIR="$W/restart" AGENT_PUBKEY=00000000000000000000000000000000000000000000000000000000000000aa AGENT_DISPLAY_NAME=TT

pass=0 fail=0
check() { if eval "$2"; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL: $1"; fi; }

CH=ab32a1ee-7b21-4187-a556-de579d1c6a7a
ROOT=8b83cbc7041a57a77d60dd094f8281de39702d14ac27a978a4b550cf9dba4d44

# The fake buzz records its arguments and can be made to fail.
cat > "$W/bin/buzz" <<'EOF'
#!/bin/bash
echo "$@" >> "$OUT/args"
cat >> "$OUT/args"
[ -e "$OUT/fail" ] && exit 1
EOF
chmod +x "$W/bin/buzz"

# A worktree on a branch, as the cut session's working directory.
WT="$W/wt"; mkdir -p "$WT"; git -C "$WT" init -q -b main
GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@example.com GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@example.com git -C "$WT" commit -qm x --allow-empty

# A transcript that quotes the thread root whole, as the turn's context does,
# and records where the session works.
printf '%s\n' '{"type":"junk"}' "{\"system\":\"Thread root: $ROOT\"}" "{\"cwd\":\"$WT\"}" \
  > "$W/cfg/projects/-chan/s.jsonl"

# An open thread turn posts to its thread, reply-to the full root id. The
# session-close lines the entrypoint now also copies in are ignored.
printf '%s\n' \
  "turn starting for channel $CH (thread:${ROOT:0:8})" \
  "INFO buzz_acp: idle session reaper closed stale thread sessions" \
  "INFO pool::session: idle session reaped — closing provider session" \
  "INFO pool::session: session/close ok — provider session freed" \
  > "$W/turns.log"
: > "$OUT/args"
agent-cut-note "$W/turns.log" "$W/cfg" > "$OUT/log" 2>&1; RC=$?
check "an open thread turn posts to its thread (got: $(cat "$OUT/args"))" \
  "grep -q -- '--channel $CH --reply-to $ROOT' \"\$OUT/args\""
check "the note names the cut-off turn" 'grep -q "cut off mid work" "$OUT/args"'
check "the note mentions the agent itself" 'grep -q -- "--mention $AGENT_PUBKEY" "$OUT/args" && grep -q "TT: " "$OUT/args"'
check "the note names the worktree and branch" 'grep -q "worktree $WT, branch main" "$OUT/args"'
check "the cut turn is recorded for resume" '[ -s "$AGENT_RESTART_DIR/cut-turns/"*.json ]'
rec=$(cat "$AGENT_RESTART_DIR"/cut-turns/*.json)
check "the record carries channel, root, worktree and branch" \
  '[ -n "$rec" ] && [ "$(printf "%s" "$rec" | jq -r ".channel")" = "$CH" ] && [ "$(printf "%s" "$rec" | jq -r ".root")" = "$ROOT" ] && [ "$(printf "%s" "$rec" | jq -r ".worktree")" = "$WT" ] && [ "$(printf "%s" "$rec" | jq -r ".branch")" = "main" ]'
check "exit 0" '[ $RC -eq 0 ]'

# An ended turn posts and records nothing.
rm -rf "$AGENT_RESTART_DIR/cut-turns"
printf '%s\n' \
  "turn starting for channel $CH (thread:${ROOT:0:8})" \
  "INFO pool::session: session/close failed (boom) — provider session stays open; harness state is unaffected" \
  "INFO pool::prompt: turn complete for channel $CH (thread:${ROOT:0:8}): end_turn" \
  > "$W/turns.log"
: > "$OUT/args"
agent-cut-note "$W/turns.log" "$W/cfg" > "$OUT/log" 2>&1
check "an ended turn posts nothing" '[ ! -s "$OUT/args" ]'
check "an ended turn records nothing" '[ ! -e "$AGENT_RESTART_DIR/cut-turns" ] || [ -z "$(ls -A "$AGENT_RESTART_DIR/cut-turns")" ]'

# A conversation turn posts to the channel with no reply-to.
printf '%s\n' "turn starting for channel $CH (conversation)" > "$W/turns.log"
: > "$OUT/args"
agent-cut-note "$W/turns.log" "$W/cfg" > "$OUT/log" 2>&1
check "a conversation turn posts with no reply-to" \
  "grep -q -- '--channel $CH' \"\$OUT/args\" && grep -q -- '--content -' \"\$OUT/args\" && ! grep -q reply-to \"\$OUT/args\""

# A thread root no transcript matches falls back to a top-level post.
printf '%s\n' "turn starting for channel $CH (thread:deadbeef)" > "$W/turns.log"
: > "$OUT/args"
agent-cut-note "$W/turns.log" "$W/cfg" > "$OUT/log" 2>&1
check "an unmatchable root posts top-level, naming the prefix" \
  "grep -q 'thread deadbeef' \"\$OUT/args\" && ! grep -q reply-to \"\$OUT/args\""

# A label with no channel (heartbeat, boot-resume) is skipped with a log line.
printf '%s\n' "turn starting for heartbeat" > "$W/turns.log"
: > "$OUT/args"
agent-cut-note "$W/turns.log" "$W/cfg" > "$OUT/log" 2>&1
check "a non-channel turn is not posted" '[ ! -s "$OUT/args" ]'
check "the skip is logged" 'grep -q "has no channel; not posting" "$OUT/log"'

# A failing buzz CLI logs the failure and still exits 0.
printf '%s\n' "turn starting for channel $CH (conversation)" > "$W/turns.log"
touch "$OUT/fail"
agent-cut-note "$W/turns.log" "$W/cfg" > "$OUT/log" 2>&1; RC=$?
check "a failed send is logged" 'grep -q "agent-cut-note: buzz exited 1" "$OUT/log"'
check "a failed send still exits 0" '[ $RC -eq 0 ]'

# A hung buzz CLI (a relay post that never completes, as on the 2026-12-23
# roll) is killed with its whole group at the send timeout, even when buzz
# spawned a child that keeps its output pipe open, and the script still exits
# 0. The timeout is shrunk to keep the test fast.
cat > "$W/bin/buzz" <<'EOF'
#!/bin/bash
# A child that outlives buzz and inherits stdout, so draining the pipe would
# block forever if the group were not killed. Dies on the stop marker so the
# test run leaves no orphan behind.
sleep 30 & p=$!
while [ ! -e "$OUT/stop-buzz" ]; do sleep 1; done
kill "$p" 2>/dev/null
EOF
chmod +x "$W/bin/buzz"
rm -f "$OUT/fail"
export AGENT_CUT_NOTE_SEND_SECONDS=2
# Only this section's record may be in the dir when it is checked: earlier
# sections leave theirs behind, and records named <epoch>-1.json overwrite
# each other when two sections share a second, so the glob below matched a
# file count that changed with timing (flaky red on 3 of 4 local runs).
rm -rf "$AGENT_RESTART_DIR/cut-turns"
printf '%s\n' "turn starting for channel $CH (conversation)" > "$W/turns.log"
: > "$OUT/args"
start=$(date +%s)
agent-cut-note "$W/turns.log" "$W/cfg" > "$OUT/log" 2>&1; RC=$?
took=$(( $(date +%s) - start ))
check "a hung send is killed at the timeout (took ${took}s)" '[ $took -lt 10 ] && grep -q "did not finish in 2s" "$OUT/log"'
check "a hung send still exits 0" '[ $RC -eq 0 ]'
check "the cut turn is still recorded" '[ -s "$AGENT_RESTART_DIR/cut-turns/"*.json ]'
unset AGENT_CUT_NOTE_SEND_SECONDS
touch "$OUT/stop-buzz"

echo "agent-cut-note tests: $pass passed, $fail failed"; [ $fail -eq 0 ]
