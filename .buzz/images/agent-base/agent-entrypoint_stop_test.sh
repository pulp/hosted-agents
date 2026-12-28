#!/bin/bash
# Runs agent-entrypoint against a fake buzz-acp and checks the stop path: the
# pod's SIGTERM reaches buzz-acp only once its turn has gone quiet (or at the
# hold cap), and the replay floor is the moment it was passed on. Needs bash,
# git, jq, python3 with PyYAML and coreutils timeout, as the agent image has:
#   podman run --rm -v "$PWD/.buzz/images/agent-base:/t:ro" alpine:3.20 sh -c \
#     'apk add -q bash git jq python3 py3-yaml coreutils && bash /t/agent-entrypoint_stop_test.sh'
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
mkdir -p "$W/bin" "$W/sec"
cp "$HERE/agent-entrypoint" "$HERE/definition-env" "$HERE/agent-stop-hold" "$HERE/agent-cut-note" "$HERE/agent-cut-resume" "$W/bin/"
chmod +x "$W/bin/"*
export PATH="$W/bin:$PATH" HOME="$W/home"; mkdir -p "$HOME"
git config --global init.defaultBranch main
git config --global user.email t@example.com; git config --global user.name t
echo fake-nsec > "$W/sec/nsec"

# A definition repo with one agent, t.
R="$W/repo"; mkdir -p "$R/.buzz/agents/t"
printf 'display_name: T\nparallelism: 1\nrelay: wss://relay.invalid\n' > "$R/.buzz/agents/t/agent.yaml"
echo "# t" > "$R/.buzz/agents/t/charter.md"
git -C "$R" init -q && git -C "$R" add -A && git -C "$R" commit -qm def

# The fake buzz-acp logs a turn the way buzz-acp does ("turn starting for" /
# "turn complete for"). The turn writes its transcript once a second for TURN
# seconds (forever when TURN is 0), then stays silent SILENT more seconds, as a
# long tool call does, before it ends. It records when SIGTERM arrives; its
# sleeps run as "sleep & wait" because bash runs a trap only once a foreground
# command finishes, and wait is interrupted at once.
cat > "$W/bin/fake-acp" <<'EOF'
#!/bin/bash
# agent-cut-resume runs "<acp> run --task <file>": log the prompt, exit 0.
if [ "${1:-}" = run ]; then shift; [ "${1:-}" = --task ] && shift; jq -r '.prompt' "$1" >> "$OUT/task-prompt"; exit 0; fi
# IGNORE_TERM models a buzz-acp that never exits on SIGTERM: the stop path must
# still end the container inside the drain budget.
if [ -n "${IGNORE_TERM:-}" ]; then trap '' TERM; else trap 'date +%s > "$OUT/term-at"; exit 0' TERM; fi
mkdir -p "$CLAUDE_CONFIG_DIR/projects/-w"
# Like buzz-acp, the turn lines come only when RUST_LOG enables pool::prompt
# (its default filter is buzz_acp=info alone).
turnlog() { case ",${RUST_LOG:-}," in *,pool::prompt=info,*|*,pool::prompt=debug,*|*,pool::prompt,*) echo "INFO pool::prompt: $1";; esac; }
# LABEL names the turn the way buzz-acp does for channel threads; the default
# keeps the old plain label the earlier runs grep for.
turnlog "turn starting for ${LABEL:-channel t}"
# A transcript that records where the session works and quotes the thread
# root, as a real one does, so agent-cut-note can recover both. Written up
# front: a TURN of 0 never ends its loop.
[ -n "${WT:-}" ] && printf '{"cwd":"%s","system":"Thread root: %s"}\n' "$WT" "${ROOT:-}" >> "$CLAUDE_CONFIG_DIR/projects/-w/s.jsonl"
i=0
while [ "$TURN" = 0 ] || [ $i -lt "$TURN" ]; do [ -n "${DIE:-}" ] && [ $i -ge "$DIE" ] && exit 101; echo x >> "$CLAUDE_CONFIG_DIR/projects/-w/s.jsonl"; sleep 1 & wait $!; i=$((i+1)); done
sleep "${SILENT:-0}" & wait $!
turnlog "turn complete for ${LABEL:-channel t}: end_turn"
while true; do sleep 1 & wait $!; done
EOF
chmod +x "$W/bin/fake-acp"
# git, slowed down for fetches while $W/slow-fetch exists, like a hung remote.
REALGIT=$(command -v git)
cat > "$W/bin/git" <<EOF
#!/bin/bash
case " \$* " in *" fetch "*) [ -e "$W/slow-fetch" ] && sleep 20;; esac
exec $REALGIT "\$@"
EOF
chmod +x "$W/bin/git"

pass=0 fail=0 LOGLOST=0
check() { if eval "$2"; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL: $1"; fi; }

# run TURN HOLD: start the entrypoint, SIGTERM it 3s in, report when the fake
# got SIGTERM (seconds after the pod's SIGTERM) and the entrypoint's exit code.
run() {
  local S="$W/state-$1-$2"; export OUT="$W/out-$1-$2"; mkdir -p "$S" "$OUT"
  AGENT_SLUG=t AGENT_DEFINITION_REPO="file://$R" AGENT_DEFINITION_REF=main AGENT_REVISION=test \
  AGENT_STATE_DIR="$S" AGENT_SECRET_DIR="$W/sec" BUZZ_ACP_BIN=fake-acp TURN="$1" \
  SILENT="${SILENT:-0}" DIE="${DIE:-}" AGENT_STOP_IDLE_SECONDS=2 AGENT_STOP_HOLD_SECONDS="$2" agent-entrypoint > "$OUT/log" 2>&1 &
  local pid=$!
  sleep 3; local sent; sent=$(date +%s); kill -TERM $pid
  wait $pid; RC=$?; ENDED=$(( $(date +%s) - sent ))
  grep -q "turn starting for channel t" "$OUT/log" || LOGLOST=$((LOGLOST+1))
  GOT=$(( $(cat "$OUT/term-at" 2>/dev/null || echo 0) - sent ))
  FLOOR=$(( $(cat "$S/restart/stopping-at" 2>/dev/null || echo 0) - sent ))
}

run 8 60      # a turn still writing for about 5s after the pod's SIGTERM
check "SIGTERM waits for the turn to go quiet (got it after ${GOT}s)" '[ $GOT -ge 6 ] && [ $GOT -le 10 ]'
check "replay floor is when SIGTERM was passed on (${FLOOR}s)" '[ $FLOOR -ge 6 ] && [ $FLOOR -le $GOT ]'
check "entrypoint exits 0 (exit $RC)" '[ $RC = 0 ]'

run 1 60      # already idle when the pod's SIGTERM arrives
check "an idle agent gets SIGTERM at once (after ${GOT}s)" '[ $GOT -ge 0 ] && [ $GOT -le 3 ]'

run 0 5       # a turn that never ends: the hold stops at its cap
check "the hold stops at the cap (got it after ${GOT}s)" '[ $GOT -ge 5 ] && [ $GOT -le 8 ]'

# A definition change while a turn runs: buzz-acp is restarted in the same pod,
# and gets SIGTERM only once the turn has gone quiet.
S="$W/state-reload"; export OUT="$W/out-reload"; mkdir -p "$S" "$OUT"
AGENT_SLUG=t AGENT_DEFINITION_REPO="file://$R" AGENT_DEFINITION_REF=main AGENT_REVISION=test \
AGENT_STATE_DIR="$S" AGENT_SECRET_DIR="$W/sec" BUZZ_ACP_BIN=fake-acp TURN=15 \
AGENT_DEFINITION_WATCH_SECONDS=5 AGENT_STOP_IDLE_SECONDS=2 AGENT_STOP_HOLD_SECONDS=60 agent-entrypoint > "$OUT/log" 2>&1 &
pid=$!
sleep 1; echo "# t, changed" > "$R/.buzz/agents/t/charter.md"; git -C "$R" commit -qam change; changed=$(date +%s)
for i in $(seq 1 40); do [ -s "$OUT/term-at" ] && break; sleep 1; done
GOT=$(( $(cat "$OUT/term-at" 2>/dev/null || echo 0) - changed ))
check "a reload waits for the turn to go quiet (got SIGTERM ${GOT}s after the change)" '[ $GOT -ge 15 ] && [ $GOT -le 25 ]'
# The reload's start_acp rotates the turn log once the restarted buzz-acp is
# up; poll for it so the check does not race the restart.
for i in $(seq 1 30); do [ -f "$S/turns.log.1" ] && break; sleep 1; done
check "the reload rotates the turn log, keeping the pre-reload run" 'grep -q "turn starting for channel t" "$S/turns.log.1"'
kill -TERM $pid; wait $pid 2>/dev/null

# A definition change during a turn that never ends: the reload hold has no
# cap (only the pod's SIGTERM bounds it, inside hold_child), so buzz-acp does
# not get SIGTERM while the turn still runs, even past STOP_HOLD. The pod's
# SIGTERM then ends it through the capped hold, and the cut turn gets a
# cut-off note attempt (the fake's label "channel t" has no channel id, so
# agent-cut-note logs the skip).
S="$W/state-reload-stuck"; export OUT="$W/out-reload-stuck"; mkdir -p "$S" "$OUT"
AGENT_SLUG=t AGENT_DEFINITION_REPO="file://$R" AGENT_DEFINITION_REF=main AGENT_REVISION=test \
AGENT_STATE_DIR="$S" AGENT_SECRET_DIR="$W/sec" BUZZ_ACP_BIN=fake-acp TURN=0 \
AGENT_DEFINITION_WATCH_SECONDS=3 AGENT_STOP_IDLE_SECONDS=2 AGENT_STOP_HOLD_SECONDS=5 agent-entrypoint > "$OUT/log" 2>&1 &
pid=$!
sleep 1; echo "# t, changed again" > "$R/.buzz/agents/t/charter.md"; git -C "$R" commit -qam change2; changed=$(date +%s)
sleep 14
check "an unending turn holds the reload with no cap (no SIGTERM 14s past a 5s STOP_HOLD)" '[ ! -s "$OUT/term-at" ]'
kill -TERM $pid
for i in $(seq 1 40); do [ -s "$OUT/term-at" ] && break; sleep 1; done
kill -0 "$pid" 2>/dev/null && wait $pid
check "the pod's SIGTERM still ends it, through the capped hold" '[ -s "$OUT/term-at" ]'
check "a cut turn gets a cut-off note attempt" 'grep -q "agent-cut-note: open turn .channel t. has no channel; not posting" "$OUT/log"'

# A pod stop that cuts a thread turn: the turn is recorded with its worktree
# and branch, and the note goes to the thread, mentioning the agent itself (the
# fake buzz logs its arguments).
CH2=ab32a1ee-7b21-4187-a556-de579d1c6a7a
ROOT2=8b83cbc7041a57a77d60dd094f8281de39702d14ac27a978a4b550cf9dba4d44
PK2=00000000000000000000000000000000000000000000000000000000000000aa
WT2="$W/wt"; mkdir -p "$WT2"; git -C "$WT2" init -q -b main; git -C "$WT2" commit -qm x --allow-empty
cat > "$W/bin/buzz" <<'EOF'
#!/bin/bash
echo "$@" >> "$OUT/buzz-args"
EOF
chmod +x "$W/bin/buzz"
S="$W/state-cut"; export OUT="$W/out-cut"; mkdir -p "$S" "$OUT"
AGENT_SLUG=t AGENT_DEFINITION_REPO="file://$R" AGENT_DEFINITION_REF=main AGENT_REVISION=test \
AGENT_STATE_DIR="$S" AGENT_SECRET_DIR="$W/sec" BUZZ_ACP_BIN=fake-acp TURN=0 \
WT="$WT2" ROOT="$ROOT2" LABEL="channel $CH2 (thread:${ROOT2:0:8})" \
AGENT_PUBKEY="$PK2" AGENT_DISPLAY_NAME=T \
AGENT_STOP_IDLE_SECONDS=2 AGENT_STOP_HOLD_SECONDS=5 agent-entrypoint > "$OUT/log" 2>&1 &
pid=$!
sleep 3; kill -TERM $pid; wait $pid; RC=$?
check "a cut thread turn is recorded for resume" '[ -s "$S/restart/cut-turns/"*.json ]'
rec=$(cat "$S"/restart/cut-turns/*.json 2>/dev/null)
check "the record carries channel, root, worktree and branch" \
  '[ -n "$rec" ] && [ "$(printf "%s" "$rec" | jq -r ".channel")" = "$CH2" ] && [ "$(printf "%s" "$rec" | jq -r ".root")" = "$ROOT2" ] && [ "$(printf "%s" "$rec" | jq -r ".worktree")" = "$WT2" ] && [ "$(printf "%s" "$rec" | jq -r ".branch")" = "main" ]'
check "the note replies in the cut thread, mentioning the agent" \
  'grep -q -- "--channel $CH2 --reply-to $ROOT2" "$OUT/buzz-args" && grep -q -- "--mention $PK2" "$OUT/buzz-args"'
check "the note names the worktree and branch" 'grep -q "worktree $WT2" "$OUT/buzz-args" && grep -q "branch main" "$OUT/buzz-args"'

# The recorded cut turn is resumed on the next start: agent-cut-resume runs one
# buzz-acp task per record once buzz-acp is up, the prompt carries the thread,
# worktree and branch, and the record is removed once its task has run.
S="$W/state-resume"; export OUT="$W/out-resume"; mkdir -p "$S/restart/cut-turns" "$OUT"
jq -n --arg ch "$CH2" --arg th "${ROOT2:0:8}" --arg root "$ROOT2" --arg wt "$WT2" \
      --arg br main --argjson at "$(date +%s)" \
  '{n:1, at:$at, label:("channel "+$ch+" (thread:"+$th+")"), channel:$ch, thread:$th,
    root:$root, conversation:false, worktree:$wt, branch:$br}' > "$S/restart/cut-turns/100-1.json"
# A turn log left by the previous run: the fresh start keeps it as turns.log.1
# instead of truncating it away.
echo "turn complete for channel t (previous run)" > "$S/turns.log"
AGENT_SLUG=t AGENT_DEFINITION_REPO="file://$R" AGENT_DEFINITION_REF=main AGENT_REVISION=test \
AGENT_STATE_DIR="$S" AGENT_SECRET_DIR="$W/sec" BUZZ_ACP_BIN=fake-acp TURN=60 \
AGENT_SESSION_DIR="$W/session" AGENT_PUBKEY="$PK2" CUT_RESUME_DELAY=1 \
AGENT_STOP_IDLE_SECONDS=2 AGENT_STOP_HOLD_SECONDS=10 agent-entrypoint > "$OUT/log" 2>&1 &
pid=$!
for i in $(seq 1 30); do [ -s "$OUT/task-prompt" ] && break; sleep 1; done
sleep 2
check "the resume task ran with the thread, worktree and branch in its prompt" \
  'grep -q -- "--event $ROOT2" "$OUT/task-prompt" && grep -q "worktree $WT2" "$OUT/task-prompt" && grep -q "branch main" "$OUT/task-prompt"'
check "the resume task is held for by the turn log" 'grep -q "turn starting for cut-resume" "$S/turns.log"'
check "a fresh start keeps the previous run's turn log as turns.log.1" \
  'grep -q "turn complete for channel t (previous run)" "$S/turns.log.1"'
check "the record is removed once its task has run" '[ ! -e "$S/restart/cut-turns/100-1.json" ]'
kill -TERM $pid; wait $pid 2>/dev/null

# A long tool call: the transcript goes quiet mid turn, but the turn has not
# ended in buzz-acp's log, so SIGTERM waits for its end line.
SILENT=15 run 1 60
check "a quiet transcript mid turn still holds (got SIGTERM after ${GOT}s)" '[ $GOT -ge 12 ] && [ $GOT -le 20 ]'

# The pod's SIGTERM lands during a slow definition fetch: the hold counts from
# the signal, so buzz-acp still gets SIGTERM within the hold of it.
touch "$W/slow-fetch"
S="$W/state-slow"; export OUT="$W/out-slow"; mkdir -p "$S" "$OUT"
AGENT_SLUG=t AGENT_DEFINITION_REPO="file://$R" AGENT_DEFINITION_REF=main AGENT_REVISION=test \
AGENT_STATE_DIR="$S" AGENT_SECRET_DIR="$W/sec" BUZZ_ACP_BIN=fake-acp TURN=0 \
AGENT_DEFINITION_WATCH_SECONDS=5 AGENT_STOP_IDLE_SECONDS=2 AGENT_STOP_HOLD_SECONDS=10 agent-entrypoint > "$OUT/log" 2>&1 &
pid=$!
sleep 8; sent=$(date +%s); kill -TERM $pid; wait $pid; rm -f "$W/slow-fetch"
GOT=$(( $(cat "$OUT/term-at" 2>/dev/null || echo 0) - sent ))
check "the hold counts from the signal, not from after a slow fetch (got SIGTERM after ${GOT}s)" '[ $GOT -ge 0 ] && [ $GOT -le 21 ]'

# buzz-acp dies mid turn during the hold: its open turn never gets an end line,
# so the hold ends when it dies, and no later replay floor is written past the
# crash (the preStop's mark stays).
DIE=6 run 0 60
check "a buzz-acp that dies during the hold ends it (entrypoint done ${ENDED}s after SIGTERM)" '[ $ENDED -le 8 ]'
check "no replay floor written after buzz-acp died" '[ ! -s "$W/state-0-60/restart/stopping-at" ]'

# A buzz-acp that ignores SIGTERM must not hold the container until the kubelet
# kills it at the grace period (the 2026-12-23 roll did): the stop path bounds
# its drain and forces it.
S="$W/state-ignoreterm"; export OUT="$W/out-ignoreterm"; mkdir -p "$S" "$OUT"
AGENT_SLUG=t AGENT_DEFINITION_REPO="file://$R" AGENT_DEFINITION_REF=main AGENT_REVISION=test \
AGENT_STATE_DIR="$S" AGENT_SECRET_DIR="$W/sec" BUZZ_ACP_BIN=fake-acp TURN=8 IGNORE_TERM=1 \
AGENT_STOP_IDLE_SECONDS=2 AGENT_STOP_HOLD_SECONDS=5 AGENT_TERM_DRAIN_SECONDS=3 agent-entrypoint > "$OUT/log" 2>&1 &
pid=$!
sleep 3; sent=$(date +%s); kill -TERM $pid; wait $pid; RC=$?
ENDED=$(( $(date +%s) - sent ))
check "a TERM-ignoring buzz-acp is killed by the stop path (entrypoint done ${ENDED}s after SIGTERM)" '[ $RC -eq 0 ] && [ $ENDED -le 15 ]'
check "the forced kill is logged" 'grep -q "did not stop in 3s; killing" "$OUT/log"'

# RUST_LOG gains pool::prompt and pool::session when they are missing (unset,
# or set by a deployment), and a filter that already has pool::session keeps
# exactly one. The probe buzz-acp records the filter it ran under and logs one
# reaper summary (buzz_acp target, always shown) plus one reaped and one
# session/close line (pool::session target, shown only under that filter), the
# way buzz-acp does, so the same run also checks the reader copies all three
# into turns.log.
cat > "$W/bin/probe-acp" <<'EOF'
#!/bin/bash
printf '%s\n' "${RUST_LOG:-}" > "$OUT/rustlog"
echo "INFO buzz_acp: idle session reaper closed stale thread sessions"
case ",${RUST_LOG:-}," in *,pool::session=info,*|*,pool::session=debug,*|*,pool::session,*)
  echo "INFO pool::session: idle session reaped thread=abc12345 (idle 14400s)"
  echo "INFO pool::session: session/close ok thread=abc12345";; esac
exit 0
EOF
chmod +x "$W/bin/probe-acp"
probe_run() {
  local name=$1; shift
  local S="$W/state-$name"; export OUT="$W/out-$name"; mkdir -p "$S" "$OUT"
  env "$@" AGENT_SLUG=t AGENT_DEFINITION_REPO="file://$R" \
    AGENT_DEFINITION_REF=main AGENT_REVISION=test AGENT_STATE_DIR="$S" \
    AGENT_SECRET_DIR="$W/sec" BUZZ_ACP_BIN=probe-acp \
    AGENT_STOP_IDLE_SECONDS=2 agent-entrypoint > "$OUT/log" 2>&1
}
probe_run rust-unset -u RUST_LOG
check "unset RUST_LOG gains pool::prompt then pool::session" \
  '[ "$(cat "$W/out-rust-unset/rustlog")" = "buzz_acp=info,pool::prompt=info,pool::session=info" ]'
check "the reaper summary, reaped and session/close lines reach turns.log" \
  'grep -q "idle session reaper closed stale thread sessions" "$W/state-rust-unset/turns.log" && grep -q "idle session reaped thread=abc12345" "$W/state-rust-unset/turns.log" && grep -q "session/close ok thread=abc12345" "$W/state-rust-unset/turns.log"'
probe_run rust-deploy RUST_LOG=warn
check "a deployment's RUST_LOG keeps its own targets and gains both" \
  '[ "$(cat "$W/out-rust-deploy/rustlog")" = "warn,pool::prompt=info,pool::session=info" ]'
probe_run rust-session RUST_LOG=buzz_acp=info,pool::session=info
check "a filter already carrying pool::session is not doubled" \
  '[ "$(grep -o "pool::session" "$W/out-rust-session/rustlog" | wc -l)" = 1 ]'

# The session lines between the turn lines change nothing for the hold and
# the cut note: a turn still open with them interleaved is held and noted, a
# completed one is neither.
S="$W/state-interleave"; export OUT="$W/out-interleave"; mkdir -p "$S" "$OUT"
{ echo "INFO buzz_acp: idle session reaper closed stale thread sessions"
  echo "INFO pool::session: session/close ok thread=abc12345"
  echo "turn starting for channel t"
  echo "INFO pool::session: idle session reaped thread=def67890 (idle 14400s)"
  echo "INFO pool::session: session/close ok thread=def67890"
  echo "turn complete for channel t: end_turn"; } > "$S/turns-closed.log"
{ echo "turn starting for channel t"
  echo "INFO pool::session: idle session reaped thread=abc12345 (idle 14400s)"
  echo "INFO pool::session: session/close ok thread=abc12345"; } > "$S/turns-open.log"
start=$(date +%s)
agent-stop-hold "$S" 1 3 "$S/turns-closed.log" > "$OUT/hold-closed" 2>&1
closed_in=$(( $(date +%s) - start ))
check "a completed turn with session lines between is idle at once (${closed_in}s)" \
  '[ $closed_in -le 3 ] && grep -q "agent-stop-hold: idle" "$OUT/hold-closed"'
start=$(date +%s)
agent-stop-hold "$S" 1 3 "$S/turns-open.log" > "$OUT/hold-open" 2>&1
open_in=$(( $(date +%s) - start ))
check "an open turn with session lines between still holds to the cap (${open_in}s)" \
  '[ $open_in -ge 3 ] && grep -q "agent-stop-hold: still busy after 3s (1 turn(s) with no end line)" "$OUT/hold-open"'
agent-cut-note "$S/turns-open.log" "$S" > "$OUT/cut-open" 2>&1
check "agent-cut-note still sees the open turn, not the session lines" \
  'grep -q "agent-cut-note: open turn .channel t. has no channel; not posting" "$OUT/cut-open"'
agent-cut-note "$S/turns-closed.log" "$S" > "$OUT/cut-closed" 2>&1
check "agent-cut-note posts nothing for a completed turn with session lines" \
  '! grep -q "open turn" "$OUT/cut-closed"'

# A hung relay post in agent-cut-note (the sidecars were already gone on the
# 2026-12-23 roll, and the note held the container the full grace period) is
# cut off by the entrypoint's own cap, so the container still stops on time.
cat > "$W/bin/buzz" <<'EOF'
#!/bin/bash
sleep 30 & p=$!
while [ ! -e "$OUT/stop-buzz" ]; do sleep 1; done
kill "$p" 2>/dev/null
EOF
chmod +x "$W/bin/buzz"
S="$W/state-huntnote"; export OUT="$W/out-hungnote"; mkdir -p "$S" "$OUT"
AGENT_SLUG=t AGENT_DEFINITION_REPO="file://$R" AGENT_DEFINITION_REF=main AGENT_REVISION=test \
AGENT_STATE_DIR="$S" AGENT_SECRET_DIR="$W/sec" BUZZ_ACP_BIN=fake-acp TURN=0 \
WT="$WT2" ROOT="$ROOT2" LABEL="channel $CH2 (thread:${ROOT2:0:8})" \
AGENT_PUBKEY="$PK2" AGENT_DISPLAY_NAME=T AGENT_CUT_NOTE_SECONDS=2 \
AGENT_STOP_IDLE_SECONDS=2 AGENT_STOP_HOLD_SECONDS=3 agent-entrypoint > "$OUT/log" 2>&1 &
pid=$!
sleep 3; sent=$(date +%s); kill -TERM $pid; wait $pid; RC=$?
ENDED=$(( $(date +%s) - sent ))
check "a hung cut-off note does not hang the stop (entrypoint done ${ENDED}s after SIGTERM)" '[ $RC -eq 0 ] && [ $ENDED -le 12 ]'
check "the hung note is still recorded for resume" '[ -s "$S/restart/cut-turns/"*.json ]'
touch "$OUT/stop-buzz"

check "buzz-acp's output reached the container log in every run ($LOGLOST lost)" '[ $LOGLOST -eq 0 ]'

echo "agent-entrypoint stop tests: $pass passed, $fail failed"; [ $fail -eq 0 ]
