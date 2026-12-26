#!/bin/bash
# Stops a real container of this image and measures how long it takes to exit.
# The 2026-12-26 alcove-dev stop (staff 7f0c35c0) hung a whole hour because a
# container's PID 1 without a SIGTERM handler never sees the kubelet's signal,
# and no script level test can see that: only a real container stop can. Three
# legs:
#   broker: broker-start execs broker-server as PID 1, which must handle
#     SIGTERM and exit at once (before the fix it ignored the signal and the
#     container only ended at the force kill).
#   agent: agent-entrypoint as PID 1 with a fake buzz-acp that is idle; the
#     stop path (hold, drain, cut note) must finish and PID 1 must exit well
#     inside the pod's grace period.
#   open turn: SIGTERM while a turn is open. The stop hold keeps the agent
#     container alive (an open turn holds to its cap), and the broker must
#     still answer /healthz after the agent's stop began and before it
#     exited. In the pod the broker is a native sidecar, so the kubelet
#     signals it only after the agent container has exited; podman cannot
#     show that container ordering, so this leg checks the agent side of the
#     contract. The sidecar ordering itself is verified on the first real
#     roll: the broker initContainer's terminated.finishedAt must be later
#     than the agent container's (see the PR body).
# Needs podman. Without podman it prints SKIPPED and exits 0, so a plain
# checkout still passes; CI runs it where podman exists.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
command -v podman >/dev/null 2>&1 || { echo "SKIPPED: no podman"; exit 0; }
# AGENT_STOP_TEST_IMAGE builds it locally when unset; the build workflow
# passes the tag it just built, and then no second build happens here: the
# test must measure that image, not a rebuild of the checkout.
P="stoptest-$$-"
IMG=${AGENT_STOP_TEST_IMAGE:-}
if [ -z "$IMG" ]; then
  IMG=agent-base-stoptest:$RANDOM
  podman build -q -t "$IMG" "$HERE" >/dev/null || { echo "FAIL: image build"; exit 1; }
  cleanup() { podman rm -f -t 0 $(podman ps -aq --filter "name=$P") >/dev/null 2>&1; podman rmi -f "$IMG" >/dev/null 2>&1; }
else
  cleanup() { podman rm -f -t 0 $(podman ps -aq --filter "name=$P") >/dev/null 2>&1; }
fi
trap cleanup EXIT

fail=0
measure_stop() { # <name> <container> <bound-seconds>
  local name=$1 c=$2 bound=$3 t0 t rc
  t0=$(date +%s)
  # podman stop signals PID 1 with SIGTERM, waits the timeout, then SIGKILLs:
  # a container that ignores the signal takes the whole timeout.
  podman stop -t 120 "$c" >/dev/null
  t=$(( $(date +%s) - t0 ))
  if [ $t -lt "$bound" ]; then
    echo "ok: $name stopped in ${t}s (< ${bound}s)"
  else
    echo "FAIL: $name took ${t}s to stop (bound ${bound}s)"
    fail=1
  fi
}

healthz() { # <container> -> 0 when the broker answers /healthz
  podman exec "$1" python3 -c \
    'import sys,urllib.request; sys.exit(0 if urllib.request.urlopen("http://127.0.0.1:8787/healthz", timeout=2).status == 200 else 1)' \
    </dev/null 2>/dev/null
}

wait_broker_ready() { # <container>
  local i
  for i in $(seq 1 30); do
    healthz "$1" </dev/null && return 0
    sleep 1
  done
  return 1
}

# --- broker leg -------------------------------------------------------------
C="${P}broker1"
podman run -d --name "$C" \
  -e BROKER_BIND_HOST=0.0.0.0 -e BROKER_BIND_PORT=8787 -e BROKER_TOOLS= \
  --entrypoint /usr/local/bin/broker-start "$IMG" >/dev/null || { echo "FAIL: broker run"; exit 1; }
# Wait for readiness the way the deployment's probe does.
wait_broker_ready "$C" || { echo "FAIL: broker never became ready"; fail=1; }
measure_stop broker "$C" 10
podman rm -f -t 0 "$C" >/dev/null 2>&1

# --- agent leg --------------------------------------------------------------
W=$(mktemp -d)
mkdir -p "$W/def/.buzz/agents/t" "$W/acp" "$W/state"
printf 'display_name: T\nparallelism: 1\nrelay: wss://relay.invalid\n' > "$W/def/.buzz/agents/t/agent.yaml"
echo "# t" > "$W/def/.buzz/agents/t/charter.md"
git -C "$W/def" init -q -b main && git -C "$W/def" add -A \
  && git -C "$W/def" -c user.email=t@example.com -c user.name=t commit -qm def
# A fake buzz-acp: idle from the start, exits on SIGTERM like the real one.
cat > "$W/acp/fake-acp" <<'EOF'
#!/bin/bash
trap 'exit 0' TERM
while :; do sleep 1 & wait $!; done
EOF
chmod +x "$W/acp/fake-acp"
# The container runs as UID 1000 and must write its state under the mount.
chmod 0777 "$W/state"
C="${P}agent1"
podman run -d --name "$C" \
  -v "$W/def":/def:ro -v "$W/acp":/acp:ro -v "$W/state":/state \
  -e AGENT_SLUG=t -e AGENT_REVISION=stoptest \
  -e AGENT_DEFINITION_REPO=file:///def -e AGENT_DEFINITION_REF=main \
  -e BUZZ_PRIVATE_KEY=fake-nsec \
  -e BUZZ_ACP_BIN=/acp/fake-acp \
  -e AGENT_STATE_DIR=/state -e AGENT_WORKDIR=/state/work \
  -e AGENT_STOP_IDLE_SECONDS=2 -e AGENT_STOP_HOLD_SECONDS=30 \
  -e AGENT_DRAIN_SECONDS=10 \
  --entrypoint /usr/local/bin/agent-entrypoint "$IMG" >/dev/null \
  || { echo "FAIL: agent run"; exit 1; }
# Wait for the entrypoint's startup banner (definition cloned and installed).
up=0
for i in $(seq 1 60); do
  podman logs "$C" 2>&1 | grep -q "agent-entrypoint: t on image" && { up=1; break; }
  sleep 1
done
[ $up = 1 ] || { echo "FAIL: agent entrypoint never started:"; podman logs "$C" 2>&1 | tail -5; fail=1; }
measure_stop agent "$C" 90
# The stop must be clean: exit 0 from PID 1, and the cut-turn marker path ran.
podman logs "$C" 2>&1 | grep -q "did not stop" && { echo "FAIL: agent needed the drain kill"; fail=1; }
podman rm -f -t 0 "$C" >/dev/null 2>&1

# --- open-turn leg ----------------------------------------------------------
# Same agent, but a turn is open when the stop arrives, so the hold keeps the
# container alive to its cap instead of passing the signal on at once. A fresh
# broker must answer /healthz through that window: this is the agent-side half
# of the sidecar contract (the broker is only signalled after the agent exits).
C="${P}broker2"
podman run -d --name "$C" \
  -e BROKER_BIND_HOST=0.0.0.0 -e BROKER_BIND_PORT=8787 -e BROKER_TOOLS= \
  --entrypoint /usr/local/bin/broker-start "$IMG" >/dev/null || { echo "FAIL: broker run (open turn)"; exit 1; }
wait_broker_ready "$C" || { echo "FAIL: open-turn broker never became ready"; fail=1; }

W2=$(mktemp -d)
mkdir -p "$W2/def/.buzz/agents/t" "$W2/acp" "$W2/state"
cp "$W/def/.buzz/agents/t/agent.yaml" "$W2/def/.buzz/agents/t/"
cp "$W/def/.buzz/agents/t/charter.md" "$W2/def/.buzz/agents/t/"
git -C "$W2/def" init -q -b main && git -C "$W2/def" add -A \
  && git -C "$W2/def" -c user.email=t@example.com -c user.name=t commit -qm def
# A fake buzz-acp with an open turn: it logs a turn start that never ends, so
# agent-stop-hold holds to its cap; on SIGTERM (which the hold passes on only
# at the cap) it exits at once like the real buzz-acp after its turn window.
cat > "$W2/acp/fake-acp" <<'EOF'
#!/bin/bash
echo "turn starting for session-1" >> /state/turns.log
trap 'exit 0' TERM
while :; do sleep 1 & wait $!; done
EOF
chmod +x "$W2/acp/fake-acp"
chmod 0777 "$W2/state"
C="${P}agent2"
podman run -d --name "$C" \
  -v "$W2/def":/def:ro -v "$W2/acp":/acp:ro -v "$W2/state":/state \
  -e AGENT_SLUG=t -e AGENT_REVISION=stoptest \
  -e AGENT_DEFINITION_REPO=file:///def -e AGENT_DEFINITION_REF=main \
  -e BUZZ_PRIVATE_KEY=fake-nsec \
  -e BUZZ_ACP_BIN=/acp/fake-acp \
  -e AGENT_STATE_DIR=/state -e AGENT_WORKDIR=/state/work \
  -e AGENT_STOP_IDLE_SECONDS=2 -e AGENT_STOP_HOLD_SECONDS=15 \
  -e AGENT_DRAIN_SECONDS=10 \
  --entrypoint /usr/local/bin/agent-entrypoint "$IMG" >/dev/null \
  || { echo "FAIL: agent run (open turn)"; exit 1; }
up=0
for i in $(seq 1 60); do
  podman logs "$C" 2>&1 | grep -q "agent-entrypoint: t on image" && { up=1; break; }
  sleep 1
done
[ $up = 1 ] || { echo "FAIL: open-turn agent entrypoint never started:"; podman logs "$C" 2>&1 | tail -5; fail=1; }
BK="${P}broker2"
t0=$(date +%s)
podman stop -t 120 "$C" >/dev/null &
stop_pid=$!
answers=0
while kill -0 "$stop_pid" 2>/dev/null; do
  healthz "$BK" && answers=$((answers + 1))
  sleep 1
done
wait "$stop_pid"
t=$(( $(date +%s) - t0 ))
if [ "$t" -lt 90 ]; then
  echo "ok: open-turn agent stopped in ${t}s (< 90s)"
else
  echo "FAIL: open-turn agent took ${t}s to stop (bound 90s)"
  fail=1
fi
if [ "$answers" -gt 0 ]; then
  echo "ok: broker answered /healthz ${answers} times during a ${t}s stop with an open turn"
else
  echo "FAIL: broker never answered while the open-turn agent was stopping (${t}s)"
  fail=1
fi
podman rm -f -t 0 "$C" "$BK" >/dev/null 2>&1

[ $fail = 0 ] && echo "agent-container stop tests passed" || echo "agent-container stop tests FAILED"
exit $fail
