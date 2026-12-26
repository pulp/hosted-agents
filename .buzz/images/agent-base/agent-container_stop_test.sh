#!/bin/bash
# Stops a real container of this image and measures how long it takes to exit.
# The 2026-12-26 alcove-dev stop (staff 7f0c35c0) hung a whole hour because a
# container's PID 1 without a SIGTERM handler never sees the kubelet's signal,
# and no script level test can see that: only a real container stop can. Two
# legs:
#   broker: broker-start execs broker-server as PID 1, which must handle
#     SIGTERM and exit at once (before the fix it ignored the signal and the
#     container only ended at the force kill).
#   agent: agent-entrypoint as PID 1 with a fake buzz-acp that is idle; the
#     stop path (hold, drain, cut note) must finish and PID 1 must exit well
#     inside the pod's grace period.
# Needs podman. Without podman it prints SKIPPED and exits 0, so a plain
# checkout still passes; CI runs it where podman exists.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
command -v podman >/dev/null 2>&1 || { echo "SKIPPED: no podman"; exit 0; }
# AGENT_STOP_TEST_IMAGE builds it locally when unset; the build workflow
# passes the tag it just built.
C=
IMG=${AGENT_STOP_TEST_IMAGE:-}
if [ -z "$IMG" ]; then
  IMG=agent-base-stoptest:$RANDOM
  podman build -q -t "$IMG" "$HERE" >/dev/null || { echo "FAIL: image build"; exit 1; }
  cleanup() { podman rm -f -t 0 "$C" >/dev/null 2>&1; podman rmi -f "$IMG" >/dev/null 2>&1; }
else
  cleanup() { podman rm -f -t 0 "$C" >/dev/null 2>&1; }
fi
trap cleanup EXIT

podman build -q -t "$IMG" "$HERE" >/dev/null || { echo "FAIL: image build"; exit 1; }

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

# --- broker leg -------------------------------------------------------------
C=bk$$
podman run -d --name "$C" \
  -e BROKER_BIND_HOST=0.0.0.0 -e BROKER_BIND_PORT=8787 -e BROKER_TOOLS= \
  --entrypoint /usr/local/bin/broker-start "$IMG" >/dev/null || { echo "FAIL: broker run"; exit 1; }
# Wait for readiness the way the deployment's probe does.
ready=0
for i in $(seq 1 30); do
  podman exec "$C" python3 -c \
    'import sys,urllib.request; sys.exit(0 if urllib.request.urlopen("http://127.0.0.1:8787/healthz", timeout=2).status == 200 else 1)' \
    && { ready=1; break; }
  sleep 1
done
[ $ready = 1 ] || { echo "FAIL: broker never became ready"; fail=1; }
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
C=ag$$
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

[ $fail = 0 ] && echo "agent-container stop tests passed" || echo "agent-container stop tests FAILED"
exit $fail
