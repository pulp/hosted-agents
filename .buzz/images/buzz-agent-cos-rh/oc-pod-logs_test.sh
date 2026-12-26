#!/bin/bash
# Checks oc-pod-logs end to end against a PATH-stubbed curl that records what
# reached it and never prints the token: the three allowed requests build the
# right API path with the token on stdin, everything else is refused, and the
# mount and env guards fail closed. The wrapper runs with BROKER_MODE=1, so
# the broker-client hop is not exercised here (the boot-resume test covers the
# stub pattern); the mount path and the API env are overridable for the test
# the same way they are not overridable in the pod: the deployment sets them.
# Every check runs in this main shell (pass/fail are counted here, never in a
# subshell whose counters would be thrown away); the guard cases override env
# with a command-line prefix rather than a ( ) block for the same reason.
#   bash .buzz/images/buzz-agent-cos-rh/oc-pod-logs_test.sh
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
mkdir -p "$W/mount" "$W/bin" "$W/empty-mount"
printf 'fake-token-123' > "$W/mount/token"
printf 'fake-ca' > "$W/mount/ca.crt"

# The curl stub records its argv, the header it got on stdin, and answers with
# a canned status line and body. It never echoes the token value, so a leak in
# the wrapper shows up as the full value in the asserts below.
cat > "$W/bin/curl" <<'F'
#!/bin/bash
args=("$@")
hdr=$(cat)
echo "CURL_ARGS=${args[*]}" >> "$CURL_LOG"
echo "$hdr" | sed 's/^Authorization: Bearer \(....\).*/HDR=\1.../' >> "$CURL_LOG"
# -o's file gets the body, stdout gets the -w http_code.
out=""; prev=""
for a in "$@"; do
  if [ "$prev" = "-o" ]; then out="$a"; fi
  prev="$a"
done
[ -n "$out" ] && echo "fake-pod-list-body" > "$out"
echo "200"
exit 0
F
chmod +x "$W/bin/curl"
export PATH="$W/bin:$PATH"
export BROKER_MODE=1
export CURL_LOG="$W/curl.log"
export POD_LOGS_MOUNT="$W/mount"
export POD_NAMESPACE=test-ns
export KUBERNETES_SERVICE_HOST=api.example KUBERNETES_SERVICE_PORT=6443

pass=0 fail=0
check() { if eval "$2"; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL: $1"; fi; }

: > "$CURL_LOG"
o=$("$HERE/bin/oc-pod-logs" pods 2>/dev/null); rc=$?
check "pods lists and prints the body" '[ "$o" = fake-pod-list-body ] && [ $rc -eq 0 ]'
check "pods hits the fixed namespace path" 'grep -q "CURL_ARGS=.*https://api.example:6443/api/v1/namespaces/test-ns/pods" "$CURL_LOG"'
check "pods sends the bearer token on stdin" 'grep -q "HDR=fake" "$CURL_LOG"'
check "pods never puts the token in argv" '! grep -q "fake-token-123" "$CURL_LOG"'
check "pods verifies TLS with the mounted CA" 'grep -q -- "--cacert $W/mount/ca.crt" "$CURL_LOG"'

: > "$CURL_LOG"
"$HERE/bin/oc-pod-logs" pod my-pod >/dev/null 2>&1
check "pod gets one pod" 'grep -q "/api/v1/namespaces/test-ns/pods/my-pod" "$CURL_LOG"'

: > "$CURL_LOG"
"$HERE/bin/oc-pod-logs" logs my-pod 300 >/dev/null 2>&1
check "logs asks for one pod log with sinceSeconds" 'grep -q "/pods/my-pod/log?follow=false&sinceSeconds=300" "$CURL_LOG"'
check "logs with since sends no container param" '! grep -q "container=" "$CURL_LOG"'

: > "$CURL_LOG"
"$HERE/bin/oc-pod-logs" logs my-pod >/dev/null 2>&1
check "logs without since asks bare" 'grep -q "/pods/my-pod/log?follow=false" "$CURL_LOG"'
check "logs without since sends no sinceSeconds" '! grep -q sinceSeconds "$CURL_LOG"'

: > "$CURL_LOG"
"$HERE/bin/oc-pod-logs" logs my-pod 300 broker >/dev/null 2>&1
check "logs with a container asks for that container" 'grep -q "/pods/my-pod/log?follow=false&sinceSeconds=300&container=broker" "$CURL_LOG"'

: > "$CURL_LOG"
"$HERE/bin/oc-pod-logs" logs my-pod "" broker >/dev/null 2>&1
check "logs with a container and no since" 'grep -q "/pods/my-pod/log?follow=false&container=broker" "$CURL_LOG"'

# Refusals: the case that must fail has to fail. Bad pod and container names
# include the dot and dash edges: a leading or trailing dot or dash, and "..",
# must never pass the name check.
for bad in "exec my-pod" "get secrets" "pod ../secrets" "pod 'my pod'" "logs my-pod ten" \
           "" "logs" "pod" "pod .my-pod" "pod my-pod." "pod -my-pod" "pod my-pod-" \
           "pod .." "pod ." "logs ..my-pod" "logs my-pod.. 300" \
           "logs my-pod 300 .broker" "logs my-pod 300 broker." "logs my-pod 300 .." \
           "logs my-pod 300 -broker" "logs my-pod 300 broker-" \
           "logs my-pod 300 broker extra" "pods extra"; do
  "$HERE/bin/oc-pod-logs" $bad >/dev/null 2>&1; rc=$?
  check "refused: oc-pod-logs $bad" '[ $rc -ne 0 ]'
done
: > "$CURL_LOG"
"$HERE/bin/oc-pod-logs" exec my-pod >/dev/null 2>&1
check "a refused verb reaches no curl" '[ ! -s "$CURL_LOG" ]'
: > "$CURL_LOG"
"$HERE/bin/oc-pod-logs" logs my-pod 300 .broker >/dev/null 2>&1
check "a refused container reaches no curl" '[ ! -s "$CURL_LOG" ]'

# Guards fail closed. env -u and a command-line prefix instead of ( ), so the
# check counters live in this shell and a failure here is counted.
POD_LOGS_MOUNT="$W/empty-mount" "$HERE/bin/oc-pod-logs" pods >/dev/null 2>&1; rc=$?
check "no token mounted fails closed" '[ $rc -ne 0 ]'
env -u POD_NAMESPACE "$HERE/bin/oc-pod-logs" pods >/dev/null 2>&1; rc=$?
check "no POD_NAMESPACE fails closed" '[ $rc -ne 0 ]'
POD_NAMESPACE="-bad-ns-" "$HERE/bin/oc-pod-logs" pods >/dev/null 2>&1; rc=$?
check "a dash-edged namespace fails closed" '[ $rc -ne 0 ]'

echo "oc-pod-logs: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
