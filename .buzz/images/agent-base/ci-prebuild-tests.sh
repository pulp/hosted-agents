#!/bin/bash
# The pre-build tests of the tag build (build-buzz-agent-base.yml), as one list
# both workflows run, so a PR can never pass a test the tag build then fails
# (the v0.3.13 gap, staff thread df9c602b, 2026-12-28: PR 315 broke
# agent-entrypoint_stop_test.sh and only the tag build caught it).
#
# Every script runs even when an earlier one fails, and the failures are named
# in the exit status line: GitHub's `run:` blocks stop at the first failure,
# so this must not.
#
# HOST tests run on the runner directly. ALPINE tests run in the same alpine
# container the tag build always used, so their dependencies (jq, PyYAML,
# coreutils timeout) never drift between the two workflows.
# agent-container_stop_test.sh is the one script neither list carries: it
# needs the built image, so both workflows run it after their own build
# (test-buzz-agent-base.yml's "Container stop measurement",
# build-buzz-agent-base.yml's "Stop a real container and measure it").
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../../.." && pwd)
HOST=(agent-stop-hold_test.sh tests/ask-wait_test.sh tests/promise-check_test.sh agent-cut-note_test.sh)
ALPINE=(agent-entrypoint_stop_test.sh)

failed=()
run_host() { bash "$HERE/$1"; }
run_alpine() {
  command -v podman >/dev/null || { echo "ci-prebuild-tests: podman not found" >&2; return 1; }
  podman run --rm -v "$REPO/.buzz/images/agent-base:/t:ro" docker.io/library/alpine:3.20 sh -c \
    'apk add -q bash git jq python3 py3-yaml coreutils && bash /t/'"$1"
}

for t in "${HOST[@]}"; do
  echo "== $t"
  run_host "$t" || failed+=("$t")
done
for t in "${ALPINE[@]}"; do
  echo "== $t (alpine container)"
  run_alpine "$t" || failed+=("$t")
done

# Nothing new may appear outside the lists: a *_test.sh under agent-base that
# no workflow runs is how the v0.3.13 gap happened.
covered=("${HOST[@]}" "${ALPINE[@]}" agent-container_stop_test.sh)
known=""
for f in "$HERE"/*_test.sh "$HERE"/tests/*_test.sh; do
  t="${f#"$HERE"/}"
  case " ${covered[*]} " in *" $t "*) ;; *) known="$known $t" ;; esac
done
if [ -n "$known" ]; then
  echo "ci-prebuild-tests: no workflow runs:${known} (add it here or say why not above)" >&2
  exit 1
fi

if [ "${#failed[@]}" -gt 0 ]; then
  echo "ci-prebuild-tests: FAILED: ${failed[*]}" >&2
  exit 1
fi
echo "ci-prebuild-tests: all tests passed"
