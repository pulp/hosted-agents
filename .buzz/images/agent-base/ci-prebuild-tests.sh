#!/bin/bash
# The pre-build tests of the tag build (build-buzz-agent-base.yml), as one list
# both workflows run, so a PR can never pass a test the tag build then fails
# (the v0.3.13 gap, staff thread df9c602b, 2026-12-28: PR 315 broke
# agent-entrypoint_stop_test.sh and only the tag build caught it).
# Runs on the runner directly, except agent-entrypoint_stop_test.sh, which
# runs in the same alpine container the tag build uses so its dependencies
# (jq, PyYAML, coreutils timeout) never drift between the two workflows.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../../.." && pwd)

bash "$HERE/agent-stop-hold_test.sh"
bash "$HERE/tests/ask-wait_test.sh"
bash "$HERE/tests/promise-check_test.sh"
command -v podman >/dev/null || { echo "ci-prebuild-tests: podman not found" >&2; exit 1; }
podman run --rm -v "$REPO/.buzz/images/agent-base:/t:ro" docker.io/library/alpine:3.20 sh -c \
  'apk add -q bash git jq python3 py3-yaml coreutils && bash /t/agent-entrypoint_stop_test.sh'
