#!/usr/bin/env python3
"""Fail if an agent's session container can still read a credential.

The leak-proofing rule (staff thread 05d32ac1): the session container of every
RH agent deployment mounts no credential Secret at all, and carries only the
phase 2 pair of secretKeyRef env vars: BUZZ_PRIVATE_KEY from agent-<slug>/nsec
and ANTHROPIC_API_KEY from maas/token. Every other credential lives in the
secret-broker sidecar, which serves the allowlisted wrappers on
127.0.0.1:8787. The transcripts sidecar keeps its own mounts; only the
container named `agent` (the session) is checked.

Red on a deployment whose session still mounts a Secret, green once the
mounts move to the sidecar. Verified both ways when first authored.
"""
import argparse
import os
import sys

import yaml

DEPLOY_DIR = os.path.join(os.path.dirname(__file__), "..", "..", "deploy", "buzz-agents")
# The phase 2 pair: env var name -> (Secret name, key).
def allowed_refs(slug):
    return {
        "BUZZ_PRIVATE_KEY": (f"agent-{slug}", "nsec"),
        "ANTHROPIC_API_KEY": ("maas", "token"),
    }


def session_violations(path):
    with open(path) as f:
        doc = yaml.safe_load(f)
    name = doc["metadata"]["name"]
    # Only the four agent pods (buzz-agent-<slug>) have a session container;
    # merge-bot-rh and promise-watcher-rh are plain deployments, not agents.
    if not name.startswith("buzz-agent-"):
        return None, []
    slug = name.removeprefix("buzz-agent-")
    template = doc["spec"]["template"]["spec"]
    volumes = {v["name"]: v for v in template.get("volumes", [])}
    session = next((c for c in template["containers"] if c["name"] == "agent"), None)
    if session is None:
        return slug, [f"{name}: no container named 'agent'"]

    out = []
    for m in session.get("volumeMounts", []):
        vol = volumes.get(m["name"], {})
        if "secret" in vol:
            out.append(f"{name}: session mounts Secret volume {m['name']} "
                       f"({vol['secret'].get('secretName')}) at {m['mountPath']}")
    allowed = allowed_refs(slug)
    for env in session.get("env", []):
        ref = env.get("valueFrom", {}).get("secretKeyRef")
        if ref and (env["name"], ref["name"], ref.get("key")) not in {
            (k, v[0], v[1]) for k, v in allowed.items()}:
            out.append(f"{name}: session env {env['name']} uses secretKeyRef "
                       f"{ref['name']}/{ref.get('key')} outside the phase 2 pair")
    return slug, out


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--agents", nargs="*",
                    help="agent slugs to check (default: every agent deployment)")
    args = ap.parse_args()
    failures = []
    for fn in sorted(os.listdir(DEPLOY_DIR)):
        if not fn.endswith("-deployment.yaml"):
            continue
        slug, violations = session_violations(os.path.join(DEPLOY_DIR, fn))
        if slug is None or (args.agents and slug not in args.agents):
            continue
        failures += violations
    for line in failures:
        print(f"FAIL {line}")
    if failures:
        print(f"check-session-secrets: {len(failures)} violation(s)")
        return 1
    print("check-session-secrets: every checked session container is secret-free")
    return 0


if __name__ == "__main__":
    sys.exit(main())
