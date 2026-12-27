#!/usr/bin/env python3
"""Fail if an agent's session container can still read a credential.

The leak-proofing rule (staff thread 05d32ac1): the session container of every
RH agent deployment mounts no credential Secret at all, and carries only the
phase 2 pair of secretKeyRef env vars: BUZZ_PRIVATE_KEY from agent-<slug>/nsec
and ANTHROPIC_API_KEY from maas/token. Every other credential lives in the
secret-broker sidecar, which serves the allowlisted wrappers on
127.0.0.1:8787. The transcripts sidecar keeps its own mounts; only the
container named `agent` (the session) is checked. A Secret also reaches a
container through envFrom, projected volumes and init containers, so those
fail too: no deployment uses them today (verified 2026-12-24), and the
checker must stay ahead of the next edit that does.

Red on a deployment whose session still mounts a Secret, green once the
mounts move to the sidecar. Verified both ways when first authored.

Also red on the fault behind the auditor's unread transcripts (staff
f97708ec, Brian's Claude): a deployment whose image ships broker stubs
(the bin wrappers that forward to broker-client behind a BROKER_MODE
guard) but whose pod has no broker container to serve them. Every such
stub then answers connection refused, so its checks silently read
nothing. `--checks broker` runs only that rule, so CI can gate it before
the session rule's remaining phase 2 pins roll.

Both rules, and every yaml under deploy/buzz-agents, load through a
StrictLoader that raises on a duplicated mapping key: most readers keep
the last value, a strict one refuses the file, and the deployer is not
the place to find out which kind it is (a doubled `initContainers:`
reached the v0.1.11 pin PR; review, cos-rh).
"""
import argparse
import os
import sys

import yaml


class StrictLoader(yaml.SafeLoader):
    """A SafeLoader that refuses a duplicated mapping key. Most readers keep
    the last value of a duplicate, a strict one refuses the file, and the
    deployer is not the place to find out which kind it is: the PR 231
    review (cos-rh) caught a doubled `initContainers:` that every
    load path in this repo had silently accepted."""
    def construct_mapping(self, node, deep=False):
        seen = set()
        for key_node, _ in node.value:
            key = self.construct_object(key_node, deep=deep)
            if key in seen:
                raise yaml.constructor.ConstructorError(
                    None, None, f"duplicate key {key!r} in mapping",
                    key_node.start_mark)
            seen.add(key)
        return super().construct_mapping(node, deep=deep)


def strict_load(path):
    with open(path) as f:
        return yaml.load(f, Loader=StrictLoader)


def duplicate_violations(path):
    """Red on any yaml under deploy/buzz-agents whose mapping repeats a key."""
    try:
        strict_load(path)
    except yaml.YAMLError as e:
        return [f"{os.path.relpath(path, os.path.dirname(DEPLOY_DIR))}: {e}"]
    return []


DEPLOY_DIR = os.path.join(os.path.dirname(__file__), "..", "..", "deploy", "buzz-agents")
IMAGE_DIR = os.path.join(os.path.dirname(__file__), "..", "..", ".buzz", "images")
# The phase 2 pair: env var name -> (Secret name, key).
def allowed_refs(slug):
    return {
        "BUZZ_PRIVATE_KEY": (f"agent-{slug}", "nsec"),
        "ANTHROPIC_API_KEY": ("maas", "token"),
    }


def session_violations(path):
    doc = strict_load(path)
    name = doc["metadata"]["name"]
    # Only the four agent pods (buzz-agent-<slug>) have a session container;
    # merge-bot-rh and promise-watcher-rh are plain deployments, not agents.
    if not name.startswith("buzz-agent-"):
        return None, []
    slug = name.removeprefix("buzz-agent-")
    template = doc["spec"]["template"]["spec"]
    volumes = {v["name"]: v for v in template.get("volumes", [])}
    allowed = allowed_refs(slug)

    def container_violations(container, label):
        out = []
        for m in container.get("volumeMounts", []):
            vol = volumes.get(m["name"], {})
            if "secret" in vol:
                out.append(f"{name}: {label} mounts Secret volume {m['name']} "
                           f"({vol['secret'].get('secretName')}) at {m['mountPath']}")
            for src in vol.get("projected", {}).get("sources", []):
                if "secret" in src:
                    out.append(f"{name}: {label} mounts projected Secret "
                               f"{src['secret'].get('name')} in volume {m['name']} "
                               f"at {m['mountPath']}")
        for env in container.get("env", []):
            ref = env.get("valueFrom", {}).get("secretKeyRef")
            if ref and (env["name"], ref["name"], ref.get("key")) not in {
                    (k, v[0], v[1]) for k, v in allowed.items()}:
                out.append(f"{name}: {label} env {env['name']} uses secretKeyRef "
                           f"{ref['name']}/{ref.get('key')} outside the phase 2 pair")
        for env_from in container.get("envFrom", []):
            ref = env_from.get("secretRef")
            if ref:
                out.append(f"{name}: {label} envFrom pulls every key of Secret "
                           f"{ref.get('name')}")
        return out

    session = next((c for c in template["containers"] if c["name"] == "agent"), None)
    if session is None:
        return slug, [f"{name}: no container named 'agent'"]
    out = container_violations(session, "session")
    for init in template.get("initContainers", []):
        # The broker may run as a native sidecar (an initContainer with
        # restartPolicy Always, alcove-dev since the v0.1.11 pin): it is the
        # credential holder, so its Secret mounts are its job. As a plain
        # container it was never in this check; as an init container it is
        # skipped, exactly like the transcripts sidecar.
        # The name alone is not the sidecar (PR 231 review, cos-rh):
        # an init container named broker without restartPolicy:
        # Always runs once and is gone, so it must meet both, name and
        # restartPolicy, to be skipped.
        if is_native_sidecar_broker(init):
            continue
        out += container_violations(init, f"init container {init['name']}")
    return slug, out


def is_native_sidecar_broker(container):
    return (container.get("name") == "broker"
            and container.get("restartPolicy") == "Always")


def image_stubs(slug):
    """Wrapper names the agent image ships as broker stubs: its bin tools that
    forward to broker-client behind a BROKER_MODE guard (the same pair the
    build-time test_broker_stubs.py enforces). The base image's own
    broker-client/broker-server/broker-start are the broker itself, not served
    wrappers, and live in agent-base/, so they are not listed here."""
    bindir = os.path.join(IMAGE_DIR, f"buzz-agent-{slug}", "bin")
    stubs = []
    if not os.path.isdir(bindir):
        return stubs
    for fn in sorted(os.listdir(bindir)):
        path = os.path.join(bindir, fn)
        if not os.path.isfile(path):
            continue
        try:
            with open(path) as f:
                src = f.read()
        except OSError:
            continue
        if "BROKER_MODE" not in src:
            continue
        if ("exec broker-client" in src
                or 'execvp("broker-client"' in src
                or "execvp('broker-client'" in src):
            stubs.append(fn)
    return stubs


def broker_violations(path):
    """Fail when the image ships broker stubs but the pod has no broker container
    to serve them (the 12-22/12-23 audits' fault: every stub call got connection
    refused, so no transcripts were read)."""
    doc = strict_load(path)
    name = doc["metadata"]["name"]
    if not name.startswith("buzz-agent-"):
        return None, []
    slug = name.removeprefix("buzz-agent-")
    stubs = image_stubs(slug)
    if not stubs:
        return slug, []
    spec = doc["spec"]["template"]["spec"]
    containers = [c.get("name") for c in spec.get("containers", [])]
    # A native sidecar broker (initContainer with restartPolicy Always)
    # serves the stubs the same way a plain broker container does. An init
    # container named broker without restartPolicy: Always runs once and is
    # gone before the session starts, so it serves nothing (PR 231 review,
    # cos-rh): both, name and restartPolicy, are required.
    containers += ["broker" for c in spec.get("initContainers", [])
                   if is_native_sidecar_broker(c)]
    if "broker" not in containers:
        return slug, [f"{name}: the image ships broker stubs ({', '.join(stubs)}) "
                      f"but the pod has no broker container to serve them"]
    return slug, []


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--agents", nargs="*",
                    help="agent slugs to check (default: every agent deployment)")
    ap.add_argument("--checks", default="session,broker",
                    help="comma separated checks to run (session, broker)")
    args = ap.parse_args()
    checks = {c.strip() for c in args.checks.split(",") if c.strip()}
    failures = []
    # Every yaml under deploy/buzz-agents, not only deployments: a duplicated
    # mapping key is a fault in any of them, and this check is the place it
    # fails (PR 231 review, cos-rh: a doubled `initContainers:` had
    # passed every load path in this repo). A file that failed here is not
    # fed to the rules below: they load through the same StrictLoader and
    # would only crash on it.
    duplicated = set()
    for fn in sorted(os.listdir(DEPLOY_DIR)):
        if fn.endswith((".yaml", ".yml")):
            dups = duplicate_violations(os.path.join(DEPLOY_DIR, fn))
            failures += dups
            if dups:
                duplicated.add(fn)
    for fn in sorted(os.listdir(DEPLOY_DIR)):
        if not fn.endswith("-deployment.yaml") or fn in duplicated:
            continue
        path = os.path.join(DEPLOY_DIR, fn)
        slug, violations = session_violations(path)
        if slug is None or (args.agents and slug not in args.agents):
            continue
        if "session" in checks:
            failures += violations
        if "broker" in checks:
            _, broker = broker_violations(path)
            failures += broker
    for line in failures:
        print(f"FAIL {line}")
    if failures:
        print(f"check-session-secrets: {len(failures)} violation(s)")
        return 1
    print("check-session-secrets: every checked deployment is clean")
    return 0


if __name__ == "__main__":
    sys.exit(main())
