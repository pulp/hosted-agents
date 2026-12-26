#!/usr/bin/env python3
"""Tests for check-session-secrets.py.

Each case builds a minimal Deployment in a temp dir, runs the checker as a
subprocess against it, and asserts on the exit code and the reported lines.
The DEPLOY_DIR the checker scans is fixed relative to the script, so the
tests point it at a temp dir through the only seam it has: they chdir into a
sandbox repo layout and invoke the script by its real path. DEPLOY_DIR is
resolved from the script's own location at import time, so instead of relying
on the path the tests exercise session_violations() directly with the temp
deployment, plus one end-to-end run against the repo's real deployments (the
auditor-rh red and the cos-rh green are load-bearing until its rewiring).
"""
import importlib.util
import os
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(__file__))

_spec = importlib.util.spec_from_file_location(
    "check_session_secrets", os.path.join(os.path.dirname(__file__),
                                          "check-session-secrets.py"))
check_session_secrets = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(check_session_secrets)

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_DEPLOY = os.path.join(HERE, "..", "..", "deploy", "buzz-agents")

HEADER = """apiVersion: apps/v1
kind: Deployment
metadata:
  name: buzz-agent-fixture
"""


def write_deployment(dirpath, body):
    os.makedirs(dirpath, exist_ok=True)
    path = os.path.join(dirpath, "fixture-deployment.yaml")
    with open(path, "w") as f:
        f.write(HEADER + body)
    return path


SESSION_ENV_PAIR = """spec:
  template:
    spec:
      containers:
      - name: agent
        env:
        - name: ANTHROPIC_API_KEY
          valueFrom:
            secretKeyRef:
              name: maas
              key: token
        - name: BUZZ_PRIVATE_KEY
          valueFrom:
            secretKeyRef:
              name: agent-fixture
              key: nsec
"""


class SessionSecretFree(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.deploy_dir = os.path.join(self.tmp.name, "deploy")

    def check(self, body):
        path = write_deployment(self.deploy_dir, body)
        slug, violations = check_session_secrets.session_violations(path)
        return violations

    def test_clean_session(self):
        self.assertEqual(self.check(SESSION_ENV_PAIR), [])

    def test_secret_volume_mount_fails(self):
        violations = self.check(SESSION_ENV_PAIR + """        volumeMounts:
        - name: agent-secret
          mountPath: /run/secrets/agent
      volumes:
      - name: agent-secret
        secret:
          secretName: agent-fixture
""")
        self.assertEqual(len(violations), 1)
        self.assertIn("mounts Secret volume agent-secret", violations[0])

    def test_projected_secret_volume_mount_fails(self):
        violations = self.check(SESSION_ENV_PAIR + """        volumeMounts:
        - name: projected
          mountPath: /run/secrets/projected
      volumes:
      - name: projected
        projected:
          sources:
          - secret:
              name: agent-fixture
          - configMap:
              name: some-config
""")
        self.assertEqual(len(violations), 1)
        self.assertIn("projected Secret agent-fixture", violations[0])

    def test_projected_configmap_alone_is_clean(self):
        violations = self.check(SESSION_ENV_PAIR + """        volumeMounts:
        - name: projected
          mountPath: /etc/config
      volumes:
      - name: projected
        projected:
          sources:
          - configMap:
              name: some-config
""")
        self.assertEqual(violations, [])

    def test_env_from_secret_fails(self):
        violations = self.check(SESSION_ENV_PAIR + """        envFrom:
        - secretRef:
            name: agent-fixture
""")
        self.assertEqual(len(violations), 1)
        self.assertIn("envFrom pulls every key of Secret agent-fixture", violations[0])

    def test_env_from_configmap_is_clean(self):
        violations = self.check(SESSION_ENV_PAIR + """        envFrom:
        - configMapRef:
            name: some-config
""")
        self.assertEqual(violations, [])

    def test_secret_key_ref_outside_pair_fails(self):
        violations = self.check("""spec:
  template:
    spec:
      containers:
      - name: agent
        env:
        - name: GH_TOKEN
          valueFrom:
            secretKeyRef:
              name: agent-fixture
              key: gh
""")
        self.assertEqual(len(violations), 1)
        self.assertIn("outside the phase 2 pair", violations[0])

    def test_init_container_secret_mount_fails(self):
        violations = self.check(SESSION_ENV_PAIR + """      initContainers:
      - name: boot-resume
        volumeMounts:
        - name: agent-secret
          mountPath: /run/secrets/agent
      volumes:
      - name: agent-secret
        secret:
          secretName: agent-fixture
""")
        self.assertEqual(len(violations), 1)
        self.assertIn("init container boot-resume mounts Secret volume", violations[0])

    def test_init_container_env_from_secret_fails(self):
        violations = self.check(SESSION_ENV_PAIR + """      initContainers:
      - name: boot-resume
        envFrom:
        - secretRef:
            name: agent-fixture
""")
        self.assertEqual(len(violations), 1)
        self.assertIn("init container boot-resume envFrom", violations[0])

    def test_init_container_phase2_pair_is_clean(self):
        violations = self.check(SESSION_ENV_PAIR + """      initContainers:
      - name: boot-resume
        env:
        - name: BUZZ_PRIVATE_KEY
          valueFrom:
            secretKeyRef:
              name: agent-fixture
              key: nsec
""")
        self.assertEqual(violations, [])

    def test_broker_container_mounts_are_not_checked(self):
        violations = self.check(SESSION_ENV_PAIR + """      - name: broker
        volumeMounts:
        - name: agent-secret
          mountPath: /run/secrets/agent
      volumes:
      - name: agent-secret
        secret:
          secretName: agent-fixture
""")
        self.assertEqual(violations, [])

    def test_broker_init_container_mounts_are_not_checked(self):
        # As a native sidecar the broker lives in initContainers; it holds the
        # credentials by design, so its mounts are not a session violation.
        violations = self.check(SESSION_ENV_PAIR + """      initContainers:
      - name: broker
        restartPolicy: Always
        volumeMounts:
        - name: agent-secret
          mountPath: /run/secrets/agent
      volumes:
      - name: agent-secret
        secret:
          secretName: agent-fixture
""")
        self.assertEqual(violations, [])


class BrokerContainer(unittest.TestCase):
    """The broker rule: an image that ships broker stubs needs a broker container."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        # image_stubs reads IMAGE_DIR, resolved at import time; repoint it so
        # the fixture image is the only one seen. broker_violations does not
        # read DEPLOY_DIR, so a bare fixture deployment path is enough.
        self.orig_image_dir = check_session_secrets.IMAGE_DIR
        check_session_secrets.IMAGE_DIR = os.path.join(self.tmp.name, "images")

    def tearDown(self):
        check_session_secrets.IMAGE_DIR = self.orig_image_dir

    def write_stubs(self, slug, names):
        bindir = os.path.join(self.tmp.name, "images", f"buzz-agent-{slug}", "bin")
        os.makedirs(bindir, exist_ok=True)
        for n in names:
            with open(os.path.join(bindir, n), "w") as f:
                if n == "plain":
                    f.write("#!/bin/sh\nexit 0\n")
                else:
                    f.write('#!/bin/sh\n[ -z "${BROKER_MODE:-}" ] && exec broker-client %s "$@"\n' % n)

    def check(self, slug, body):
        path = os.path.join(self.tmp.name, f"{slug}-deployment.yaml")
        with open(path, "w") as f:
            f.write(f"apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: buzz-agent-{slug}\n" + body)
        return check_session_secrets.broker_violations(path)

    def test_stub_image_without_broker_container_fails(self):
        self.write_stubs("fixture", ["transcripts-get"])
        slug, violations = self.check("fixture", """spec:
  template:
    spec:
      containers:
      - name: agent
""")
        self.assertEqual(violations, [
            "buzz-agent-fixture: the image ships broker stubs (transcripts-get) "
            "but the pod has no broker container to serve them"])

    def test_stub_image_with_broker_container_is_clean(self):
        self.write_stubs("fixture", ["transcripts-get"])
        slug, violations = self.check("fixture", """spec:
  template:
    spec:
      containers:
      - name: agent
      - name: broker
""")
        self.assertEqual(violations, [])

    def test_stub_image_with_broker_sidecar_is_clean(self):
        # A native sidecar broker (initContainers, restartPolicy Always) serves
        # the stubs too; it starts before the agent, so refusing it would
        # break the sidecar move for no reason.
        self.write_stubs("fixture", ["transcripts-get"])
        slug, violations = self.check("fixture", """spec:
  template:
    spec:
      initContainers:
      - name: broker
        restartPolicy: Always
      containers:
      - name: agent
""")
        self.assertEqual(violations, [])

    def test_image_without_stubs_is_clean(self):
        self.write_stubs("fixture", ["plain"])
        slug, violations = self.check("fixture", """spec:
  template:
    spec:
      containers:
      - name: agent
""")
        self.assertEqual(violations, [])


class RealDeployments(unittest.TestCase):
    """The checker over the repo's own deployments, as CI will run it.

    The session rule reports the open phase 2 pins: cos-rh (PR 92 pending)
    and, until PR 161 merges, alcove-dev. auditor-rh is clean both ways
    since PR 93 (broker container in, session mounts no Secret), so the
    broker rule must now hold for every agent. What must hold everywhere:
    no envFrom/projected/init-container violation anywhere (no deployment
    uses those today).
    """

    def test_no_new_kinds_of_violation(self):
        proc = subprocess.run(
            [sys.executable, os.path.join(HERE, "check-session-secrets.py")],
            capture_output=True, text=True)
        lines = [l for l in proc.stdout.splitlines() if l.startswith("FAIL")]
        new_kinds = [l for l in lines
                     if "envFrom" in l or "projected" in l or "init container" in l]
        self.assertEqual(new_kinds, [])

    def test_broker_rule_clean(self):
        proc = subprocess.run(
            [sys.executable, os.path.join(HERE, "check-session-secrets.py"),
             "--checks", "broker"], capture_output=True, text=True)
        lines = [l for l in proc.stdout.splitlines() if l.startswith("FAIL")]
        self.assertEqual(lines, [],
                         "a deployment lost its broker container")


if __name__ == "__main__":
    unittest.main()
