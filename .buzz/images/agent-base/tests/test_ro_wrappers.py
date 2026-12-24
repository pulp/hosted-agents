# Tests for rds-pi and oc-ro, the standing read-only wrappers (staff
# e468162d, 2026-12-17): refused verbs, no secret in the output. The real
# wrappers run with BROKER_MODE=1 against fake Secrets at the real mount paths
# (/run/secrets/... needs sudo on the CI runner; without root the suite skips),
# with PATH-stubbed aws and oc binaries that record what reached them and
# never print a credential value: they report only a short prefix, so a leak
# in the wrapper shows up as the full value in the assert.
import hashlib
import os
import subprocess
import sys
import tempfile
import unittest

IMAGES = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
# github-main-guard ships in the agent-base image (/usr/local/bin), and the
# wrappers under test call it from PATH; put the source dir there for the tests.
os.environ["PATH"] = (os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
                      + ":" + os.environ["PATH"])
try:
    HAVE_SUDO = subprocess.run(["sudo", "-n", "true"], capture_output=True).returncode == 0
except FileNotFoundError:
    HAVE_SUDO = False  # no sudo binary at all (the CI runner has one)

AWS_STUB = """#!/bin/bash
echo "service=$1 sub=$2 args=${*:3}"
if [ -n "${AWS_ACCESS_KEY_ID:-}" ] && [ -n "${AWS_SECRET_ACCESS_KEY:-}" ]; then
  echo "AKID=${AWS_ACCESS_KEY_ID:0:7}"
  [ -n "${AWS_SESSION_TOKEN:-}" ] && echo "SESSION_TOKEN=set"
  echo "REGION=${AWS_REGION:-unset}"
else
  echo "AKID=unset"
fi
"""

OC_STUB = """#!/bin/bash
kc=""
prev=""
pos=()
for a in "$@"; do
  if [ "$prev" = "--kubeconfig" ]; then kc="$a"; prev=""; continue; fi
  case "$a" in
    -*) prev="$a" ;;
    *) pos+=("$a"); prev="" ;;
  esac
done
echo "verb=${pos[0]} args=${pos[*]:1}"
if [ "${pos[0]}" = "describe" ]; then
  echo "    Environment:"
  echo "      LLM_BEARER:       fake-llm-bearer-token-987"
  echo "      EMPTY_VAL:"
  echo "      lower_late:       leak-me-lowercase"
  echo "      multi word continuation of the value"
  echo "    Mounts:"
  echo "      gitlab_token: raw-remaining-value-555"
fi
if [ -n "$kc" ] && [ -s "$kc" ]; then
  echo "KUBECONFIG=read"
  tok=$(sed -n 's/^ *token: //p' "$kc")
  [ -n "$tok" ] && echo "TOKEN_SHA=$(printf '%s' "$tok" | sha256sum | cut -c1-8)"
  echo "NS=$(sed -n 's/^ *namespace: //p' "$kc")"
else
  echo "KUBECONFIG=missing"
fi
"""


class TestROWrappers(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not HAVE_SUDO:
            raise unittest.SkipTest("no passwordless sudo: cannot create /run/secrets fake mounts")
        cls.stubs = tempfile.mkdtemp(prefix="ro-stubs-")
        for name, body in (("aws", AWS_STUB), ("oc", OC_STUB)):
            p = os.path.join(cls.stubs, name)
            with open(p, "w") as f:
                f.write(body)
            os.chmod(p, 0o755)
        # Fake credentials at the real mount paths. Fake values only; the
        # asserts prove the wrapper's output never carries them in full.
        cls.fakes = {}
        for account in ("prod", "stage"):
            d = f"/run/secrets/performance-insights-{account}"
            subprocess.run(["sudo", "mkdir", "-p", d], check=True)
            akid, secret = f"AKIAFAKE{account}KEY123", f"fake-secret-{account}"
            for fname, val in (("aws_access_key_id", akid), ("aws_secret_access_key", secret),
                               ("aws_region", "us-east-1")):
                subprocess.run(["sudo", "tee", os.path.join(d, fname)],
                               input=val + "\n", text=True, check=True,
                               stdout=subprocess.DEVNULL)
            cls.fakes[account] = akid
        for name, ns in (("pulp-prod", "pulp-prod"), ("pulp-prod-workers", "pulp-prod"),
                         ("pulp-stage", "pulp-stage"), ("pulp-stage-workers", "pulp-stage"),
                         ("pulp-stage-rosa", "pulp-stage")):
            d = f"/run/secrets/readonly/{name}"
            subprocess.run(["sudo", "mkdir", "-p", d], check=True)
            tok = f"sha256~fake-token-{name}"
            subprocess.run(["sudo", "tee", os.path.join(d, "token")],
                           input=tok + "\n", text=True, check=True,
                           stdout=subprocess.DEVNULL)
            cls.fakes[name] = tok

    def run_tool(self, image, tool, args):
        path = os.path.join(IMAGES, image, "bin", tool)
        env = dict(os.environ, BROKER_MODE="1", PATH=self.stubs + ":" + os.environ["PATH"])
        return subprocess.run([path] + args, capture_output=True, text=True, env=env)

    def assert_no_secret(self, proc, *values):
        for v in values:
            self.assertNotIn(v, proc.stdout, f"full secret value in stdout: {v!r}")
            self.assertNotIn(v, proc.stderr, f"full secret value in stderr: {v!r}")

    # --- rds-pi ---------------------------------------------------------------

    def rds(self, *args, image="buzz-agent-pulpbot"):
        return self.run_tool(image, "rds-pi", list(args))

    def test_rds_pi_refusals(self):
        for image in ("buzz-agent-pulpbot", "buzz-agent-experiments-rh"):
            for args, why in (
                ((), "no args"),
                (("prod",), "no service"),
                (("prod", "s3", "list-objects"), "wrong service"),
                (("gcp", "rds", "describe-db-instances"), "bad account"),
                (("prod", "pi", "put-resource-policy"), "pi write verb"),
                (("prod", "rds", "create-db-instance"), "rds write verb"),
                (("stage", "rds", "delete-db-instance"), "rds delete verb"),
                (("prod", "rds", "modify-db-instance"), "rds modify verb"),
                (("prod", "rds", "reboot-db-instance"), "rds reboot verb"),
                (("prod", "rds", "describe-db-instances", "--debug"), "debug flag"),
                (("prod", "rds", "describe-db-instances", "--endpoint-url", "https://evil.example"), "endpoint-url flag"),
                (("prod", "rds", "describe-db-instances", "--endpoint-url=https://evil.example"), "endpoint-url= flag"),
                (("prod", "pi", "get-resource-metadata", "--profile", "evil"), "profile flag"),
                (("prod", "pi", "get-resource-metadata", "--profile=evil"), "profile= flag"),
                (("stage", "rds", "describe-db-instances", "--ca-bundle", "/tmp/evil.pem"), "ca-bundle flag"),
                (("stage", "rds", "describe-db-instances", "--ca-bundle=/tmp/evil.pem"), "ca-bundle= flag"),
                (("prod", "rds", "describe-db-instances", "--no-verify-ssl"), "no-verify-ssl flag"),
            ):
                with self.subTest(image=image, why=why):
                    proc = self.rds(*args, image=image)
                    self.assertEqual(proc.returncode, 2, f"{args}: {proc.stderr}")

    def test_rds_pi_read_calls_run_with_the_mounted_keys(self):
        for account in ("prod", "stage"):
            with self.subTest(account=account):
                proc = self.rds(account, "rds", "describe-db-instances", "--query", "DBInstances[].DBInstanceIdentifier")
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertIn("service=rds sub=describe-db-instances", proc.stdout)
                self.assertIn("args=--query DBInstances[].DBInstanceIdentifier", proc.stdout)
                self.assertIn(f"AKID={self.fakes[account][:7]}", proc.stdout)
                self.assertIn("REGION=us-east-1", proc.stdout)
                self.assertNotIn("SESSION_TOKEN=", proc.stdout)  # no session token mounted
                self.assert_no_secret(proc, self.fakes[account], f"fake-secret-{account}")

    def test_rds_pi_pi_read_calls(self):
        # describe-dimension-groups is deliberately absent: it does not exist
        # in this aws CLI (bench 37c06531, 2026-12-18).
        for sub in ("describe-dimension-keys",
                    "get-resource-metadata", "get-resource-policy",
                    "list-available-resource-metrics"):
            with self.subTest(sub=sub):
                proc = self.rds("prod", "pi", sub, "--service-type", "RDS")
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertIn(f"service=pi sub={sub}", proc.stdout)

    # --- oc-ro ----------------------------------------------------------------

    def oc(self, *args, image="buzz-agent-pulpbot"):
        return self.run_tool(image, "oc-ro", list(args))

    def test_oc_ro_refusals(self):
        for image in ("buzz-agent-pulpbot", "buzz-agent-experiments-rh"):
            for args, why in (
                ((), "no args"),
                (("pulp-prod",), "no verb"),
                (("crcp01ue1", "get", "pods"), "unknown cluster name"),
                (("pulp-prod", "delete", "pod", "x"), "delete verb"),
                (("pulp-prod", "apply", "-f", "x.yaml"), "apply verb"),
                (("pulp-prod", "rsh", "pod"), "rsh verb"),
                (("pulp-prod", "exec", "pod", "--", "ls"), "exec verb"),
                (("pulp-prod", "create", "job", "x"), "create verb"),
                (("pulp-prod", "edit", "cm", "x"), "edit verb"),
                (("pulp-prod", "cp", "a", "b"), "cp verb"),
                (("pulp-prod", "get", "pods", "--debug"), "debug flag"),
                (("pulp-prod", "get", "secret", "x", "-o", "yaml"), "get secret -o yaml"),
                (("pulp-prod", "get", "secrets", "-o=json"), "get secrets -o json"),
                (("pulp-prod", "get", "pods", "-o", "yaml"), "get pods -o yaml (pod env values)"),
                (("pulp-prod", "get", "pods", "-o=json"), "get pods -o json"),
                (("pulp-prod", "get", "deployment", "x", "-o", "jsonpath={.spec}"), "get deployment -o jsonpath"),
                (("pulp-prod", "get", "pods", "--output", "yaml"), "get pods --output yaml"),
                (("pulp-prod", "get", "secret", "x", "-ojsonpath={.data}"), "get secret -ojsonpath attached"),
                (("pulp-prod", "get", "secret/x", "--output", "jsonpath={.data}"), "get secret jsonpath"),
                # staff 5e4de771: every structured -o form can select
                # Environment values out of secrets and pod-template-carrying
                # workloads, custom-columns included, and the type is read
                # from the parsed positionals so it cannot hide behind the
                # -o value.
                (("pulp-prod", "get", "pods", "-o", "custom-columns=V:.spec.containers[*].env[*].value"), "get pods -o custom-columns (env values)"),
                (("pulp-prod", "get", "pods", "-ocustom-columns=V:.spec.containers[*].env[*].value"), "get pods -ocustom-columns attached"),
                (("pulp-prod", "get", "pods", "--output", "custom-columns=V:.spec.containers[*].env[*].value"), "get pods --output custom-columns"),
                (("pulp-prod", "get", "deployment", "-o=custom-columns=E:.spec.template.spec.containers[*].env"), "get deployment -o=custom-columns"),
                (("pulp-prod", "get", "-o", "json", "pods"), "get -o json pods (type after the flag)"),
                (("pulp-prod", "get", "secrets", "-o", "custom-columns=X:.data"), "get secrets -o custom-columns"),
                (("pulp-prod", "get", "pods", "-o", "go-template={{.spec.containers}}"), "get pods -o go-template"),
                (("pulp-prod", "get", "pods", "--server", "https://evil.example"), "server flag"),
                (("pulp-prod", "get", "pods", "--server=https://evil.example"), "server= flag"),
                (("pulp-prod", "get", "pods", "-s", "https://evil.example"), "-s flag"),
                (("pulp-prod", "get", "pods", "-s=https://evil.example"), "-s= flag"),
                (("pulp-prod", "get", "pods", "-shttps://evil.example"), "-s attached value"),
                (("pulp-prod", "get", "pods", "-As", "https://evil.example"), "-As group, value in next arg"),
                (("pulp-prod", "get", "pods", "-Ashttps://evil.example"), "-As group with attached value"),
                (("pulp-prod", "get", "pods", "-wshttps://evil.example"), "-ws group with attached value"),
                (("pulp-prod", "get", "pods", "-Asv=x"), "-As group with =value"),
                (("pulp-prod", "get", "pods", "--kubeconfig", "/tmp/evil"), "kubeconfig flag"),
                (("pulp-prod", "get", "pods", "--kubeconfig=/tmp/evil"), "kubeconfig= flag"),
                (("pulp-prod", "get", "pods", "--context", "evil"), "context flag"),
                (("pulp-prod", "get", "pods", "--context=evil"), "context= flag"),
                (("pulp-prod", "get", "pods", "--cluster", "evil"), "cluster flag"),
                (("pulp-prod", "get", "pods", "--cluster=evil"), "cluster= flag"),
                (("pulp-prod", "get", "pods", "--user", "evil"), "user flag"),
                (("pulp-prod", "get", "pods", "--user=evil"), "user= flag"),
                (("pulp-prod", "get", "pods", "--token", "sha256~stolen"), "token flag"),
                (("pulp-prod", "get", "pods", "--token=sha256~stolen"), "token= flag"),
                (("pulp-prod", "get", "pods", "--insecure-skip-tls-verify"), "insecure flag"),
                (("pulp-prod", "get", "pods", "--certificate-authority", "/tmp/evil.pem"), "ca flag"),
                (("pulp-prod", "get", "pods", "--certificate-authority=/tmp/evil.pem"), "ca= flag"),
                (("pulp-prod", "get", "pods", "--tls-server-name", "evil.example"), "tls-server-name flag"),
                (("pulp-prod", "get", "pods", "--tls-server-name=evil.example"), "tls-server-name= flag"),
                # staff d3064931: the corrected per-verb table; anything not
                # on it is refused, transcript use or not.
                (("pulp-prod", "describe", "pod", "x", "--show-events"), "describe --show-events off the table"),
                (("pulp-prod", "logs", "pod", "x", "--limit-bytes", "1024"), "logs --limit-bytes off the table"),
                (("pulp-prod", "events", "--watch"), "events --watch off the table"),
                (("pulp-prod", "get", "pods", "-o", "custom-columns-file=x"), "custom-columns-file output"),
                (("pulp-prod", "get", "pods", "-o", "go-template-file=x"), "go-template-file output"),
                (("pulp-prod", "get", "pods", "--template", "x"), "--template flag"),
                (("pulp-prod", "get", "pods", "-k", "x"), "-k kustomize"),
                (("pulp-prod", "get", "pods", "-n", "kube-system"), "-n outside the fixed namespace"),
                (("pulp-prod", "get", "pods", "-npulp-stage"), "-n a different fixed namespace"),
                (("pulp-prod", "get", "pods", "--namespace", "default"), "--namespace outside the fixed namespace"),
            ):
                with self.subTest(image=image, why=why):
                    proc = self.oc(*args, image=image)
                    self.assertEqual(proc.returncode, 2, f"{args}: {proc.stderr}")

    def test_oc_ro_secret_get_without_output_flag_allowed(self):
        # RBAC denies the read anyway; the wrapper allows the call shape.
        proc = self.oc("pulp-prod", "get", "secret")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("verb=get args=secret", proc.stdout)
        self.assertIn("NS=pulp-prod", proc.stdout)

    def test_oc_ro_structured_output_type_allowlist(self):
        # staff f37b09d9: the structured -o formats run only for the safe
        # types (no pod template, no secret data); everything else gets the
        # table outputs. All three copies, and every bypass shape Brian's
        # Claude listed: comma lists, a second object, and the other
        # spellings.
        for image in ("buzz-agent-pulpbot", "buzz-agent-experiments-rh", "buzz-agent-alcove-dev"):
            cluster = "pulp-stage-rosa" if image == "buzz-agent-alcove-dev" else "pulp-prod"
            for args, why in (
                ((cluster, "get", "pods,services", "-o", "yaml"), "comma list, dangerous part"),
                ((cluster, "get", "services,pods", "-o", "yaml"), "comma list, dangerous part second"),
                ((cluster, "get", "svc/x", "pod/y", "-o", "yaml"), "second object by slash"),
                ((cluster, "get", "svc", "pods", "-o", "yaml"), "second type spelled out"),
                ((cluster, "get", "Pods", "-o", "yaml"), "capitalized"),
                ((cluster, "get", "pods.v1.", "-o", "yaml"), "version suffix"),
                ((cluster, "get", "deployments.apps", "-o", "json"), "group suffix"),
                # staff f37b09d9, 2026-12-24: a dotted type name is refused
                # outright, so no other API group can borrow a safe name
                # (get services.serving.knative.dev carried a pod template).
                ((cluster, "get", "services.serving.knative.dev", "-o", "yaml"), "dotted name borrowing a safe type"),
                ((cluster, "get", "services.serving.knative.dev/x", "-o", "yaml"), "dotted slash form"),
                ((cluster, "get", "services,services.serving.knative.dev", "-o", "yaml"), "dotted name inside a comma list"),
                ((cluster, "get", "horizontalpodautoscalers.autoscaling", "-o", "json"), "dotted safe type with a group"),
                # routes are off the safe list: spec.tls.key can hold the
                # route's private TLS key (staff f37b09d9, 2026-12-24).
                ((cluster, "get", "routes", "-o", "yaml"), "routes off the safe list"),
                ((cluster, "get", "route", "-o", "json"), "route off the safe list"),
                ((cluster, "get", "routes", "-o", "jsonpath={.items}"), "routes jsonpath"),
                ((cluster, "get", "rs", "-o", "json"), "replicaset alias"),
                ((cluster, "get", "all", "-o", "yaml"), "all"),
                ((cluster, "get", "replicationcontrollers", "-o", "yaml"), "long spelling"),
                ((cluster, "get", "controllerrevisions", "-o", "json"), "controllerrevisions"),
                ((cluster, "get", "po", "-o", "json"), "pod alias"),
                ((cluster, "get", "secret", "x", "-o", "json"), "secrets stay refused"),
                ((cluster, "get", "configmap", "-o", "yaml"), "configmaps stay table-only"),
                ((cluster, "get", "configmaps", "-o", "json"), "configmaps plural"),
                ((cluster, "get", "somecrd", "-o", "yaml"), "unknown word in the type position"),
                ((cluster, "get", "-o", "json"), "no type at all"),
            ):
                with self.subTest(image=image, why=why):
                    proc = self.oc(*args, image=image)
                    self.assertEqual(proc.returncode, 2, f"{args}: {proc.stderr}")
            for args, why in (
                ((cluster, "get", "services", "-o", "yaml"), "services yaml"),
                ((cluster, "get", "svc", "-o", "json"), "svc json"),
                ((cluster, "get", "svc", "mysvc", "-o", "yaml"), "name after a safe type"),
                ((cluster, "get", "svc/x", "-o", "yaml"), "slash form"),
                ((cluster, "get", "svc", "my.name", "-o", "yaml"), "dotted resource name after a safe type"),
                ((cluster, "get", "endpoints", "-o", "custom-columns=NAME:.metadata.name"), "endpoints custom-columns"),
                ((cluster, "get", "pvc", "-o", "json"), "pvc json"),
                ((cluster, "get", "hpa", "-o", "yaml"), "hpa yaml"),
                ((cluster, "get", "events", "-o", "yaml"), "events yaml"),
                ((cluster, "get", "pods", "-o", "wide"), "table outputs stay allowed"),
                ((cluster, "get", "pods", "-o", "name"), "table outputs stay allowed (name)"),
            ):
                with self.subTest(image=image, why=why):
                    proc = self.oc(*args, image=image)
                    self.assertEqual(proc.returncode, 0, f"{args}: {proc.stderr}")

    def test_oc_ro_value_taking_shorthands_still_pass(self):
        # pflag attached values that do not touch the server flag. pods is a
        # workload object, so its -o forms are refused above; namespaces
        # carries no env values.
        for args in (
            ("pulp-prod", "get", "namespaces", "-ojsonpath={.status}"),
            ("pulp-prod", "get", "pods", "-lapp=x"),
            ("pulp-prod", "get", "pods", "-l", "app=x"),
            ("pulp-prod", "get", "namespaces", "-npulp-prod", "-ojsonpath={.status}"),
            # staff 5e4de771: the table outputs stay allowed for the
            # value-carrying types; only the structured forms are refused.
            ("pulp-prod", "get", "pods", "-o", "wide"),
            ("pulp-prod", "get", "pods", "-o", "name"),
            ("pulp-prod", "get", "pods", "-owide"),
        ):
            with self.subTest(args=args):
                proc = self.oc(*args)
                self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_oc_ro_incident_flag_set_allowed(self):
        # staff d3064931: keep the incident flag set broader than the
        # transcripts. pods is a workload object, so its structured -o forms
        # stay refused; the inline formats pass for namespaces.
        for args in (
            ("pulp-prod", "get", "pods", "--no-headers", "--limit", "5", "--show-labels"),
            ("pulp-prod", "get", "namespaces", "--field-selector", "metadata.name=pulp-prod", "--sort-by", "{.metadata.name}", "-o", "custom-columns=NAME:.metadata.name"),
            ("pulp-prod", "describe", "pods", "-l", "app=x", "--no-headers"),
            ("pulp-prod", "logs", "pod", "x", "-f", "--tail", "100", "--since", "1h", "--since-time", "2026-12-23T00:00:00Z", "-c", "app", "-p", "--timestamps", "--all-containers"),
            ("pulp-prod", "top", "pods", "--containers", "--sort-by", "memory", "-A"),
            ("pulp-prod", "events", "--for", "pod/x", "--types", "Warning", "-A"),
            ("pulp-prod", "get", "pods", "-n", "pulp-prod"),
        ):
            with self.subTest(args=args):
                proc = self.oc(*args)
                self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_oc_ro_read_verbs_use_the_mounted_token(self):
        for name, ns in (("pulp-prod", "pulp-prod"), ("pulp-prod-workers", "pulp-prod"),
                         ("pulp-stage", "pulp-stage"), ("pulp-stage-workers", "pulp-stage")):
            for verb in ("get", "describe", "logs", "top", "events"):
                with self.subTest(cluster=name, verb=verb):
                    proc = self.oc(name, verb, "pods")
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    self.assertIn(f"verb={verb} args=pods", proc.stdout)
                    self.assertIn("KUBECONFIG=read", proc.stdout)
                    tok_sha = hashlib.sha256(self.fakes[name].encode()).hexdigest()[:8]
                    self.assertIn(f"TOKEN_SHA={tok_sha}", proc.stdout)
                    self.assertIn(f"NS={ns}", proc.stdout)
                    self.assert_no_secret(proc, self.fakes[name])

    def test_oc_ro_describe_redacts_env_values(self):
        # describe output carries container Environment values; the wrapper
        # redacts them on the way out (alcove-dev bench c5b90c57, 2026-12-23).
        for image in ("buzz-agent-pulpbot", "buzz-agent-experiments-rh", "buzz-agent-alcove-dev"):
            with self.subTest(image=image):
                cluster = "pulp-stage-rosa" if image == "buzz-agent-alcove-dev" else "pulp-prod"
                proc = self.oc(cluster, "describe", "pod", "x", image=image)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertIn("verb=describe args=pod x", proc.stdout)
                self.assertIn("LLM_BEARER: <redacted>", proc.stdout)
                self.assertIn("lower_late: <redacted>", proc.stdout)
                self.assertIn("gitlab_token: raw-remaining-value-555", proc.stdout)
                self.assert_no_secret(proc, "fake-llm-bearer-token-987", "multi word continuation",
                                       "leak-me-lowercase")

    def test_oc_ro_alcove_dev_single_cluster(self):
        # alcove-dev's oc-ro carries only the hcmais01ue1 staging token
        # (staff 0f069e98): the four Pulp cluster names are refused before
        # any token is read, and read verbs use the mounted one.
        img = "buzz-agent-alcove-dev"
        for args, why in (
            (("pulp-prod", "get", "pods"), "the four Pulp clusters are not alcove-dev's"),
            (("pulp-stage", "get", "pods"), "the crcs02ue1 cluster is not alcove-dev's"),
            (("pulp-stage-rosa",), "no verb"),
            (("pulp-stage-rosa", "delete", "pod", "x"), "delete verb"),
            (("pulp-stage-rosa", "get", "secret", "x", "-o", "yaml"), "get secret -o yaml"),
            (("pulp-stage-rosa", "get", "pods", "-o", "yaml"), "get pods -o yaml (pod env values)"),
            (("pulp-stage-rosa", "get", "pods", "-o", "custom-columns=V:.spec.containers[*].env[*].value"), "get pods -o custom-columns (env values)"),
            (("pulp-stage-rosa", "get", "-o", "json", "pods"), "get -o json pods (type after the flag)"),
            (("pulp-stage-rosa", "get", "pods", "--server", "https://evil.example"), "server flag"),
            (("pulp-stage-rosa", "get", "pods", "-s", "https://evil.example"), "-s flag"),
            (("pulp-stage-rosa", "get", "pods", "--token", "sha256~stolen"), "token flag"),
        ):
            with self.subTest(why=why):
                proc = self.oc(*args, image=img)
                self.assertEqual(proc.returncode, 2, f"{args}: {proc.stderr}")
        proc = self.oc("pulp-stage-rosa", "get", "pods", image=img)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("verb=get args=pods", proc.stdout)
        self.assertIn("NS=pulp-stage", proc.stdout)
        self.assert_no_secret(proc, self.fakes["pulp-stage-rosa"])


# The gh and glab broker stubs' refusal guard (staff 6880600f): auth,
# config, extension, --show-token, -t and off-host --hostname/-R/URL must
# never reach the real CLI inside the sidecar. Runs the stubs for real
# with BROKER_MODE=1 and an empty secret dir: refusals exit before any
# token read, so no sudo and no fake Secret is needed; allowed argv falls
# through to the missing-token error, which asserts it was NOT refused.
import subprocess


class TestGhGlabGuards(unittest.TestCase):
    ENV = {**os.environ, "BROKER_MODE": "1", "AGENT_SECRET_DIR": "/nonexistent-ro"}

    def run_stub(self, image, tool, *args):
        # The stubs delegate to gh-file-args in their own bin dir (staff
        # review of PR 99), the same /usr/local/bin the image bakes.
        env = dict(self.ENV, PATH=os.path.join(IMAGES, image, "bin") + ":" + self.ENV["PATH"])
        return subprocess.run([os.path.join(IMAGES, image, "bin", tool), *args],
                              capture_output=True, text=True, env=env)

    def assert_refused(self, image, tool, *args):
        with self.subTest(image=image, tool=tool, args=args):
            proc = self.run_stub(image, tool, *args)
            self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
            self.assertIn("refusing", proc.stderr)
            self.assertNotIn("AKIA", proc.stdout + proc.stderr)

    def assert_allowed(self, image, tool, *args):
        with self.subTest(image=image, tool=tool, args=args):
            proc = self.run_stub(image, tool, *args)
            self.assertNotIn("refusing", proc.stderr)

    def test_gh_refusals(self):
        for image in ("buzz-agent-pulpbot", "buzz-agent-experiments-rh"):
            self.assert_refused(image, "gh", "auth", "token")
            self.assert_refused(image, "gh", "auth", "status", "--show-token")
            self.assert_refused(image, "gh", "api", "--show-token", "user")
            self.assert_refused(image, "gh", "pr", "create", "-t", "title")
            self.assert_refused(image, "gh", "config", "list")
            self.assert_refused(image, "gh", "extension", "install", "x/y")
            self.assert_refused(image, "gh", "api", "--hostname", "evil.example.com", "user")
            self.assert_refused(image, "gh", "api", "https://api.github.com/user", "--hostname", "github.com.evil.example")
            self.assert_refused(image, "gh", "api", "https://gitlab.com/api/v4/user")
            self.assert_allowed(image, "gh", "api", "repos/pulp/hosted-agents")
            self.assert_allowed(image, "gh", "api", "--hostname", "github.com", "user")
            self.assert_allowed(image, "gh", "api", "https://api.github.com/user")

    def test_glab_refusals(self):
        for image in ("buzz-agent-pulpbot", "buzz-agent-experiments-rh"):
            self.assert_refused(image, "glab", "auth", "status", "-t")
            self.assert_refused(image, "glab", "auth", "status", "--show-token")
            self.assert_refused(image, "glab", "api", "--show-token", "user")
            self.assert_refused(image, "glab", "mr", "create", "-t", "title")
            self.assert_refused(image, "glab", "config", "list")
            self.assert_refused(image, "glab", "extension", "install", "x/y")
            self.assert_refused(image, "glab", "api", "--hostname", "gitlab.com", "user")
            self.assert_refused(image, "glab", "mr", "list", "-R", "gitlab.com/foo/bar")
            self.assert_refused(image, "glab", "mr", "list", "--repo", "https://gitlab.com/foo/bar")
            self.assert_refused(image, "glab", "api", "https://gitlab.com/api/v4/user")
            self.assert_allowed(image, "glab", "mr", "list")
            self.assert_allowed(image, "glab", "mr", "list", "-R", "service/app-interface")
            self.assert_allowed(image, "glab", "api", "--hostname", "gitlab.cee.redhat.com", "user")
            self.assert_allowed(image, "glab", "api", "https://gitlab.cee.redhat.com/api/v4/user")


if __name__ == "__main__":
    unittest.main(verbosity=2)
