# vault-agent-secrets (the AppRole wrapper for the agent Secrets in Vault,
# Brian's Claude, staff 26757913, event 2ad6b3ab, 2026-12-27): the whole
# surface runs against a stub Vault on 127.0.0.1, with fake AppRole files,
# exactly the way the broker container runs it. What is held here:
#
#   - the session path forwards to broker-client before touching any secret
#     path, and the broker path refuses to run without BROKER_MODE's guard
#   - list prints key names and the version, and never a value
#   - set merges one key into the current data and writes it with
#     options.cas pinned to the version it read, so a newer version written
#     in between is refused by the stub (and by Vault) instead of clobbered
#   - a value from stdin has one trailing newline stripped and an empty value
#     is refused; --generate writes a value the wrapper made itself and the
#     value is never printed
#   - the Vault names carry no agent- prefix: auditor-rh is refused outright
#     (the policy deny), an agent- prefixed name is refused with a note, and
#     set needs --create to make a new secret, so a typo cannot
#   - a write prints the new version and the not-live-yet reminder (the pods
#     pin the version set in app-interface)
#   - bad secret names, bad key names and a missing AppRole mount are all
#     refused before any request is made
#   - the Vault token from the login reaches every request as a header, and a
#     refused login is a refusal, not a fallback
#
# Nothing here reads a real secret.
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BIN = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "bin")
TOOL = os.path.join(BIN, "vault-agent-secrets")


class StubVault(BaseHTTPRequestHandler):
    """A KV v2 Vault for app-interface/pulp/stage/agents/*, plus AppRole login.

    The server state lives on the handler class so the tests can read what
    was written and steer the responses (cas failures, missing secrets).
    """

    secrets = {}       # name -> {"data": {...}, "version": int}
    cas_bump = {}      # name -> extra versions to fake a concurrent write
    login_ok = True

    def log_message(self, *args):
        pass

    def _reply(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _path(self):
        # /v1/<mount path>
        return self.path[4:]

    def _token_ok(self):
        return self.headers.get("X-Vault-Token") == "stub-token"

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length) or b"{}")
        if self._path() == "auth/approle/login":
            if not StubVault.login_ok or body.get("role_id") != "role-1" \
                    or body.get("secret_id") != "secret-1":
                self._reply(400, {"errors": ["invalid role or secret id"]})
                return
            self._reply(200, {"auth": {"client_token": "stub-token"}})
            return
        if self._path().startswith("app-interface/data/pulp/stage/agents/"):
            if not self._token_ok():
                self._reply(403, {"errors": ["permission denied"]})
                return
            name = self._path().rsplit("/", 1)[-1]
            current = StubVault.secrets.get(name, {"data": {}, "version": 0})
            # cas_bump fakes a concurrent write between the wrapper's read
            # and its write: the version the cas must match has moved on.
            effective = current["version"] + StubVault.cas_bump.get(name, 0)
            cas = body.get("options", {}).get("cas")
            version = effective + 1
            if cas != effective:
                self._reply(400, {"errors": [
                    "check-and-set parameter did not match the current version"]})
                return
            StubVault.secrets[name] = {"data": body.get("data", {}),
                                       "version": version}
            self._reply(200, {"data": {"version": version}})
            return
        self._reply(404, {"errors": ["no handler"]})

    def do_GET(self):
        if self._path().startswith("app-interface/data/pulp/stage/agents/"):
            if not self._token_ok():
                self._reply(403, {"errors": ["permission denied"]})
                return
            name = self._path().rsplit("/", 1)[-1]
            current = StubVault.secrets.get(name)
            if current is None:
                self._reply(404, {"errors": ["not found"]})
                return
            self._reply(200, {"data": {"data": current["data"],
                                       "metadata": {"version": current["version"]}}})
            return
        self._reply(404, {"errors": ["no handler"]})


class VaultAgentSecretsTest(unittest.TestCase):
    def setUp(self):
        StubVault.secrets = {
            "cos-rh": {"data": {"nsec": "nsec-value-1",
                                      "auth-tag": '["auth","a","","sig"]'},
                             "version": 7},
        }
        StubVault.cas_bump = {}
        StubVault.login_ok = True
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), StubVault)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addr = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.tmp = tempfile.TemporaryDirectory()
        self.role_file = os.path.join(self.tmp.name, "vault-role-id")
        self.secret_file = os.path.join(self.tmp.name, "vault-secret-id")
        with open(self.role_file, "w") as f:
            f.write("role-1\n")
        with open(self.secret_file, "w") as f:
            f.write("secret-1\n")
        self.env = dict(os.environ, BROKER_MODE="1", VAULT_ADDR=self.addr,
                        VAULT_ROLE_ID_FILE=self.role_file,
                        VAULT_SECRET_ID_FILE=self.secret_file)

    def tearDown(self):
        self.server.shutdown()
        self.tmp.cleanup()

    def run_tool(self, *argv, stdin="", env=None):
        return subprocess.run([sys.executable, TOOL, *argv], capture_output=True,
                              text=True, env=env or self.env, input=stdin)

    def test_list_prints_keys_and_version_never_values(self):
        p = self.run_tool("list", "cos-rh", stdin="")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("cos-rh version 7:", p.stdout)
        self.assertIn("nsec", p.stdout)
        self.assertIn("auth-tag", p.stdout)
        self.assertNotIn("nsec-value-1", p.stdout)
        self.assertNotIn("sig", p.stdout)

    def test_list_missing_secret_is_plainly_unknown(self):
        p = self.run_tool("list", "not-there", stdin="")
        self.assertEqual(p.returncode, 2, p.stdout)
        self.assertIn("does not exist or is not readable", p.stderr)
        self.assertIn("404", p.stderr)

    def test_set_merges_one_key_with_cas_and_keeps_the_rest(self):
        p = self.run_tool("set", "cos-rh", "usage-token",
                          stdin="a-new-usage-token\n")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("version 7 -> 8", p.stdout)
        self.assertNotIn("a-new-usage-token", p.stdout)
        stored = StubVault.secrets["cos-rh"]
        self.assertEqual(stored["data"]["usage-token"], "a-new-usage-token")
        self.assertEqual(stored["data"]["nsec"], "nsec-value-1",
                         "the other keys must be written back unchanged")
        self.assertEqual(stored["version"], 8)

    def test_set_is_refused_when_the_version_moved_under_it(self):
        StubVault.cas_bump["cos-rh"] = 1  # a concurrent write after the read
        p = self.run_tool("set", "cos-rh", "usage-token", stdin="x")
        self.assertEqual(p.returncode, 2, p.stdout)
        self.assertIn("check-and-set mismatch", p.stderr)
        self.assertEqual(StubVault.secrets["cos-rh"]["version"], 7,
                         "nothing may be written")
        self.assertEqual(StubVault.secrets["cos-rh"]["data"].get("usage-token"),
                         None)

    def test_set_refuses_a_new_secret_without_create(self):
        # staff 26757913, event 3c9bdd5c: a typo must not create a secret.
        p = self.run_tool("set", "new-bot", "pubkey", stdin="abc123")
        self.assertEqual(p.returncode, 2, p.stdout)
        self.assertIn("pass --create", p.stderr)
        self.assertNotIn("new-bot", StubVault.secrets,
                         "nothing may be written for a secret that does not exist")
        # With --create it starts from version 0 and says it created it.
        p = self.run_tool("set", "new-bot", "pubkey", "--create", stdin="abc123")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("version 0 -> 1", p.stdout)
        self.assertIn("created", p.stdout)
        self.assertEqual(StubVault.secrets["new-bot"]["data"], {"pubkey": "abc123"})

    def test_every_write_prints_the_not_live_reminder(self):
        p = self.run_tool("set", "cos-rh", "usage-token", stdin="tok")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("version 7 -> 8", p.stdout)
        self.assertIn("not live yet", p.stdout)
        self.assertIn("version bump MR", p.stdout)

    def test_set_refuses_an_empty_value(self):
        p = self.run_tool("set", "cos-rh", "usage-token", stdin="")
        self.assertEqual(p.returncode, 2, p.stdout)
        self.assertIn("empty value", p.stderr)
        self.assertEqual(StubVault.secrets["cos-rh"]["version"], 7)

    def test_generate_writes_a_value_the_wrapper_made_and_never_prints_it(self):
        p = self.run_tool("set", "cos-rh", "fresh-token", "--generate",
                          stdin="")
        self.assertEqual(p.returncode, 0, p.stderr)
        stored = StubVault.secrets["cos-rh"]["data"]["fresh-token"]
        self.assertGreaterEqual(len(stored), 40)
        self.assertNotIn(stored, p.stdout)
        p2 = self.run_tool("set", "cos-rh", "fresh-token", "--generate",
                           stdin="")
        self.assertEqual(p2.returncode, 0, p2.stderr)
        self.assertNotEqual(stored, StubVault.secrets["cos-rh"]["data"]["fresh-token"],
                             "--generate must make a fresh value each time")

    def test_auditor_rh_is_refused_for_both_commands(self):
        # staff 26757913, event 3c9bdd5c: the Vault names carry no agent-
        # prefix, so the refusal matches the real Vault secret.
        for argv in (["list", "auditor-rh"],
                     ["set", "auditor-rh", "nsec"]):
            p = self.run_tool(*argv, stdin="x")
            self.assertEqual(p.returncode, 2, f"{argv}: must refuse")
            self.assertIn("auditor-rh is refused", p.stderr)
            self.assertIn("!224629", p.stderr)

    def test_agent_prefix_is_refused_with_the_real_name_named(self):
        for argv in (["list", "agent-cos-rh"],
                     ["set", "agent-auditor-rh", "nsec"],
                     ["set", "agent-cos-rh", "nsec"]):
            p = self.run_tool(*argv, stdin="x")
            self.assertEqual(p.returncode, 2, f"{argv}: must refuse")
            self.assertIn("no agent- prefix", p.stderr)
            # "set agent-auditor-rh" names the auditor, but as a prefix
            # refusal, not the policy denial.
            self.assertNotIn("!224629", p.stderr, f"{argv}: the prefix refusal comes first")

    def test_bad_names_and_keys_never_reach_the_server(self):
        StubVault.login_ok = False  # any request needing a login must fail
        for argv in (["list", "../agents/auditor-rh"],
                     ["list", ".."],
                     ["set", "cos-rh", "bad key"],
                     ["set", "cos-rh", "-leading-dash"],
                     ["set", "cos-rh", ".dot"],
                     ["set", "cos-rh", "k", "--bogus"],
                     ["list", ""],
                     ["nonsense"],
                     ["set", "cos-rh", "k", "--generate", "extra"]):
            p = self.run_tool(*argv, stdin="x")
            self.assertEqual(p.returncode, 2, f"{argv}: must refuse")
            self.assertNotIn("login", p.stderr, f"{argv}: refused before login")

    def test_missing_approle_files_are_a_refusal(self):
        env = dict(self.env, VAULT_ROLE_ID_FILE=os.path.join(self.tmp.name, "nope"))
        p = self.run_tool("list", "cos-rh", stdin="", env=env)
        self.assertEqual(p.returncode, 2, p.stdout)
        self.assertIn("no AppRole credentials mounted", p.stderr)

    def test_refused_login_is_a_refusal(self):
        StubVault.login_ok = False
        p = self.run_tool("list", "cos-rh", stdin="")
        self.assertEqual(p.returncode, 2, p.stdout)
        self.assertIn("AppRole login refused (HTTP 400)", p.stderr)

    def test_requests_without_a_token_are_refused_by_the_stub(self):
        # The stub answers only the stub token the login returned, so a
        # wrapper that skipped the login or mangled the header fails here.
        StubVault.login_ok = True
        env = dict(self.env, VAULT_ADDR=self.addr)
        p = self.run_tool("list", "cos-rh", stdin="", env=env)
        self.assertEqual(p.returncode, 0, p.stderr)

    def test_session_path_forwards_before_touching_secrets(self):
        # Without BROKER_MODE the wrapper execs broker-client before any
        # secret path is read (the leak-proofing invariant, PR 155's rule).
        src = open(TOOL).read()
        guard = src.index("BROKER_MODE")
        fwd = src.index('os.execvp("broker-client"')
        self.assertLess(guard, fwd, "the guard must come first")
        self.assertLess(fwd, src.index("/run/secrets"),
                        "no secret path may be read before the forward")
        # And the forward really happens: a stub broker-client stands in.
        with tempfile.TemporaryDirectory() as d:
            stub = os.path.join(d, "broker-client")
            with open(stub, "w") as f:
                f.write('#!/bin/sh\nprintf "%s\\n" "$@" > "$OUT"\n'
                        'echo forwarded\n')
            os.chmod(stub, 0o755)
            out = os.path.join(d, "argv.log")
            env = dict(os.environ, PATH=d + ":" + os.environ["PATH"], OUT=out)
            p = subprocess.run([sys.executable, TOOL, "list", "cos-rh"],
                               capture_output=True, text=True, env=env, input="")
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertIn("forwarded", p.stdout)
            self.assertEqual(open(out).read().splitlines(),
                             ["vault-agent-secrets", "list", "cos-rh"])


if __name__ == "__main__":
    unittest.main()
