"""oneoff: the goal-16 wrapper, tested against a fake Bridge.

Run: python3 -m unittest discover -s .buzz/images/buzz-agent-cos-rh/tests

The FakeBridge below copies the real Bridge handlers it stands in for,
method by method (the line numbers are internal/bridge/api.go at the goal-16
review, 2027-01-01):
- POST /api/v1/sessions            copies handleSessions POST (188-289)
- GET  /api/v1/sessions            copies handleSessions GET (290-323)
- GET  /api/v1/sessions/{id}       copies handleGetSession (364-407)
- DELETE /api/v1/sessions/{id}     copies handleCancelSession (409-424)
- GET  /api/v1/sessions/{id}/transcript  copies handleTranscript (566-591)
- the team check in _team_ok       copies resolveTeamID
  (internal/auth/auth.go 193-221): the X-Alcove-Team header is compared
  with the team's id, so a team *name* fails membership and is refused —
  exactly the bug the first fake hid by accepting any value.
The team id is a uuid, like the teams the Bridge creates.
"""
import importlib.machinery
import importlib.util
import io
import json
import os
import sys
import tempfile
import threading
import unittest
import uuid
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
# The module's session path execs broker-client unless BROKER_MODE is set,
# so mark the broker side around the import only, exactly as the deployment
# does for the sidecar container, and restore whatever was there before:
# leaving it set for the whole test process breaks the wrappers (like
# vault-agent-secrets) whose own tests import their module with the session
# path armed.
_prev_mode = os.environ.get("BROKER_MODE")
os.environ["BROKER_MODE"] = "1"
try:
    _loader = importlib.machinery.SourceFileLoader(
        "oneoff", os.path.join(HERE, "..", "bin", "oneoff"))
    _spec = importlib.util.spec_from_loader("oneoff", _loader)
    t = importlib.util.module_from_spec(_spec)
    _loader.exec_module(t)
finally:
    if _prev_mode is None:
        os.environ.pop("BROKER_MODE", None)
    else:
        os.environ["BROKER_MODE"] = _prev_mode

AUTH_SEEN = {}
CREATED = {}

TEAM_ID = "1f0e3f7c-2b4d-4c5a-9d6e-7a8b9c0d1e2f"  # a team id, never a name
USER = "cos-rh-oneoff"
TREE = "e" * 40  # a 40-hex tree sha


def result_event(text):
    """The final answer event of a Claude Code stream-json transcript."""
    return {"type": "result", "subtype": "success", "result": text,
            "session_id": "ignored"}


def assistant_event(text):
    """An assistant message event, as stream-json stores them."""
    return {"type": "assistant",
            "message": {"content": [{"type": "text", "text": text}]}}


class FakeBridge(BaseHTTPRequestHandler):
    """Just enough Bridge, shaped like the real handlers (see module doc)."""

    state = {}  # run-id -> {"status": ..., "prompt": ..., "transcript": [...]}
    team_ok = True  # flip to False to refuse the team like the real one would

    def log_message(self, *a):
        pass

    def _json(self, code, body):
        raw = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _team_ok(self):
        """resolveTeamID: the header must be the team's id, not its name."""
        AUTH_SEEN.update({k.lower(): v for k, v in self.headers.items()})
        got = self.headers.get("X-Alcove-Team", "")
        if FakeBridge.team_ok and got == TEAM_ID:
            return True
        self._json(403, {"error": f"not a member of team {got}"})
        return False

    def do_GET(self):
        if not self._team_ok():
            return
        if self.path.startswith("/api/v1/sessions?"):
            # handleSessions GET: the status filter matches s.outcome
            # exactly (api.go listSessions), so a status=running query
            # lists every non-terminal session and nothing else.
            from urllib.parse import parse_qs, urlparse
            q = parse_qs(urlparse(self.path).query)
            want = (q.get("status") or [""])[0]
            sessions = []
            for rid, s in FakeBridge.state.items():
                if want and s.get("status") != want:
                    continue
                sessions.append(dict(s, id=rid))
            return self._json(200, {"sessions": sessions,
                                    "count": len(sessions),
                                    "total": len(sessions), "page": 1,
                                    "per_page": 100, "pages": 1})
        path = self.path.split("?")[0]
        if path.startswith("/api/v1/sessions/"):
            parts = path[len("/api/v1/sessions/"):].split("/")
            run_id = parts[0]
            if len(parts) == 2 and parts[1] == "transcript":
                # handleTranscript
                s = FakeBridge.state.get(run_id)
                if not s:
                    return self._json(404, {"error": "session or transcript "
                                                    "not found"})
                return self._json(200, {"session_id": run_id,
                                        "transcript": s["transcript"]})
            # handleGetSession: the detail carries prompt and transcript
            s = FakeBridge.state.get(run_id)
            if not s:
                return self._json(404, {"error": "session not found"})
            return self._json(200, dict(s, id=run_id))
        return self._json(404, {"error": "no such route"})

    def do_POST(self):
        if not self._team_ok():
            return
        length = int(self.headers.get("Content-Length", 0))
        body = json.loads(self.rfile.read(length) or b"{}")
        if self.path == "/api/v1/sessions":
            # handleSessions POST: 201 with the session, uuid id. The
            # auth middleware sets the submitter from the login, so the
            # fake records this account as the starter, like the real
            # Bridge does for the wrapper's Basic-auth token.
            CREATED.update(body)
            run_id = str(uuid.uuid4())
            with lock():
                FakeBridge.state[run_id] = {
                    "id": run_id, "status": "running",
                    "submitter": USER,
                    "prompt": body.get("prompt", ""),
                    "transcript": []}
            return self._json(201, {"id": run_id, "status": "running",
                                    "session_id": run_id})
        return self._json(404, {"error": "no such route"})

    def do_DELETE(self):
        if not self._team_ok():
            return
        # handleSessionByID: no ?action=delete means cancel. The wrapper
        # must never send one; the fake treats any query as a bad request
        # so a smuggling attempt is loud.
        if "?" in self.path:
            return self._json(400, {"error": "query not expected"})
        run_id = self.path[len("/api/v1/sessions/"):]
        s = FakeBridge.state.get(run_id)
        if not s:
            return self._json(404, {"error": "session not found"})
        s["status"] = "cancelled"
        return self._json(200, {"status": "cancelled", "session": run_id})


_LOCK = threading.Lock()


def lock():
    return _LOCK


def make_session(status="completed", prompt="", events=None, run_id=None,
                 submitter=USER):
    return {"id": run_id or "2a1b3c4d-0000-4000-8000-000000000001",
            "status": status, "prompt": prompt, "submitter": submitter,
            "transcript": events if events is not None else []}


GOOD_PROMPT_LEADING = ("oneoff-thread: "
                       + "a" * 63 + "f\noneoff-channel: \noneoff-repos: alcove\n")


class OneoffTest(unittest.TestCase):
    def setUp(self):
        FakeBridge.state.clear()
        FakeBridge.team_ok = True
        CREATED.clear()
        AUTH_SEEN.clear()
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), FakeBridge)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.tmp = tempfile.mkdtemp()
        # The broker-side account: four mounted files, like the deployment
        # mounts the one-off Secret into the sidecar.
        self.secret_dir = os.path.join(self.tmp, "oneoff-secret")
        os.makedirs(self.secret_dir)
        self.write_secret({
            "oneoff-alcove-url": "http://127.0.0.1:%d" % self.server.server_port,
            "oneoff-alcove-user": USER,
            "oneoff-alcove-token": "apat-test-value",
            "oneoff-team-id": TEAM_ID,
        })
        self.env = {
            "ONEOFF_SECRET_DIR": self.secret_dir,
            "ONEOFF_LOCK_FILE": os.path.join(self.tmp, "oneoff.lock"),
        }
        self._old = {k: os.environ.get(k) for k in self.env}
        os.environ.update(self.env)
        self._buf = io.StringIO()
        self._old_stdout = sys.stdout
        sys.stdout = self._buf
        # Commit verification never touches the network in tests: each
        # test that needs one patches this.
        self._old_verify = t.verify_commit
        t.verify_commit = lambda url, sha, tree: ("verified", "patched")

    def tearDown(self):
        t.verify_commit = self._old_verify
        sys.stdout = self._old_stdout
        for k, v in self._old.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        self.server.shutdown()
        self.server.server_close()

    def write_secret(self, values):
        for name, val in values.items():
            with open(os.path.join(self.secret_dir, name), "w") as f:
                f.write(val + "\n")

    def call(self, argv, stdin=""):
        import contextlib
        old = sys.stdin
        sys.stdin = io.StringIO(stdin)
        self._buf.seek(0)
        self._buf.truncate(0)
        self._errbuf = io.StringIO()
        try:
            with contextlib.redirect_stderr(self._errbuf):
                return t.main(argv)
        finally:
            sys.stdin = old

    def out(self):
        return self._buf.getvalue()

    def start(self, extra=None, stdin="check the release", thread=None):
        thread = thread or ("b" * 63 + "e")
        argv = ["start", "investigator", "--thread", thread,
                "--repo", "alcove"] + (extra or [])
        return self.call(argv, stdin=stdin)

    # ---------- start ----------

    def test_start_sends_fixed_prompt_then_task(self):
        chan = str(uuid.uuid4())
        rc = self.start(extra=["--channel", chan, "--repo", "hosted-agents"],
                        stdin="why did the release fail")
        self.assertEqual(rc, 0)
        prompt = CREATED["prompt"]
        lines = prompt.split("\n")
        self.assertEqual(lines[0], "oneoff-thread: " + "b" * 63 + "e")
        self.assertEqual(lines[1], "oneoff-channel: " + chan)
        self.assertEqual(lines[2], "oneoff-repos: alcove, hosted-agents")
        self.assertEqual(prompt.split("\n\n## Task\n\n", 1)[1],
                         "why did the release fail")
        # the fixed prompt sits between the leading lines and the task
        self.assertIn("one-off investigator", prompt)
        self.assertIn("checked-out: <repository>", prompt)
        self.assertEqual(CREATED["agent_definition"], "One-off investigator")

    def test_start_requires_repo(self):
        rc = self.call(["start", "investigator", "--thread", "b" * 64])
        self.assertEqual(rc, 2)
        self.assertEqual(CREATED, {})

    def test_start_refuses_repo_not_of_the_type(self):
        rc = self.start(extra=["--repo", "nope"])
        self.assertEqual(rc, 2)
        self.assertEqual(CREATED, {})

    def test_start_accepts_one_pulp_repository(self):
        rc = self.start(extra=["--repo", "pulp/pulpcore"])
        self.assertEqual(rc, 0)
        lines = CREATED["prompt"].split("\n")
        self.assertEqual(lines[2], "oneoff-repos: alcove, pulp/pulpcore")

    def test_start_refuses_pulp_names_that_reach_past_one_repo(self):
        # letters, digits, dot, underscore, dash, one path segment only:
        # nothing that could change the path or the host is accepted.
        for bad in ["pulp/a/b", "pulp/", "pulp", "pulp/.hidden",
                    "pulp/-dash", "pulp/x..git", "pulp/x.git",
                    "pulp/x y", "pulp/../../etc", "pulp/x?y", "pulp/x\nz"]:
            rc = self.start(extra=["--repo", bad])
            self.assertEqual(rc, 2, bad)
            self.assertEqual(CREATED, {}, bad)

    def test_start_refuses_unknown_type(self):
        rc = self.call(["start", "deployer", "--thread", "b" * 64,
                        "--repo", "alcove"])
        self.assertEqual(rc, 2)

    def test_start_with_no_type_is_a_usage_refusal(self):
        rc = self.call(["start"])
        self.assertEqual(rc, 2)
        self.assertEqual(CREATED, {})

    def test_start_requires_thread(self):
        rc = self.call(["start", "investigator", "--repo", "alcove"])
        self.assertEqual(rc, 2)
        self.assertEqual(CREATED, {})

    def test_start_refuses_malformed_thread(self):
        for bad in ["x?action=delete", "../etc", "short", "B" * 64,
                    "a" * 63, "a" * 64 + "\ninject: yes"]:
            rc = self.start(thread=bad)
            self.assertEqual(rc, 2, bad)
            self.assertEqual(CREATED, {}, bad)

    def test_start_refuses_ids_with_a_trailing_line_break(self):
        # re '$' also matches before a trailing newline, so these used to
        # pass and shifted the wrapper's own prompt lines.
        rc = self.start(thread="b" * 64 + "\n")
        self.assertEqual(rc, 2)
        self.assertEqual(CREATED, {})
        rc = self.start(extra=["--channel", str(uuid.uuid4()) + "\n"])
        self.assertEqual(rc, 2)
        self.assertEqual(CREATED, {})

    def test_run_id_with_a_trailing_line_break_is_refused(self):
        s = make_session()
        FakeBridge.state = {s["id"]: s}
        rc = self.call(["result", s["id"] + "\n"])
        self.assertEqual(rc, 2)
        rc = self.call(["cancel", s["id"] + "\n"])
        self.assertEqual(rc, 2)
        self.assertEqual(FakeBridge.state[s["id"]]["status"], "completed")

    def test_proof_whose_tree_does_not_match_the_commit_fails(self):
        # The commit sha is often in a task or a log; the tree of a real
        # checkout is not. A copied sha pair fails here.
        t.verify_commit = lambda url, sha, tree: (
            "missing", f"tree {tree} does not match")
        s = make_session(status="completed", prompt=GOOD_PROMPT_LEADING
                         + "fixed", events=[
                             result_event("checked-out: alcove "
                                          "0123456789abcdef " + "f" * 40)])
        FakeBridge.state = {s["id"]: s}
        self.call(["result", s["id"]])
        out = json.loads(self.out())
        self.assertEqual(out["status"], "failed")
        self.assertIn("tree", out["exit_reason"])

    def test_start_refuses_malformed_channel(self):
        rc = self.start(extra=["--channel", "cos-rh-oneoffs"])
        self.assertEqual(rc, 2)
        self.assertEqual(CREATED, {})

    def test_start_refuses_task_file_flag(self):
        # A file path would be read in the broker, where secrets are
        # mounted; the task comes on stdin only.
        rc = self.call(["start", "investigator", "--thread", "b" * 64,
                        "--task-file", "/home/agent/token"])
        self.assertEqual(rc, 2)
        self.assertEqual(CREATED, {})
        self.assertIn("--task-file", self.err())

    def err(self):
        return self._errbuf.getvalue()

    def test_start_refuses_empty_task(self):
        rc = self.start(stdin="   ")
        self.assertEqual(rc, 2)
        self.assertEqual(CREATED, {})

    def test_team_header_is_the_team_id_not_the_name(self):
        self.start()
        self.assertEqual(AUTH_SEEN["x-alcove-team"], TEAM_ID)
        # and the fake Bridge, like resolveTeamID, refuses any other team:
        # a right-shaped uuid that is not this team's id
        other = str(uuid.uuid4())
        self.write_secret({"oneoff-team-id": other})
        FakeBridge.team_ok = False  # membership check: only TEAM_ID passes
        rc = self.start()
        self.assertEqual(rc, 2)

    def test_team_id_that_is_a_name_is_refused_before_the_call(self):
        self.write_secret({"oneoff-team-id": "cos-rh-oneoffs"})
        rc = self.start()
        self.assertEqual(rc, 2)
        self.assertEqual(CREATED, {})

    def test_account_file_missing_is_a_refusal_not_a_crash(self):
        # The pod starts before the Secret is filled; a call then refuses.
        os.remove(os.path.join(self.secret_dir, "oneoff-alcove-token"))
        rc = self.start()
        self.assertEqual(rc, 2)
        self.assertIn("not mounted yet", self.err())
        self.assertEqual(CREATED, {})
        # and types still works, so the tool is not dead while unset up
        rc = self.call(["types"])
        self.assertEqual(rc, 0)

    # ---------- the cap ----------

    def test_four_parallel_starts_only_three_land(self):
        with ThreadPoolExecutor(max_workers=4) as ex:
            rcs = list(ex.map(lambda _: self.start(), range(4)))
        self.assertEqual(sorted(rcs), [0, 0, 0, 2])
        self.assertEqual(len(FakeBridge.state), 3)

    def test_other_members_running_runs_do_not_count(self):
        # The team is shared: three running sessions another member and a
        # schedule started leave all three slots free.
        FakeBridge.state = {
            "a": make_session(status="running", run_id="a",
                              submitter="bmbouter"),
            "b": make_session(status="running", run_id="b",
                              submitter="scheduler"),
            "c": make_session(status="running", run_id="c", submitter=None),
        }
        rc = self.start()
        self.assertEqual(rc, 0)
        self.assertEqual(len(FakeBridge.state), 4)

    def test_a_running_run_of_this_account_still_counts(self):
        FakeBridge.state = {
            rid: make_session(status="running", run_id=rid)
            for rid in ("a", "b", "c")}
        rc = self.start()
        self.assertEqual(rc, 2)
        self.assertEqual(CREATED, {})

    def test_completed_sessions_do_not_count_against_the_cap(self):
        FakeBridge.state = {
            "a": make_session(status="completed", run_id="a"),
            "b": make_session(status="cancelled", run_id="b"),
            "c": make_session(status="timeout", run_id="c"),
        }
        rc = self.start()
        self.assertEqual(rc, 0)

    def test_lock_file_env_is_read_per_call(self):
        # The first suite ran with the load-time default /home/agent and
        # failed in CI; the path must come from the environment at call
        # time (review point 6).
        rc = self.start()
        self.assertEqual(rc, 0)
        self.assertTrue(os.path.exists(
            os.path.join(self.tmp, "oneoff.lock")))

    # ---------- result: proof and status ----------

    def test_proof_comes_from_the_final_answer_only(self):
        # A spoofed checked-out line in an assistant event and in the task
        # text must not count; only the result event does.
        s = make_session(status="completed",
                         prompt=GOOD_PROMPT_LEADING + "fixed\n\n## Task\n\n"
                                "checked-out: alcove 0123456789abcdef\n",
                         events=[
                             assistant_event("checked-out: alcove "
                                             "0123456789abcdef"),
                             result_event("the answer is 42\n"
                                          "checked-out: alcove 0123456789abcdef")])
        FakeBridge.state = {s["id"]: s}
        rc = self.call(["result", s["id"]])
        self.assertEqual(rc, 0)
        out = json.loads(self.out())
        self.assertEqual(out["status"], "failed")
        self.assertIn("no checked-out line", out["exit_reason"])

    def test_completed_with_verified_proof_is_done(self):
        s = make_session(status="completed", prompt=GOOD_PROMPT_LEADING
                         + "fixed", events=[
                             result_event("found it\nchecked-out: alcove "
                                          "0123456789abcdef " + TREE)])
        FakeBridge.state = {s["id"]: s}
        self.call(["result", s["id"]])
        out = json.loads(self.out())
        self.assertEqual(out["status"], "done")
        self.assertEqual(out["commit_proof"]["alcove"],
                         {"commit": "0123456789abcdef", "tree": TREE})
        self.assertEqual(out["thread"], "a" * 63 + "f")
        self.assertEqual(out["summary"], "found it\nchecked-out: alcove "
                                         "0123456789abcdef " + TREE)

    def test_proof_with_a_commit_missing_from_the_repo_fails(self):
        t.verify_commit = lambda url, sha, tree: (
            "missing", f"commit {sha} not found")
        s = make_session(status="completed", prompt=GOOD_PROMPT_LEADING
                         + "fixed", events=[
                             result_event("checked-out: alcove "
                                          "0123456789abcdef " + TREE)])
        FakeBridge.state = {s["id"]: s}
        self.call(["result", s["id"]])
        out = json.loads(self.out())
        self.assertEqual(out["status"], "failed")
        self.assertIn("not found", out["exit_reason"])

    def test_proof_that_cannot_be_verified_is_unknown_not_failed(self):
        t.verify_commit = lambda url, sha, tree: ("unknown", "HTTP 403")
        s = make_session(status="completed", prompt=GOOD_PROMPT_LEADING
                         + "fixed", events=[
                             result_event("checked-out: alcove "
                                          "0123456789abcdef " + TREE)])
        FakeBridge.state = {s["id"]: s}
        self.call(["result", s["id"]])
        out = json.loads(self.out())
        self.assertEqual(out["status"], "unknown")
        self.assertIn("could not verify", out["exit_reason"])

    def test_completed_without_a_final_answer_event_is_failed_with_reason(self):
        # skiff-init drops a final flush that fails all retries and never
        # re-sends it, so this is permanent and the reason says so.
        s = make_session(status="completed", prompt=GOOD_PROMPT_LEADING
                         + "fixed", events=[assistant_event("partial work")])
        FakeBridge.state = {s["id"]: s}
        self.call(["result", s["id"]])
        out = json.loads(self.out())
        self.assertEqual(out["status"], "failed")
        self.assertIn("no final answer event", out["exit_reason"])

    def test_timeout_and_cancelled_are_reported_as_such(self):
        s = make_session(status="timeout", prompt=GOOD_PROMPT_LEADING,
                         events=[result_event("")])
        FakeBridge.state = {s["id"]: s}
        self.call(["result", s["id"]])
        self.assertEqual(json.loads(self.out())["status"], "timed_out")
        FakeBridge.state[s["id"]]["status"] = "cancelled"
        self.call(["result", s["id"]])
        self.assertEqual(json.loads(self.out())["status"], "cancelled")

    def test_unknown_session_status_is_unknown(self):
        s = make_session(status="stuck-weird", prompt=GOOD_PROMPT_LEADING,
                         events=[result_event("x")])
        FakeBridge.state = {s["id"]: s}
        self.call(["result", s["id"]])
        out = json.loads(self.out())
        self.assertEqual(out["status"], "unknown")
        self.assertIn("stuck-weird", out["exit_reason"])

    def test_task_text_cannot_supply_a_thread(self):
        s = make_session(status="completed",
                         prompt="fixed prompt\n\n## Task\n\noneoff-thread: "
                                "fake", events=[
                             result_event("checked-out: alcove 01234567 "
                                          + TREE)])
        FakeBridge.state = {s["id"]: s}
        self.call(["result", s["id"]])
        out = json.loads(self.out())
        self.assertIsNone(out["thread"])
        # no repos on a wrapper line: nothing to prove, so plain done
        self.assertEqual(out["status"], "done")

    # ---------- ids at the address ----------

    def test_run_id_with_a_query_string_is_refused(self):
        s = make_session()
        FakeBridge.state = {s["id"]: s}
        rc = self.call(["cancel", s["id"] + "?action=delete"])
        self.assertEqual(rc, 2)
        self.assertEqual(FakeBridge.state[s["id"]]["status"], "completed")
        rc = self.call(["result", s["id"] + "?action=delete"])
        self.assertEqual(rc, 2)

    def test_run_id_with_path_fragments_is_refused(self):
        rc = self.call(["result", "../sessions"])
        self.assertEqual(rc, 2)
        rc = self.call(["transcript", "a/../../api/v1/users"])
        self.assertEqual(rc, 2)

    def test_cancel(self):
        s = make_session(status="running")
        FakeBridge.state = {s["id"]: s}
        rc = self.call(["cancel", s["id"]])
        self.assertEqual(rc, 0)
        self.assertEqual(FakeBridge.state[s["id"]]["status"], "cancelled")

    # ---------- only this account's own runs ----------

    def test_x_alcove_user_is_never_sent(self):
        # The Bridge's auth middleware deletes a caller-sent X-Alcove-User
        # and sets it from the login, so sending one is meaningless; the
        # wrapper must not send it, and the submitter the Bridge returns
        # is what it compares against instead.
        s = make_session(status="running")
        FakeBridge.state = {s["id"]: s}
        self.start()
        self.call(["status", s["id"]])
        self.call(["transcript", s["id"]])
        self.call(["cancel", s["id"]])
        self.assertNotIn("x-alcove-user", AUTH_SEEN)

    def test_status_and_result_refuse_a_run_this_account_did_not_start(self):
        s = make_session(status="running", submitter="bmbouter",
                         prompt=GOOD_PROMPT_LEADING + "fixed",
                         events=[result_event("x")])
        FakeBridge.state = {s["id"]: s}
        self.assertEqual(self.call(["status", s["id"]]), 2)
        self.assertIn("bmbouter", self.err())
        self.assertEqual(self.call(["result", s["id"]]), 2)

    def test_transcript_refuses_a_run_this_account_did_not_start(self):
        s = make_session(status="running", submitter="scheduler")
        FakeBridge.state = {s["id"]: s}
        self.assertEqual(self.call(["transcript", s["id"]]), 2)
        self.assertIn("scheduler", self.err())

    def test_cancel_refuses_a_run_this_account_did_not_start(self):
        # A scheduled run in the same team: readable and cancellable
        # through the raw Bridge API by any team member, but never
        # through this wrapper.
        s = make_session(status="running", submitter="scheduler")
        FakeBridge.state = {s["id"]: s}
        rc = self.call(["cancel", s["id"]])
        self.assertEqual(rc, 2)
        self.assertIn("scheduler", self.err())
        # the DELETE is never sent: the run is still running
        self.assertEqual(FakeBridge.state[s["id"]]["status"], "running")

    def test_a_run_without_a_submitter_is_refused(self):
        s = make_session(status="running", submitter=None)
        FakeBridge.state = {s["id"]: s}
        self.assertEqual(self.call(["status", s["id"]]), 2)
        self.assertIn("no submitter", self.err())
        self.assertEqual(self.call(["result", s["id"]]), 2)
        self.assertEqual(self.call(["transcript", s["id"]]), 2)
        self.assertEqual(self.call(["cancel", s["id"]]), 2)
        self.assertEqual(FakeBridge.state[s["id"]]["status"], "running")

    def test_pulp_repository_proof_verifies_against_its_own_url(self):
        seen = []
        t.verify_commit = lambda url, sha, tree: (seen.append(url)
                                                  or ("verified", ""))
        s = make_session(status="completed",
                         prompt="oneoff-thread: " + "a" * 63 + "f\n"
                                "oneoff-channel: \noneoff-repos: pulp/pulpcore\n",
                         events=[result_event("found it\nchecked-out: "
                                              "pulp/pulpcore 0123456789abcdef "
                                              + TREE)])
        FakeBridge.state = {s["id"]: s}
        rc = self.call(["result", s["id"]])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(self.out())["status"], "done")
        self.assertEqual(seen, ["https://github.com/pulp/pulpcore"])

    def test_missing_run_is_a_refusal_not_a_crash(self):
        rc = self.call(["result", str(uuid.uuid4())])
        self.assertEqual(rc, 2)

    # ---------- misc ----------

    def test_types_lists_the_two(self):
        self.call(["types"])
        self.assertEqual(json.loads(self.out())["types"],
                         ["investigator", "reviewer"])

    def test_unreachable_bridge_is_a_refusal(self):
        self.write_secret({"oneoff-alcove-url": "http://127.0.0.1:9"})
        rc = self.start()
        self.assertEqual(rc, 2)
        self.assertEqual(CREATED, {})
        rc = self.call(["types"])  # types needs no Bridge
        self.assertEqual(rc, 0)


if __name__ == "__main__":
    unittest.main()
