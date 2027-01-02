"""Tests for merge-bot-rh. Run: python3 -m unittest discover -s .buzz/images/merge-bot-rh/tests

Signed test events are made here with throwaway keys (BIP340 signing below), never with a real key; the verifier is
also checked against the official BIP340 test vectors (fixtures/bip340-test-vectors.csv, from bitcoin/bips).
The GitHub layer is tested against recorded response shapes in fixtures/, with urllib stubbed out."""
import csv
import hashlib
import io
import json
import os
import sys
import unittest
import urllib.error
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import merge_bot_rh as m  # noqa: E402

REPO_ROOT = os.path.abspath(os.path.join(HERE, "..", "..", "..", ".."))
CH = "ab32a1ee-7b21-4187-a556-de579d1c6a7a"
SHA = "a" * 40


def repo_file(path):
    with open(os.path.join(REPO_ROOT, path)) as f:
        return f.read()


def pub(sk):
    return m._mul(m._G, sk)[0].to_bytes(32, "big").hex()


def sign(ev, sk):
    """BIP340 sign, for tests only."""
    ev = dict(ev)
    ev["id"] = m.event_id(ev)
    msg = bytes.fromhex(ev["id"])
    p = m._mul(m._G, sk)
    d = sk if p[1] % 2 == 0 else m._N - sk
    px = p[0].to_bytes(32, "big")
    aux = hashlib.sha256(b"test" + msg).digest()
    t = (d ^ int.from_bytes(m._tagged("BIP0340/aux", aux), "big")).to_bytes(32, "big")
    k0 = int.from_bytes(m._tagged("BIP0340/nonce", t + px + msg), "big") % m._N
    r = m._mul(m._G, k0)
    k = k0 if r[1] % 2 == 0 else m._N - k0
    rx = r[0].to_bytes(32, "big")
    e = int.from_bytes(m._tagged("BIP0340/challenge", rx + px + msg), "big") % m._N
    ev["sig"] = (rx + ((k + e * d) % m._N).to_bytes(32, "big")).hex()
    return ev


KEYS = {"brian": 11, "dkliban": 12, "ddebrito": 13, "brians-claude": 14, "cos-rh": 15, "stranger": 16}
PK = {r: pub(k) for r, k in KEYS.items()}

# The real org chart's shape with throwaway keys, and the real roster's login roles.
ORG = m.with_login_roles(m.load_org(f"""
roles:
  brian: {{pubkey: {PK['brian']}, github: [bmbouter]}}
  dkliban: {{pubkey: {PK['dkliban']}, github: [dkliban]}}
  ddebrito: {{pubkey: {PK['ddebrito']}, github: [decko]}}
  brians-claude: {{pubkey: {PK['brians-claude']}, reports_to: [brian, dkliban, ddebrito]}}
  cos-rh: {{pubkey: {PK['cos-rh']}, github: [hosted-pulp-bot], reports_to: [brian, brians-claude]}}
  pulpbot: {{reports_to: cos-rh}}
"""), m.yaml.safe_load(repo_file(".buzz/config/merge-bot/roster.yaml"))["login_roles"])
TYPES = m.load_types(repo_file(".buzz/config/merge-bot/change-types.yaml"))


def review(role, number=7, sha=SHA, channel=CH, at=1_700_000_000, kind=9):
    return sign({"pubkey": PK[role], "created_at": at, "kind": kind, "tags": [["h", channel]],
                 "content": f"review: pulp/hosted-agents#{number} {sha} approve"}, KEYS[role])


def pr(author="hosted-pulp-bot", **kw):
    return {"number": 7, "author": author, "head": SHA, "draft": False, "base": "main", **kw}


def files(*paths):
    return [{"path": p, "mode": "100644", "old_mode": "100644", "status": "modified"} for p in paths]


def decide(p, fs, events, now=1_700_000_100):
    reviews = m.counted_reviews(events, "pulp/hosted-agents", p["number"], p["head"], ORG, [CH], now=now)
    return m.decide(p, fs, TYPES, ORG, reviews)


def merges(p, fs, *roles):
    return decide(p, fs, [review(r) for r in roles])["merge"]


class Signatures(unittest.TestCase):
    def test_official_bip340_vectors(self):
        rows = list(csv.DictReader(io.StringIO(repo_file(".buzz/images/merge-bot-rh/tests/fixtures/bip340-test-vectors.csv"))))
        checked = 0
        for r in rows:
            msg = bytes.fromhex(r["message"])
            if len(msg) != 32:
                continue  # Nostr ids are always 32 bytes; the verifier refuses any other length
            try:
                pk, sig = bytes.fromhex(r["public key"]), bytes.fromhex(r["signature"])
            except ValueError:
                continue
            self.assertEqual(m.schnorr_verify(msg, pk, sig), r["verification result"] == "TRUE", r["index"])
            checked += 1
        self.assertGreaterEqual(checked, 14)

    def test_a_signed_review_verifies_and_a_changed_one_does_not(self):
        ev = review("brian")
        self.assertTrue(m.verify_event(ev))
        self.assertFalse(m.verify_event(dict(ev, content=ev["content"].replace("#7", "#8"))))


class Reviews(unittest.TestCase):
    def test_only_matching_verified_lines_in_the_channel_count(self):
        evs = [review("brian"), review("dkliban", sha="b" * 40), review("ddebrito", channel="other"),
               review("stranger"), review("brians-claude", kind=1), review("cos-rh", at=1_800_000_000)]
        got = m.counted_reviews(evs, "pulp/hosted-agents", 7, SHA, ORG, [CH], now=1_700_000_100)
        self.assertEqual([r["role"] for r in got], ["brian"])

    def test_one_count_per_key(self):
        got = m.counted_reviews([review("brian"), review("brian", at=1_700_000_001)], "pulp/hosted-agents", 7, SHA,
                                ORG, [CH], now=1_700_000_100)
        self.assertEqual(len(got), 1)


class ReviewEventsPaging(unittest.TestCase):
    """review_events pages with --before: the relay caps one call at 200
    messages, so a review line buried under a busy day was never read."""

    NOW = 1_700_000_000

    def fake_run(self, events):
        calls = []

        def run(cmd, **kw):
            calls.append(cmd)
            before = int(cmd[cmd.index("--before") + 1]) if "--before" in cmd else None
            limit = int(cmd[cmd.index("--limit") + 1])
            page = [e for e in events if before is None or e["created_at"] < before][:limit]
            return mock.Mock(returncode=0, stdout=json.dumps(page))

        return run, calls

    def test_a_review_line_past_the_first_page_is_read(self):
        events = [{"id": f"{i:064x}", "created_at": self.NOW - i} for i in range(600)]
        events.append({"id": "f" * 64, "created_at": self.NOW - 7 * 86400})
        run, calls = self.fake_run(events)
        with mock.patch.object(m.subprocess, "run", run):
            got = m.review_events([CH], now=self.NOW)
        self.assertGreaterEqual(len(calls), 3)  # it paged, not one call
        self.assertEqual(len(got), 601)

    def test_it_stops_once_the_lookback_is_covered(self):
        events = [{"id": f"{i:064x}", "created_at": self.NOW - i} for i in range(50)]
        events.append({"id": "f" * 64, "created_at": self.NOW - 7 * 86400})
        run, calls = self.fake_run(events)
        with mock.patch.object(m.subprocess, "run", run):
            m.review_events([CH], now=self.NOW)
        self.assertEqual(len(calls), 1)  # one page covered the whole window

    def test_a_failing_page_raises(self):
        run, _ = self.fake_run([])
        with mock.patch.object(m.subprocess, "run", mock.Mock(returncode=1, stderr="x")):
            with self.assertRaises(RuntimeError):
                m.review_events([CH], now=self.NOW)

    def test_history_short_of_the_lookback_is_logged_not_hidden(self):
        m._tally.clear()
        events = [{"id": f"{i:064x}", "created_at": self.NOW - i} for i in range(50)]
        run, _ = self.fake_run(events)  # nothing a week old: the pages run out
        with mock.patch.object(m.subprocess, "run", run), mock.patch.object(m, "log") as lg:
            m.review_events([CH], now=self.NOW)
        self.assertTrue(any("without reaching" in " ".join(map(str, a)) for a in lg.call_args_list))


class LoginRoles(unittest.TestCase):
    def test_the_shared_login_is_cos_rh_and_bmbouter_is_brians_claude(self):
        self.assertEqual(ORG["logins"]["hosted-pulp-bot"], "cos-rh")
        self.assertEqual(ORG["logins"]["bmbouter"], "brians-claude")


class Decide(unittest.TestCase):
    def test_routine_types_auto_merge_from_the_shared_login_but_wait_for_checks(self):
        # Routine changes (staff a9878ceb): a definition, docs, staff or image change from the shared login
        # needs no review line; the head sha's check runs are the gate (checked in AutoMerge below).
        for path in (".buzz/agents/pulpbot/charter.md", ".buzz/README.md", ".buzz/staff/promises.md",
                     ".buzz/images/buzz-agent-pulpbot/Containerfile"):
            d = decide(pr(), files(path), [])
            self.assertTrue(d["merge"], path)
            self.assertEqual(d["checks"], "required", path)
            self.assertEqual(d["reviews"], [], path)

    def test_trust_and_enforcement_still_need_a_reviewer_even_from_the_shared_login(self):
        charter = files(".buzz/agents/pulpbot/agent.yaml")
        self.assertFalse(merges(pr(), charter))
        self.assertFalse(merges(pr(), charter, "cos-rh"))  # cos-rh's own line cannot approve its shared login
        self.assertTrue(merges(pr(), charter, "brians-claude"))  # an approver since staff 89074cb7 (2026-12-18)
        self.assertTrue(merges(pr(), charter, "dkliban"))
        for path in ("deploy/buzz-agents/pulpbot-deployment.yaml", ".buzz/config/freshness.yaml",
                     ".github/workflows/build-buzz-agent-pulpbot.yml"):
            self.assertFalse(merges(pr(), files(path)), path)  # deploy and enforcement have no auto roles

    def test_brians_claudes_edits_need_a_person_line_even_for_definitions(self):
        charter = files(".buzz/agents/pulpbot/charter.md")
        self.assertFalse(merges(pr(author="bmbouter"), charter))  # brians-claude left author_alone (541a7c50)
        self.assertTrue(merges(pr(author="bmbouter"), charter, "brian"))
        trust = files(".buzz/agents/pulpbot/agent.yaml")
        self.assertFalse(merges(pr(author="bmbouter"), trust, "brians-claude"))  # a line never approves its own role
        self.assertFalse(merges(pr(author="bmbouter"), trust, "cos-rh"))  # not an approver
        for person in ("brian", "dkliban", "ddebrito"):
            self.assertTrue(merges(pr(author="bmbouter"), trust, person), person)

    def test_brians_claudes_line_approves_cos_rh_prs_but_never_its_own(self):
        # Brian's decision, 2026-12-18, staff 89074cb7: brians-claude reviews enforcement, trust, deploy and the
        # rest, so its line merges cos-rh's pull requests; a bmbouter pull request is its own role's and still needs
        # a line from Brian, Dennis or Decko.
        for path in (".buzz/config/merge-bot/change-types.yaml", ".buzz/agents/pulpbot/agent.yaml",
                     "deploy/buzz-agents/pulpbot-deployment.yaml"):
            self.assertTrue(merges(pr(), files(path), "brians-claude"), path)
        fs = files(".buzz/agents/pulpbot/charter.md")
        self.assertFalse(merges(pr(author="bmbouter"), fs, "brians-claude"))
        d = decide(pr(author="bmbouter"), fs, [review("brians-claude")])
        self.assertIn("needs a review line from", d["why"][0])
        for person in ("brian", "dkliban", "ddebrito"):
            self.assertTrue(merges(pr(author="bmbouter"), fs, person), person)

    def test_a_stranger_needs_a_line(self):
        d = decide(pr(author="someone"), files(".buzz/agents/pulpbot/charter.md"), [])
        self.assertFalse(d["merge"])
        self.assertIn("needs a review line", d["why"][0])

    def test_only_cos_rh_authors_enforcement_and_only_people_approve_it(self):
        for path in ("tools/check_agent_revisions.py",
                     ".buzz/config/org-chart.yaml", ".buzz/config/merge-bot/change-types.yaml",
                     ".buzz/images/merge-bot-rh/merge_bot_rh.py", ".github/workflows/build-buzz-merge-bot-rh.yml",
                     ".github/workflows/test-buzz-merge-bot-rh.yml",
                     "deploy/buzz-agents/merge-bot-rh-deployment.yaml", ".buzz/agents/auditor-rh/charter.md",
                     ".buzz/images/buzz-agent-auditor-rh/Containerfile", "deploy/buzz-agents/auditor-rh-deployment.yaml"):
            self.assertEqual(m.type_of(path, TYPES)["name"], "enforcement", path)
        fs = files(".buzz/config/org-chart.yaml")
        self.assertTrue(merges(pr(), fs, "brian"))  # the shared login counts as cos-rh, which authors enforcement
        self.assertFalse(merges(pr(author="decko"), fs, "brian"))  # a person's own login does not author it
        self.assertFalse(merges(pr(author="someone"), fs, "brian"))
        self.assertFalse(merges(pr(author="bmbouter"), fs, "brians-claude"))
        self.assertFalse(merges(pr(author="bmbouter"), fs, "ddebrito"))  # brians-claude no longer authors it
        d = decide(pr(author="bmbouter"), fs, [review("brian")])
        self.assertIn("only cos-rh may author", d["why"][0])

    def test_the_revision_checker_script_is_enforcement(self):
        # staff a19b9d51, event 6bd53d15 (Brian's Claude, 2026-12-25): the script the
        # check-agent-revisions.yml workflow runs sits outside tools/agents/, so it
        # matched no type and the bot would have skipped a pull request changing it.
        fs = files("tools/check_agent_revisions.py")
        self.assertEqual(m.type_of("tools/check_agent_revisions.py", TYPES)["name"], "enforcement")
        self.assertFalse(merges(pr(), fs))
        self.assertTrue(merges(pr(), fs, "brian"))

    def test_every_type_must_be_satisfied(self):
        fs = files(".buzz/agents/pulpbot/charter.md", ".buzz/images/buzz-agent-pulpbot/Containerfile")
        self.assertFalse(merges(pr(author="bmbouter"), fs))
        self.assertTrue(merges(pr(author="bmbouter"), fs, "brian"))

    def test_forbidden_shapes(self):
        sym = [{"path": ".buzz/agents/x/charter.md", "mode": "120000", "old_mode": "100644", "status": "modified"}]
        self.assertFalse(decide(pr(author="bmbouter"), sym, [review("brian")])["merge"])
        gone = [{"path": ".buzz/config/merge-bot/roster.yaml", "mode": "000000", "old_mode": "100644", "status": "removed"}]
        self.assertFalse(decide(pr(author="bmbouter"), gone, [review("brian")])["merge"])

    def test_other_bases_are_left(self):
        self.assertFalse(decide(pr(base="stable"), files(".buzz/agents/x/charter.md"), [])["merge"])

    def test_buzz_paths(self):
        for p in (".buzz/x", "deploy/buzz-agents/a.yaml", "deploy/buzz-agents.yaml", ".github/workflows/build-buzz-x.yml",
                  ".github/workflows/test-buzz-merge-bot-rh.yml", ".github/workflows/test-broker-stubs.yml",
                  ".github/workflows/validate-experiments-state.yml", "tools/experiments/validate_state.py",
                  "tools/agents/check-session-secrets.py"):
            self.assertTrue(m.on_buzz_path(p), p)
        for p in ("pulp_service/app/models.py", ".github/workflows/ci.yml", ".gitignore", "deploy/clowdapp.yaml"):
            self.assertFalse(m.on_buzz_path(p), p)

    def test_unknown_keys_in_change_types_are_an_error(self):
        # An image older than a config that grew a key must refuse the whole config, not ignore the key
        # (Brian's Claude, staff d95a62cc, 2026-12-24). The live config must keep loading, and each kind of
        # unknown key must raise.
        m.load_types(repo_file(".buzz/config/merge-bot/change-types.yaml"))
        good = "types:\n- name: t\n  paths: [.buzz/**]\n  review: {roles: [brian], count: 2, one_of: [cos-rh]}\n"
        m.load_types(good)
        for bad in ["new_top_level: [x]\n" + good,
                    good.replace("paths:", "extra: y\n  paths:"),
                    good.replace("roles: [brian],", "roles: [brian], extra: y,"),
                    good.replace("review: {roles: [brian], count: 2, one_of: [cos-rh]}", "review: [not a mapping]")]:
            with self.assertRaises(ValueError):
                m.load_types(bad)

    def test_every_change_type_path_is_a_buzz_path(self):
        # The bot's scope and its config's must agree (staff 9446c9af, 2026-12-18): a path change-types.yaml types
        # that BUZZ_PATHS misses makes the bot skip those pull requests silently. Every pattern, read as a path,
        # must be on a Buzz path; grow the two lists together.
        for t in TYPES:
            for pattern in t["paths"]:
                self.assertTrue(m.on_buzz_path(pattern), (t["name"], pattern))

    def test_every_merge_carries_the_trailer_and_its_review_ids(self):
        d = decide(pr(author="bmbouter"), files(".buzz/agents/pulpbot/agent.yaml"), [review("dkliban")])
        msg = m.merge_message(pr(author="bmbouter"), d)
        self.assertIn("\nMerged-by: merge-bot-rh\n", msg)
        self.assertIn(f"Review-events: {d['reviews'][0]['id']}", msg)
        alone = m.merge_message(pr(), {"types": ["definition"], "reviews": []})
        self.assertTrue(alone.endswith("Merged-by: merge-bot-rh\nReview-events: none"))


class AutoMerge(unittest.TestCase):
    """Every merge waits for the head sha's check runs: pending waits silently for the next pass, a failure says
    so once, and only a pass reaches the merge (staff a9878ceb for auto types, staff f7e854e9 for every type, after
    PR 177 merged while its own test job was still running)."""

    def setUp(self):
        self.calls, self.comments = [], []
        for x in [mock.patch.object(m, "api_paths", return_value=[".buzz/agents/pulpbot/charter.md"]),
                  mock.patch.object(m, "changed_files",
                                    return_value=files(".buzz/agents/pulpbot/charter.md")),
                  mock.patch.object(m, "comment_once",
                                    side_effect=lambda n, h, t: self.comments.append((n, h, t))),
                  mock.patch.object(m, "merge", side_effect=lambda p, d: self.calls.append(("merge", p["number"])))]:
            x.start()
            self.addCleanup(x.stop)

    def run_with(self, runs, fs=".buzz/agents/pulpbot/charter.md", events=(), total_count=None):
        if isinstance(fs, str):
            fs = files(fs)
        m.changed_files.return_value = fs
        # A reviewed pull request checks its commits for the author's own role (a line never approves its own commits);
        # these tests never mix the two, so the author is the only committer.
        with mock.patch.object(m, "commit_roles", return_value=set()):
            def github(method, path, body=None):
                self.calls.append((method, path))
                if path.startswith(f"/repos/{m.REPO}/commits/{SHA}/check-runs"):
                    got = {"check_runs": runs}
                    if total_count is not None:
                        got["total_count"] = total_count
                    return got
                raise AssertionError(f"unexpected call {method} {path}")
            with mock.patch.object(m, "github", side_effect=github):
                m.decide_one(pr(), ORG, [CH], TYPES, list(events), True, None)

    def test_pending_waits_silently_for_the_next_pass(self):
        self.run_with([{"name": "test-buzz-merge-bot-rh", "status": "in_progress", "conclusion": None}])
        self.assertEqual(self.comments, [])
        self.assertFalse(any(c[0] == "merge" for c in self.calls))

    def test_a_failure_comments_once_and_does_not_merge(self):
        self.run_with([{"name": "test-buzz-merge-bot-rh", "status": "completed", "conclusion": "failure"}])
        self.assertEqual(len(self.comments), 1)
        self.assertIn("failing checks", self.comments[0][2])
        self.assertFalse(any(c[0] == "merge" for c in self.calls))

    def test_a_pass_merges(self):
        self.run_with([{"name": "test-buzz-merge-bot-rh", "status": "completed", "conclusion": "success"}])
        self.assertEqual(self.comments, [])
        self.assertEqual(self.calls[-1][0], "merge")

    def test_a_reviewed_change_with_a_pending_check_does_not_merge(self):
        # A promoter change (deploy path, needs review lines) with its test job still running stays open, even with
        # the line there (staff f7e854e9: PR 177 merged mid-test before this rule).
        self.run_with([{"name": "test", "status": "in_progress", "conclusion": None}],
                      fs="deploy/buzz-agents/pulpbot-deployment.yaml", events=[review("brian")])
        self.assertEqual(self.comments, [])
        self.assertFalse(any(c[0] == "merge" for c in self.calls))

    def test_a_reviewed_change_with_a_failed_check_does_not_merge_and_says_so(self):
        self.run_with([{"name": "test", "status": "completed", "conclusion": "failure"}],
                      fs="deploy/buzz-agents/pulpbot-deployment.yaml", events=[review("brian")])
        self.assertEqual(len(self.comments), 1)
        self.assertIn("failing checks", self.comments[0][2])
        self.assertFalse(any(c[0] == "merge" for c in self.calls))

    def test_a_reviewed_change_merges_once_all_checks_pass(self):
        self.run_with([{"name": "test", "status": "completed", "conclusion": "success"}],
                      fs="deploy/buzz-agents/pulpbot-deployment.yaml", events=[review("brian")])
        self.assertEqual(self.comments, [])
        self.assertTrue(any(c[0] == "merge" for c in self.calls))
        self.assertEqual(self.calls[-1][0], "merge")

    def test_no_check_runs_at_all_is_a_pass(self):
        self.run_with([])
        self.assertEqual(self.calls[-1][0], "merge")

    def test_skipped_and_neutral_count_as_passes(self):
        self.run_with([{"name": "a", "status": "completed", "conclusion": "skipped"},
                       {"name": "b", "status": "completed", "conclusion": "neutral"},
                       {"name": "c", "status": "completed", "conclusion": "success"}])
        self.assertEqual(self.calls[-1][0], "merge")

    def test_a_completed_run_without_a_conclusion_is_pending_not_a_pass(self):
        self.run_with([{"name": "a", "status": "completed", "conclusion": None}])
        self.assertFalse(any(c[0] == "merge" for c in self.calls))

    def test_more_check_runs_than_the_page_returns_is_pending(self):
        # One page of 100 is read; a head sha with more check runs than that is waited for, so an unread run can
        # never hide a pending or failing check behind the passing ones that were read.
        self.run_with([{"name": "test", "status": "completed", "conclusion": "success"}], total_count=101)
        self.assertEqual(self.comments, [])
        self.assertFalse(any(c[0] == "merge" for c in self.calls))

    def test_no_auto_list_holds_brians_claude_or_a_stranger(self):
        for t in TYPES:
            self.assertNotIn("brians-claude", t["auto"], t["name"])  # its pull requests keep needing a line (541a7c50)


class MixedPullRequests(unittest.TestCase):
    """A pull request that mixes Buzz and non-Buzz paths is left alone like a foreign one, but never silently
    (staff 9446c9af, 2026-12-18): one comment names the off-Buzz files, so the author knows why the bot ignores it."""

    def setUp(self):
        self.comments = []
        for x in [mock.patch.object(m, "comment_once",
                                    side_effect=lambda n, h, t: self.comments.append((n, h, t))),
                  mock.patch.object(m, "changed_files", return_value=files(".buzz/a.md"))]:
            x.start()
            self.addCleanup(x.stop)

    def run_one(self, api_paths, act=True, only=None):
        with mock.patch.object(m, "api_paths", return_value=api_paths):
            return m.decide_one(pr(), ORG, [CH], TYPES, [], act, only)

    def test_a_mixed_pull_request_gets_one_comment_and_no_merge(self):
        self.run_one([".buzz/a.md", ".gitignore"])
        self.assertEqual(len(self.comments), 1)
        n, head, text = self.comments[0]
        self.assertEqual((n, head), (pr()["number"], SHA))
        self.assertIn("mixes Buzz and non-Buzz paths", text)
        self.assertIn(".gitignore", text)

    def test_a_foreign_pull_request_stays_silent(self):
        self.run_one(["docs/x.md", ".gitignore"])
        self.assertEqual(self.comments, [])

    def test_check_mode_comments_nothing(self):
        self.run_one([".buzz/a.md", ".gitignore"], act=False, only=7)
        self.assertEqual(self.comments, [])

    def test_the_git_read_agrees_with_the_api_read(self):
        # api_paths says all Buzz, the git read says mixed (a rename's old name, say): same one comment, no merge.
        with mock.patch.object(m, "api_paths", return_value=[".buzz/new.md"]), \
             mock.patch.object(m, "changed_files",
                               return_value=[{"path": ".buzz/new.md", "old_path": "old.md", "mode": "100644",
                                              "old_mode": "100644", "status": "renamed"}]):
            m.decide_one(pr(), ORG, [CH], TYPES, [], True, None)
        self.assertEqual(len(self.comments), 1)
        self.assertIn("old.md", self.comments[0][2])


class CommitConflict(unittest.TestCase):
    """A review line from a role that authored or committed inside the pull request is refused, whatever login
    opened it (Brian's yes, 2026-12-24, staff d95a62cc): the author check alone only sees who opened the pull
    request, and agent commits carry no GitHub login at all."""

    def setUp(self):
        self.comments = []
        for x in [mock.patch.object(m, "api_paths", return_value=[".buzz/images/alcove-promoter/promote.go"]),
                  mock.patch.object(m, "changed_files",
                                    return_value=files(".buzz/images/alcove-promoter/promote.go")),
                  mock.patch.object(m, "comment_once",
                                    side_effect=lambda n, h, t: self.comments.append((n, h, t))),
                  mock.patch.object(m, "merge", side_effect=lambda p, d: self.comments.append(("merge", p["number"])))]:
            x.start()
            self.addCleanup(x.stop)

    def run_with_commits(self, commits, events, author="alcove-bot"):
        def github(method, path, body=None):
            if path.startswith(f"/repos/{m.REPO}/commits/{SHA}/check-runs"):
                return {"check_runs": [{"name": "test", "status": "completed", "conclusion": "success"}]}
            raise AssertionError(f"unexpected call {method} {path}")
        with mock.patch.object(m, "github", side_effect=github), \
             mock.patch.object(m, "github_pages", return_value=commits):
            return m.decide_one(pr(author=author), ORG, [CH], TYPES, events, True, None)

    @staticmethod
    def commit(login=None, author_email=None, committer_email=None):
        c = {"author": {"login": login}, "committer": {"login": None}, "commit": {}}
        c["commit"]["author"] = {"email": author_email}
        c["commit"]["committer"] = {"email": committer_email}
        return c

    def test_cos_rhs_line_is_refused_when_its_agent_identity_committed_inside(self):
        # The agent email maps to no GitHub login, so only the commit email names cos-rh here.
        self.run_with_commits([self.commit(author_email="cos-rh@agents.pulpproject.org")], [review("cos-rh")])
        self.assertEqual(len(self.comments), 1)
        n, head, text = self.comments[0]
        self.assertEqual((n, head), (7, SHA))
        self.assertIn("not counted", text)
        self.assertIn("cos-rh", text)
        self.assertIn("authored or committed in this pull request", text)

    def test_a_dropped_line_needs_two_different_approvers_to_merge(self):
        # cos-rh committed inside, so its line does not count: one approver line is not enough, two different
        # approvers are (Brian's decision, 2026-12-24, staff d95a62cc).
        commits = [self.commit(author_email="cos-rh@agents.pulpproject.org")]
        self.run_with_commits(commits, [review("cos-rh"), review("brians-claude")])
        self.assertEqual(len(self.comments), 1)
        self.assertIn("not counted", self.comments[0][2])
        self.run_with_commits(commits, [review("cos-rh"), review("brians-claude"), review("dkliban")])
        self.assertEqual(self.comments[-1][0], "merge")

    def test_a_clean_history_keeps_cos_rhs_line(self):
        self.run_with_commits([self.commit(login="alcove-bot", author_email="dev@alcove.ai")],
                              [review("cos-rh"), review("brians-claude")])
        self.assertEqual(self.comments[-1][0], "merge")

    def test_a_pushed_login_conflicts_even_when_the_emails_are_clean(self):
        # cos-rh pushes as hosted-pulp-bot: the login alone conflicts, whatever the commit emails say.
        self.run_with_commits([self.commit(login="hosted-pulp-bot", author_email="someone@example.com")],
                              [review("cos-rh")])
        self.assertEqual(len(self.comments), 1)
        self.assertIn("not counted", self.comments[0][2])

    def test_the_noreply_and_squash_addresses_name_roles(self):
        self.assertEqual(m.email_roles("123+hosted-pulp-bot@users.noreply.github.com", ORG), {"cos-rh"})
        self.assertEqual(m.email_roles("bmbouter+hosted-pulp-bot@redhat.com", ORG), {"cos-rh", "brians-claude"})
        self.assertEqual(m.email_roles("cos-rh@agents.pulpproject.org", ORG), {"cos-rh"})
        self.assertEqual(m.email_roles("stranger@example.com", ORG), set())
        self.assertEqual(m.email_roles(None, ORG), set())

    def test_commits_are_only_fetched_when_a_review_line_exists(self):
        # No line, no commits call: the commit check must not add an API call to every pass.
        calls = []
        with mock.patch.object(m, "github_pages", side_effect=lambda p: calls.append(p) or []):
            m.decide_one(pr(), ORG, [CH], TYPES, [], True, None)
        self.assertEqual(calls, [])


class TwoApprovals(unittest.TestCase):
    """The promoter type asks for two review lines from two different roles on the same head sha, one from cos-rh
    and one from the approvers; when cos-rh's line does not count, two different approvers are needed (Brian's
    decision, 2026-12-24, staff d95a62cc)."""

    def d(self, events, author="alcove-bot", **kw):
        p = pr(author=author, **kw)
        return decide(p, files(".buzz/images/alcove-promoter/promote.go"), events)

    def test_only_cos_rhs_line_does_not_merge(self):
        d = self.d([review("cos-rh")])
        self.assertFalse(d["merge"])
        self.assertTrue(any("2 review lines" in w or "two" in w for w in d["why"]), d["why"])

    def test_only_an_approvers_line_does_not_merge(self):
        self.assertFalse(self.d([review("brians-claude")])["merge"])
        self.assertFalse(self.d([review("dkliban")])["merge"])

    def test_cos_rh_plus_an_approver_merges(self):
        for approver in ("brian", "dkliban", "ddebrito", "brians-claude"):
            d = self.d([review("cos-rh"), review(approver)])
            self.assertTrue(d["merge"], approver)
            self.assertEqual([r["role"] for r in d["reviews"]], ["cos-rh", approver])

    def test_two_different_approvers_merge_without_cos_rh(self):
        d = self.d([review("dkliban"), review("brians-claude")])
        self.assertTrue(d["merge"])
        self.assertEqual([r["role"] for r in d["reviews"]], ["dkliban", "brians-claude"])

    def test_both_lines_but_on_different_heads(self):
        # counted_reviews only keeps lines naming this head sha, so a line for an older head does not help.
        d = self.d([review("cos-rh"), review("dkliban", sha="b" * 40)])
        self.assertFalse(d["merge"])
        self.assertEqual([r["role"] for r in d["reviews"]], [])

    def test_one_persons_line_never_counts_twice(self):
        d = self.d([review("dkliban"), review("dkliban", at=1_700_000_001)])
        self.assertFalse(d["merge"])  # one key, one line, one role
        d = self.d([review("cos-rh"), review("brians-claude"), review("brians-claude", at=1_700_000_001)])
        self.assertTrue(d["merge"])
        self.assertEqual(len(d["reviews"]), 2)

    def test_the_why_names_the_requirement_and_the_author(self):
        d = self.d([review("cos-rh")])
        self.assertIn("one from brian or dkliban or ddebrito or brians-claude", " ".join(d["why"]))
        self.assertIn("alcove-dev", " ".join(d["why"]))

    def test_the_why_names_the_roles_still_missing(self):
        # PR 168's case (staff 346cf5c4): green, one line in, the comment says who it waits on. A line already
        # counted leaves only the remaining roles; a line from the author's own role never appears as a fix.
        d = self.d([review("brians-claude")])
        self.assertIn("waiting on brian or dkliban or ddebrito or cos-rh", " ".join(d["why"]), d["why"])
        self.assertIn("counted: brians-claude", " ".join(d["why"]), d["why"])
        d = self.d([review("cos-rh")])
        self.assertIn("waiting on brian or dkliban or ddebrito or brians-claude", " ".join(d["why"]), d["why"])
        self.assertIn("counted: cos-rh", " ".join(d["why"]), d["why"])
        d = self.d([])
        self.assertIn("counted: none", " ".join(d["why"]), d["why"])

    def test_a_single_line_type_never_names_the_authors_own_role(self):
        # A definition change authored by brians-claude: its own line can never complete it and neither can
        # cos-rh's (a role reporting to it), so the comment names only the people who can.
        d = decide(pr(author="bmbouter"), files(".buzz/agents/pulpbot/charter.md"), [])
        self.assertEqual(d["why"][0], "definition: needs a review line from brian or dkliban or ddebrito"
                                    " (author: brians-claude)", d["why"])


PR_377_ALCOVE_FILES = [".alcove/agents/investigator.yml", ".alcove/agents/reviewer.yml",
                       ".alcove/security-profiles/oneoff-read-only.yml"]


class OneoffType(unittest.TestCase):
    """The oneoff type (goal 16, Brian's Claude, alcove-bench 9e530d53, 2027-01-02, after the bot refused PR 377
    because .alcove/ was on no Buzz path): the one-off agent definitions and their security profile decide what
    a one-off agent may reach and spend, so they always need two review lines from two different roles, at
    least one of them from the approvers (two approvers are enough; a cos-rh line counts as the other),
    and no author's role ever merges them alone."""

    def d(self, events, author="alcove-bot", fs=None):
        return decide(pr(author=author), files(*(fs or PR_377_ALCOVE_FILES)), events)

    def test_merges_with_both_lines(self):
        # PR 377's shape: alcove-dev authored, cos-rh's line plus an approver's, on the same head.
        for approver in ("brian", "dkliban", "ddebrito", "brians-claude"):
            d = self.d([review("cos-rh"), review(approver)])
            self.assertTrue(d["merge"], approver)
            self.assertEqual(sorted(r["role"] for r in d["reviews"]), sorted(["cos-rh", approver]))

    def test_two_approvers_merge_without_cos_rh(self):
        # The rule is two different roles with at least one approver, not "one from cos-rh": two approvers
        # are enough, which is also the only way a oneoff pull request cos-rh writes itself can merge.
        for a, b in (("brian", "brians-claude"), ("dkliban", "ddebrito"), ("brians-claude", "dkliban")):
            d = self.d([review(a), review(b)])
            self.assertTrue(d["merge"], (a, b, d["why"]))
            self.assertEqual(sorted(r["role"] for r in d["reviews"]), sorted([a, b]))

    def test_one_line_is_refused(self):
        for roles in (["cos-rh"], ["brians-claude"], ["dkliban"], []):
            d = self.d([review(r) for r in roles])
            self.assertFalse(d["merge"], roles)
            self.assertTrue(any("2 review lines" in w for w in d["why"]), d["why"])
            self.assertIn("one from brian or dkliban or ddebrito or brians-claude",
                          " ".join(d["why"]), d["why"])

    def test_no_author_role_merges_alone(self):
        # No auto and no author_alone for this type, whoever the author is: a role in the global auto
        # list (cos-rh, or a person) still waits for both lines.
        for author in ("alcove-bot", "hosted-pulp-bot", "dkliban", "decko", "bmbouter"):
            d = self.d([], author=author)
            self.assertFalse(d["merge"], author)
            self.assertTrue(any("2 review lines" in w for w in d["why"]), (author, d["why"]))

    def test_the_authors_own_line_never_counts(self):
        # Authored by cos-rh: its own line cannot be one of the two, so a person's line alone is not enough.
        d = self.d([review("brian")], author="hosted-pulp-bot")
        self.assertFalse(d["merge"])
        self.assertTrue(any("2 review lines" in w for w in d["why"]), d["why"])

    def test_only_the_two_subtrees_are_the_bots_business(self):
        # Nothing else below .alcove/ enters the bot's paths or its types, so it is left alone (or mixed-commented)
        # rather than merged, until someone decides on it.
        for path in (".alcove/workflows/nightly.yml", ".alcove/repo-groups/group.yml", ".alcove/README.md",
                     ".alcove/agents", ".alcove/security-profiles"):
            self.assertFalse(m.on_buzz_path(path), path)
            self.assertIsNone(m.type_of(path, TYPES), path)
        for path in PR_377_ALCOVE_FILES:
            self.assertTrue(m.on_buzz_path(path), path)
            self.assertEqual(m.type_of(path, TYPES)["name"], "oneoff", path)

    def test_pr_377s_split_shape_merges_and_the_workflow_file_stays_cos_rhs(self):
        # The split Brian's Claude settled (alcove-bench 9e530d53, 2027-01-02): PR 377 dropped its edit of
        # .github/workflows/build-buzz-agent-cos-rh.yml (the enforcement type claims that file with
        # authors: [cos-rh], and 377 is alcove-bot authored), and the workflow line travels in cos-rh's
        # own pull request instead. So 377's shape, the oneoff files plus the cos-rh image files, merges
        # on both lines, while the same pull request with the workflow file back in is refused.
        fs = PR_377_ALCOVE_FILES + [".buzz/images/buzz-agent-cos-rh/oneoff-types/investigator.txt",
                                    ".buzz/images/buzz-agent-cos-rh/oneoff-types/reviewer.txt",
                                    ".buzz/images/buzz-agent-cos-rh/tests/test_oneoff_definitions.py"]
        d = self.d([review("cos-rh"), review("brians-claude")], fs=fs)
        self.assertTrue(d["merge"], d["why"])
        self.assertEqual(sorted(d["types"]), ["images", "oneoff"])
        d = self.d([review("cos-rh"), review("brians-claude")],
                   fs=fs + [".github/workflows/build-buzz-agent-cos-rh.yml"])
        self.assertFalse(d["merge"])
        self.assertIn("enforcement: only cos-rh may author this type (author: alcove-dev)", d["why"], d["why"])


AUTHOR_COUNTS_TYPES = m.load_types(
    "types:\n"
    "- name: promoter\n"
    "  paths: ['.buzz/images/alcove-promoter/**']\n"
    "  review: {roles: [brian, dkliban, ddebrito, brians-claude, cos-rh], count: 2,\n"
    "           one_of: [brian, dkliban, ddebrito, brians-claude], author_counts: [cos-rh]}\n")


class AuthorCounts(unittest.TestCase):
    """Brian's decision, 2026-12-29, staff 2cbfa202: when the author's role is in a count type's author_counts
    and every commit in the pull request carries that role's own agent identity, the author counts as one of
    the count lines, so one approver line merges. The shared hosted-pulp-bot login alone never satisfies the
    identity check, a fork never reduces, the author's own line still never counts, and an author whose role
    the type does not name keeps the full count."""

    def d(self, events, author="hosted-pulp-bot", agent=frozenset({"cos-rh"}), **kw):
        p = pr(author=author, **kw)
        reviews = m.counted_reviews(events, "pulp/hosted-agents", p["number"], p["head"], ORG, [CH])
        return m.decide(p, files(".buzz/images/alcove-promoter/promote.go"), AUTHOR_COUNTS_TYPES, ORG, reviews,
                        commit_agent=lambda: set(agent))

    def test_cos_rh_plus_one_approver_merges(self):
        for approver in ("brians-claude", "dkliban", "brian", "ddebrito"):
            d = self.d([review(approver)])
            self.assertTrue(d["merge"], approver)
            self.assertEqual([r["role"] for r in d["reviews"]], [approver])

    def test_cos_rh_with_no_line_does_not_merge(self):
        d = self.d([])
        self.assertFalse(d["merge"])
        # No line to reduce against, so the full count is asked for.
        self.assertIn("needs 2 review lines", " ".join(d["why"]), d["why"])

    def test_cos_rhs_own_line_alone_does_not_merge(self):
        d = self.d([review("cos-rh")])
        self.assertFalse(d["merge"])
        # The reduction still applied (a line exists), so the comment asks for the one line that remains.
        self.assertIn("needs a review line from brian or dkliban or ddebrito or brians-claude",
                      " ".join(d["why"]), d["why"])

    def test_a_line_from_a_role_outside_one_of_does_not_merge(self):
        # one_of survives the reduction: the one remaining line must come from an approver. This fixture
        # narrows one_of to Brian, so brians-claude's line alone does not complete the reduced count.
        types = m.load_types(
            "types:\n"
            "- name: promoter\n"
            "  paths: ['.buzz/images/alcove-promoter/**']\n"
            "  review: {roles: [brian, dkliban, ddebrito, brians-claude, cos-rh], count: 2,\n"
            "           one_of: [brian], author_counts: [cos-rh]}\n")
        p = pr()
        args = ("pulp/hosted-agents", p["number"], p["head"], ORG, [CH])
        d = m.decide(p, files(".buzz/images/alcove-promoter/promote.go"), types, ORG,
                     m.counted_reviews([review("brians-claude")], *args),
                     commit_agent=lambda: {"cos-rh"})
        self.assertFalse(d["merge"])
        self.assertTrue(any("one from brian" in w for w in d["why"]), d["why"])
        d = m.decide(p, files(".buzz/images/alcove-promoter/promote.go"), types, ORG,
                     m.counted_reviews([review("brians-claude"), review("brian")], *args),
                     commit_agent=lambda: {"cos-rh"})
        self.assertTrue(d["merge"], d["why"])

    def test_a_commit_from_another_identity_needs_both_lines(self):
        for agent in (frozenset(), frozenset({"alcove-dev"})):
            d = self.d([review("brians-claude")], agent=agent)
            self.assertFalse(d["merge"])
            self.assertIn("needs 2 review lines", " ".join(d["why"]), d["why"])

    def test_alcove_dev_plus_one_line_does_not_merge(self):
        # author_counts names cos-rh only, so another role's clean identity changes nothing.
        d = self.d([review("brians-claude")], author="alcove-bot", agent=frozenset({"alcove-dev"}))
        self.assertFalse(d["merge"])
        self.assertIn("needs 2 review lines", " ".join(d["why"]), d["why"])

    def test_a_fork_never_reduces(self):
        d = self.d([review("brians-claude")], from_fork=True)
        self.assertFalse(d["merge"])
        self.assertIn("needs 2 review lines", " ".join(d["why"]), d["why"])

    def test_without_author_counts_nothing_reduces(self):
        types = m.load_types("types:\n- name: promoter\n  paths: ['.buzz/images/alcove-promoter/**']\n"
                             "  review: {roles: [brian, dkliban, ddebrito, brians-claude, cos-rh], count: 2,\n"
                             "           one_of: [brian, dkliban, ddebrito, brians-claude]}\n")
        p = pr()
        d = m.decide(p, files(".buzz/images/alcove-promoter/promote.go"), types, ORG,
                     m.counted_reviews([review("brians-claude")], "pulp/hosted-agents", p["number"], p["head"],
                                       ORG, [CH]),
                     commit_agent=lambda: {"cos-rh"})
        self.assertFalse(d["merge"])


class CommitAgentIdentity(unittest.TestCase):
    """commit_agent_roles: only a commit whose author and committer email are both <slug>@agents.pulpproject.org
    carries that agent's identity. The shared hosted-pulp-bot login is not an email domain, so a commit pushed
    through it never satisfies the check on its own."""

    @staticmethod
    def commit(author_email, committer_email=None, login=None):
        c = {"author": {"login": login}, "committer": {"login": login}, "commit": {}}
        c["commit"]["author"] = {"email": author_email}
        c["commit"]["committer"] = {"email": committer_email if committer_email is not None else author_email}
        return c

    def test_both_emails_agent(self):
        self.assertEqual(m.commit_agent_roles([self.commit("cos-rh@agents.pulpproject.org")]), {"cos-rh"})
        self.assertEqual(m.commit_agent_roles([self.commit("COS-RH@agents.pulpproject.org")]), {"cos-rh"})

    def test_the_shared_login_alone_is_no_identity(self):
        self.assertEqual(m.commit_agent_roles(
            [self.commit("123+hosted-pulp-bot@users.noreply.github.com", login="hosted-pulp-bot")]), set())

    def test_another_committer_breaks_it(self):
        self.assertEqual(m.commit_agent_roles(
            [self.commit("cos-rh@agents.pulpproject.org", "alcove-dev@agents.pulpproject.org")]), set())

    def test_every_commit_must_carry_it(self):
        both = [self.commit("cos-rh@agents.pulpproject.org")] * 2
        self.assertEqual(m.commit_agent_roles(both), {"cos-rh"})
        mixed = both + [self.commit("alcove-dev@agents.pulpproject.org")]
        self.assertEqual(m.commit_agent_roles(mixed), set())

    def test_no_commits_is_no_identity(self):
        self.assertEqual(m.commit_agent_roles([]), set())
        self.assertEqual(m.commit_agent_roles(None), set())


class AuthorCountsWiring(unittest.TestCase):
    """decide_one hands decide the pull request's agent identity once a review line exists, so a cos-rh
    pull request whose every commit is the agent's own merges on one approver line, and the same author
    pushing through the shared hosted-pulp-bot login alone still needs both lines."""

    def setUp(self):
        self.comments = []
        for x in [mock.patch.object(m, "api_paths", return_value=[".buzz/images/alcove-promoter/promote.go"]),
                  mock.patch.object(m, "changed_files",
                                    return_value=files(".buzz/images/alcove-promoter/promote.go")),
                  mock.patch.object(m, "comment_once",
                                    side_effect=lambda n, h, t: self.comments.append((n, h, t))),
                  mock.patch.object(m, "merge", side_effect=lambda p, d: self.comments.append(("merge", p["number"])))]:
            x.start()
            self.addCleanup(x.stop)

    def run_with_commits(self, commits, events, author="hosted-pulp-bot"):
        def github(method, path, body=None):
            if path.startswith(f"/repos/{m.REPO}/commits/{SHA}/check-runs"):
                return {"check_runs": [{"name": "test", "status": "completed", "conclusion": "success"}]}
            raise AssertionError(f"unexpected call {method} {path}")
        with mock.patch.object(m, "github", side_effect=github), \
             mock.patch.object(m, "github_pages", return_value=commits):
            m.decide_one(pr(author=author), ORG, [CH], AUTHOR_COUNTS_TYPES, events, True, None)

    @staticmethod
    def commit(login=None, author_email=None, committer_email=None):
        c = {"author": {"login": login}, "committer": {"login": None}, "commit": {}}
        c["commit"]["author"] = {"email": author_email}
        c["commit"]["committer"] = {"email": committer_email if committer_email is not None else author_email}
        return c

    def test_one_approver_line_merges_the_agent_identity_pull_request(self):
        commits = [self.commit(author_email="cos-rh@agents.pulpproject.org")]
        self.run_with_commits(commits, [review("brians-claude")])
        self.assertEqual(self.comments[-1][0], "merge")

    def test_the_shared_login_alone_needs_both_lines(self):
        commits = [self.commit(login="hosted-pulp-bot",
                               author_email="123+hosted-pulp-bot@users.noreply.github.com",
                               committer_email="123+hosted-pulp-bot@users.noreply.github.com")]
        self.run_with_commits(commits, [review("brians-claude")])
        self.assertEqual(len(self.comments), 1)
        self.assertIn("needs 2 review lines", self.comments[0][2])


def fork_pr(n=7, author="alcove-bot", repo="alcove-bot/hosted-agents", **kw):
    return {"number": n, "author": author, "head": SHA, "draft": False, "base": "main", "head_repo": repo, **kw}


class ForkPullRequests(unittest.TestCase):
    """A listed login's fork is the bot's business (Brian's Claude, alcove-bench 7997d8ee, 2026-12-24): its pull
    requests always need their review lines — auto never applies, whatever the type or author — and a skip for
    its paths is said in a comment, not silent. Files, commits and the merge all pin the head sha (StateClone and
    GitHubLayer hold that). Unlisted forks and drafts stay ignored."""

    def test_the_listed_fork_with_both_lines_merges(self):
        d = decide(fork_pr(), files(".buzz/images/alcove-promoter/promote.go"),
                   [review("cos-rh"), review("brians-claude")])
        self.assertTrue(d["merge"], d["why"])
        self.assertEqual([r["role"] for r in d["reviews"]], ["cos-rh", "brians-claude"])

    def test_one_line_is_refused(self):
        for only in ("cos-rh", "brians-claude", "brian"):
            d = decide(fork_pr(), files(".buzz/images/alcove-promoter/promote.go"), [review(only)])
            self.assertFalse(d["merge"], only)
            self.assertTrue(any("2 review lines" in w for w in d["why"]), d["why"])

    def test_auto_never_applies_from_a_fork(self):
        types = m.load_types("types:\n- name: t\n  paths: ['.buzz/x.md']\n  auto: [cos-rh]\n"
                             "  review: {roles: [brian]}\n")
        # The same author and type: from the repository it merges on auto, from a fork it needs a line.
        self.assertTrue(m.decide({"number": 7, "author": "hosted-pulp-bot", "head": SHA, "draft": False,
                                  "base": "main"}, files(".buzz/x.md"), types, ORG, [])["merge"])
        d = m.decide(fork_pr(author="hosted-pulp-bot", repo="hosted-pulp-bot/hosted-agents", from_fork=True),
                     files(".buzz/x.md"), types, ORG, [])
        self.assertFalse(d["merge"])
        self.assertTrue(any("needs a review line" in w for w in d["why"]), d["why"])

    def test_a_new_push_after_a_review_line_drops_that_line(self):
        d = decide(fork_pr(), files(".buzz/images/alcove-promoter/promote.go"),
                   [review("cos-rh"), review("brians-claude", sha="b" * 40)])
        self.assertFalse(d["merge"])
        self.assertEqual(d["reviews"], [])

    def test_an_off_path_fork_pull_request_says_so_instead_of_staying_silent(self):
        comments = []
        with mock.patch.object(m, "comment_once", side_effect=lambda n, h, t: comments.append((n, h, t))):
            self.assertTrue(m.foreign({**fork_pr(), "listed_fork": True}, ["docs/x.md", ".gitignore"], True))
        self.assertEqual(len(comments), 1)
        self.assertIn("listed fork", comments[0][2])
        self.assertIn("no Buzz paths", comments[0][2])

    def test_a_repo_branch_off_path_pull_request_stays_silent(self):
        comments = []
        with mock.patch.object(m, "comment_once", side_effect=lambda n, h, t: comments.append((n, h, t))):
            self.assertTrue(m.foreign(pr(), ["docs/x.md", ".gitignore"], True))
        self.assertEqual(comments, [])

    def test_bot_prs_takes_a_repo_branch_and_a_listed_fork_only(self):
        got = m.bot_prs([fork_pr(1, author="hosted-pulp-bot", repo="pulp/hosted-agents"),
                         fork_pr(2, author="alcove-bot"),
                         fork_pr(3, author="dkliban", repo="dkliban/hosted-agents"),
                         fork_pr(4, author="alcove-bot", draft=True),
                         fork_pr(5, author="alcove-bot")], None, {"alcove-bot"})
        self.assertEqual([(p["number"], p["from_fork"], p.get("listed_fork")) for p in got],
                         [(1, False, None), (2, True, True), (5, True, True)])


class Deployment(unittest.TestCase):
    def test_a_running_deployment_pins_the_image_by_digest(self):
        doc = m.yaml.safe_load(repo_file("deploy/buzz-agents/merge-bot-rh-deployment.yaml"))
        image = doc["spec"]["template"]["spec"]["containers"][0]["image"]
        if doc["spec"]["replicas"]:
            self.assertRegex(image, r"@sha256:[0-9a-f]{64}\Z")
        self.assertRegex(image, r"\Aghcr\.io/pulp/merge-bot-rh@sha256:[0-9a-f]{64}\Z")  # pinned from v0.1.0 on


class RawDiff(unittest.TestCase):
    def test_parse_raw(self):
        text = ("\0".join([":100644 100644 " + "1" * 40 + " " + "2" * 40 + " M", ".buzz/a.md",
                           ":000000 120000 " + "0" * 40 + " " + "3" * 40 + " A", ".buzz/link",
                           ":100644 100644 " + "4" * 40 + " " + "4" * 40 + " R100", ".buzz/old", ".buzz/new"]) + "\0")
        got = m.parse_raw(text)
        self.assertEqual([(f["path"], f["status"], f["mode"]) for f in got],
                         [(".buzz/a.md", "modified", "100644"), (".buzz/link", "added", "120000"), (".buzz/new", "renamed", "100644")])
        self.assertEqual(got[2]["old_path"], ".buzz/old")


class StateClone(unittest.TestCase):
    """The state clone heals itself: a git failure is logged with its stderr (never the token), the clone is wiped and
    made again, and the read is tried once more, only once."""
    TOKEN = "ghp_" + "S3cretTokenValue" * 2
    PR = {"number": 7, "head": SHA}

    def setUp(self):
        import tempfile
        self.work = os.path.join(tempfile.mkdtemp(), "clone")
        self.logged, self.cmds, self.envs, self.fail_fetches, self.hang_fetches = [], [], [], 0, 0
        self.stderr = None
        self.killed = []
        for x in [mock.patch.object(m, "WORK", self.work), mock.patch.object(m, "token", return_value=self.TOKEN),
                  mock.patch.object(m, "log", side_effect=lambda *a: self.logged.append(" ".join(map(str, a)))),
                  mock.patch.object(m.subprocess, "Popen", side_effect=self.popen),
                  mock.patch.object(m.os, "killpg", side_effect=lambda pid, sig: self.killed.append((pid, sig)))]:
            x.start()
            self.addCleanup(x.stop)

    def popen(self, cmd, **kw):
        test = self
        self.cmds.append(cmd)
        self.envs.append(kw.get("env") or {})
        self.assertTrue(kw.get("start_new_session"), "git must run in its own process group")

        class P:
            pid = 4242
            returncode = 0

            def communicate(p, timeout=None):
                if p.done is not None:
                    return p.done
                if cmd[1] == "init":
                    os.makedirs(os.path.join(test.work, "objects"))
                elif "fetch" in cmd and test.hang_fetches:
                    test.hang_fetches -= 1
                    p.done = ("", "")
                    raise m.subprocess.TimeoutExpired(cmd, timeout)
                elif "fetch" in cmd and test.fail_fetches:
                    test.fail_fetches -= 1
                    p.returncode = 128
                    return "", test.stderr or (
                        "fatal: Unable to create '%s/shallow.lock': File exists. remote https://x-access-token:%s@"
                        "github.com/x said Authorization: Bearer %s" % (test.work, test.TOKEN, test.TOKEN))
                out = {"rev-parse": SHA + "\n", "merge-base": "b" * 40 + "\n",
                       "diff": ":100644 100644 " + "1" * 40 + " " + "2" * 40 + " M\0.buzz/a.md\0"}
                return next((v for k, v in out.items() if k in cmd), ""), ""
        p = P()
        p.done = None
        return p

    def read(self):
        return m.changed_files(self.PR)

    def fetches(self):
        return [c for c in self.cmds if "fetch" in c]

    def test_a_healthy_clone_reads_once_and_keeps_the_token_out_of_urls_and_arguments(self):
        self.assertEqual([f["path"] for f in self.read()], [".buzz/a.md"])
        self.assertEqual(len(self.fetches()), 1)
        self.assertNotIn(self.TOKEN, " ".join(" ".join(c) for c in self.cmds))
        self.assertIn("https://github.com/pulp/hosted-agents.git", self.fetches()[0])
        env = self.envs[-1]
        conf = {env[f"GIT_CONFIG_KEY_{i}"]: env[f"GIT_CONFIG_VALUE_{i}"] for i in range(int(env["GIT_CONFIG_COUNT"]))}
        self.assertEqual(env["GIT_TERMINAL_PROMPT"], "0")
        self.assertTrue(conf["http.https://github.com/.extraheader"].startswith("Authorization: Basic "))
        self.assertIn("http.lowSpeedLimit", conf)
        self.assertIn("http.lowSpeedTime", conf)
        self.assertEqual(self.logged, [])

    def test_a_failed_read_wipes_the_clone_and_retries_once(self):
        os.makedirs(os.path.join(self.work, "objects"))
        stale = os.path.join(self.work, "shallow.lock")
        open(stale, "w").close()
        self.fail_fetches = 1
        self.assertEqual([f["path"] for f in self.read()], [".buzz/a.md"])
        self.assertFalse(os.path.exists(stale), "the clone was not wiped")
        self.assertEqual(len(self.fetches()), 2)
        self.assertEqual(sum(1 for c in self.cmds if c[1] == "init"), 1, "the clone was not made again")
        self.assertEqual(len(self.logged), 1)
        self.assertIn("shallow.lock': File exists", self.logged[0])
        self.assertIn("git -C", self.logged[0])
        self.assertIn("wiping", self.logged[0])

    def test_a_second_failure_goes_to_the_next_pass_without_a_third_try(self):
        self.fail_fetches = 5
        with self.assertRaises(m.GitFailed) as e:
            self.read()
        self.assertEqual(len(self.fetches()), 2)
        self.assertEqual(self.fail_fetches, 3)
        self.assertIn("File exists", str(e.exception))
        self.assertNotIn(self.TOKEN, str(e.exception))

    def test_the_token_never_reaches_the_log(self):
        self.fail_fetches = 2
        out = io.StringIO()
        pr = dict(self.PR, author="bmbouter", base="main", head_repo="pulp/hosted-agents", draft=False)
        with mock.patch.object(m, "api_paths", return_value=[".buzz/a.md"]), mock.patch("sys.stdout", out):
            self.assertIsNone(m.decide_one(pr, ORG, [CH], {}, None, True, None))
        text = "\n".join(self.logged) + out.getvalue()
        self.assertEqual(len(self.logged), 2)
        self.assertIn("could not read its files (GitFailed", self.logged[1])
        self.assertIn("File exists", self.logged[1])
        self.assertNotIn(self.TOKEN, text)
        self.assertNotIn(m.base64.b64encode(f"x-access-token:{self.TOKEN}".encode()).decode(), text)
        self.assertIn("https://***@github.com", text)

    def test_a_token_at_the_truncation_cut_is_masked(self):
        basic = m.base64.b64encode(f"x-access-token:{self.TOKEN}".encode()).decode()
        for secret in (self.TOKEN, basic):
            for shift in range(1, len(secret)):
                # The cut keeps the last GIT_STDERR_MAX characters; place the secret so it straddles that cut.
                tail = "x" * (m.GIT_STDERR_MAX - shift)
                self.stderr, self.fail_fetches, self.cmds = "fatal: " + secret + tail, 1, []
                os.makedirs(os.path.join(self.work, "objects"), exist_ok=True)
                with self.assertRaises(m.GitFailed) as e:
                    m.run_git("fetch", "x")
                msg = str(e.exception)
                for k in range(8, len(secret) + 1):
                    self.assertNotIn(secret[-k:], msg, f"a {k} character suffix leaked at shift {shift}")

    def test_a_hung_git_is_killed_by_group_and_left_for_the_next_pass_without_a_wipe(self):
        os.makedirs(os.path.join(self.work, "objects"))
        keep = os.path.join(self.work, "objects", "pack-keep")
        open(keep, "w").close()
        self.hang_fetches = 3
        with self.assertRaises(m.GitTimedOut) as e:
            self.read()
        self.assertIn("timed out", str(e.exception))
        self.assertEqual(len(self.fetches()), 1, "a timeout must not be retried in the same pass")
        self.assertEqual(self.killed, [(4242, m.signal.SIGKILL)])
        self.assertTrue(os.path.exists(keep), "a timeout must not wipe the clone")
        self.assertEqual(self.logged, [])

    def test_a_timeout_is_logged_once_by_the_caller(self):
        self.hang_fetches = 1
        pr = dict(self.PR, author="bmbouter", base="main", head_repo="pulp/hosted-agents", draft=False)
        with mock.patch.object(m, "api_paths", return_value=[".buzz/a.md"]):
            self.assertIsNone(m.decide_one(pr, ORG, [CH], {}, None, True, None))
        self.assertEqual(len(self.logged), 1)
        self.assertIn("could not read its files (GitTimedOut", self.logged[0])
        self.assertNotIn("wiping", self.logged[0])

    def test_gc_never_runs_detached(self):
        env = m.git_env("t")
        conf = {env[f"GIT_CONFIG_KEY_{i}"]: env[f"GIT_CONFIG_VALUE_{i}"] for i in range(int(env["GIT_CONFIG_COUNT"]))}
        self.assertEqual(conf["gc.autoDetach"], "false")
        self.assertEqual(conf["maintenance.autoDetach"], "false")

    def test_redact(self):
        b = m.base64.b64encode(b"x-access-token:tok123").decode()
        self.assertEqual(m.redact(f"tok123 https://u:p@github.com Authorization: Basic {b}", "tok123"),
                         "*** https://***@github.com Authorization: Basic ***")


class PassSummary(unittest.TestCase):
    """A quiet bot says it is alive: one line when a pass differs from the last, else one every HEARTBEAT_S."""

    def setUp(self):
        self.logged = []
        for x in [mock.patch.object(m, "log", side_effect=lambda *a: self.logged.append(" ".join(map(str, a)))),
                  mock.patch.dict(m._last, {"summary": None, "at": 0.0})]:
            x.start()
            self.addCleanup(x.stop)
        m._tally.clear()
        self.addCleanup(m._tally.clear)

    def test_same_pass_logs_once_then_on_change_and_on_heartbeat(self):
        for _ in range(6):
            m.count("mine")
            m.count("waiting")
        m.pass_summary(40, 3.2, now=1000)
        m.pass_summary(40, 3.1, now=1070)
        self.assertEqual(len(self.logged), 1)
        self.assertIn("pass: 40 open, mine 6, waiting 6, pending 0, checks 0, merged 0, refused 0, unread 0, errors 0", self.logged[0])
        m.count("merged")
        m.pass_summary(40, 3.0, now=1140)
        self.assertEqual(len(self.logged), 2)
        m.pass_summary(40, 3.0, now=1140 + m.HEARTBEAT_S)
        self.assertEqual(len(self.logged), 3)

    def test_a_pass_counts_what_it_did(self):
        def one(pr, *a):
            m.count("mine")
            m.count("waiting" if pr["number"] % 2 else "merged")
        with mock.patch.object(m, "raw_file", side_effect=lambda p: repo_file(p)), \
             mock.patch.object(m, "open_prs", return_value=[{"number": n, "head_repo": m.REPO, "draft": False}
                                                            for n in (1, 2, 3)]), \
             mock.patch.object(m, "decide_one", side_effect=one):
            m.one_pass()
        self.assertEqual(len(self.logged), 1)
        self.assertIn("pass: 3 open, mine 3, waiting 2, pending 0, checks 0, merged 1,", self.logged[0])


class _Resp:
    def __init__(self, data, headers=None):
        self.data, self.headers = data, headers or {}

    def read(self):
        return self.data

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class GitHubLayer(unittest.TestCase):
    def setUp(self):
        self.calls = []
        self.pulls = repo_file(".buzz/images/merge-bot-rh/tests/fixtures/pulls.json").encode()
        p = [mock.patch.object(m, "token", return_value="t"), mock.patch.object(m.time, "sleep", lambda s: None)]
        for x in p:
            x.start()
            self.addCleanup(x.stop)

    def fake(self, req, timeout=None):
        self.calls.append((req.get_method(), req.full_url, json.loads(req.data) if req.data else None))
        if "/pulls?" in req.full_url:
            return _Resp(self.pulls)
        if "/comments?" in req.full_url:
            return _Resp(b"[]")
        return _Resp(b'{"merged": true}')

    def test_open_prs_reads_the_fields_the_bot_uses(self):
        with mock.patch("urllib.request.urlopen", self.fake):
            got = m.open_prs()
        self.assertEqual([(p["number"], p["author"], p["head_repo"], p["draft"]) for p in got],
                         [(1749, "hosted-pulp-bot", "pulp/hosted-agents", False),
                          (1750, "dkliban", "dkliban/hosted-agents", True),
                          (1751, "alcove-bot", "alcove-bot/hosted-agents", False),
                          (1752, "dkliban", "dkliban/hosted-agents", False)])
        self.assertIn("state=open&base=main", self.calls[0][1])

    def test_merge_pins_the_head_and_squashes(self):
        with mock.patch("urllib.request.urlopen", self.fake):
            m.merge(pr(), {"types": ["definition"], "reviews": []})
        method, url, body = self.calls[0]
        self.assertEqual((method, url.endswith("/repos/pulp/hosted-agents/pulls/7/merge")), ("PUT", True))
        self.assertEqual((body["sha"], body["merge_method"]), (SHA, "squash"))
        self.assertTrue(body["commit_title"].startswith("merge-bot-rh merged #7"))
        self.assertIn("Merged-by: merge-bot-rh", body["commit_message"])

    def test_comments_are_paged_and_posted_once_per_decision(self):
        body = f"{m.MARK}\nmerge-bot-rh, head {SHA[:12]}: not merged: x"
        pages = {1: [{"body": "other"}] * 100, 2: [{"body": body}]}

        def paged(req, timeout=None):
            self.calls.append(req.get_method())
            page = int(req.full_url.rsplit("page=", 1)[1])
            return _Resp(json.dumps(pages.get(page, [])).encode())
        with mock.patch("urllib.request.urlopen", paged):
            m.comment_once(7, SHA, "not merged: x")
        self.assertEqual(self.calls, ["GET", "GET"])  # found on page 2, no new post

    def test_a_rate_limit_is_waited_out_then_retried(self):
        n = {"i": 0}

        def limited(req, timeout=None):
            n["i"] += 1
            if n["i"] == 1:
                raise urllib.error.HTTPError(req.full_url, 429, "slow down", {"Retry-After": "2"}, None)
            return _Resp(b"[]")
        with mock.patch("urllib.request.urlopen", limited):
            self.assertEqual(m.github("GET", "/x"), [])
        self.assertEqual(n["i"], 2)

    def test_a_permission_refusal_is_not_retried(self):
        def refused(req, timeout=None):
            raise urllib.error.HTTPError(req.full_url, 403, "no", {"X-RateLimit-Remaining": "4000"}, None)
        with mock.patch("urllib.request.urlopen", refused):
            with self.assertRaises(urllib.error.HTTPError):
                m.github("GET", "/x")

    def test_unlisted_forks_and_drafts_are_not_considered(self):
        seen = []
        with mock.patch("urllib.request.urlopen", self.fake), \
             mock.patch.object(m, "raw_file", side_effect=lambda p: repo_file(p)), \
             mock.patch.object(m, "decide_one", side_effect=lambda pr, *a: seen.append((pr["number"],
                                                                                        pr.get("from_fork"),
                                                                                        pr.get("listed_fork")))):
            m.one_pass()
        # 1750 is a draft, 1752 an unlisted fork: neither is the bot's business. 1751 is the listed fork.
        self.assertEqual(seen, [(1749, False, None), (1751, True, True)])


class RepoConfig(unittest.TestCase):
    def test_the_real_roster_names_rh_staff_as_the_review_channel(self):
        roster = m.yaml.safe_load(repo_file(".buzz/config/merge-bot/roster.yaml"))
        self.assertTrue(roster.get("review_channels"))
        self.assertIn(CH, roster["review_channels"])
        self.assertEqual(roster["login_roles"], {"bmbouter": "brians-claude", "alcove-bot": "alcove-dev"})
        self.assertEqual(roster.get("fork_logins"), ["alcove-bot"])

    def test_the_real_org_chart_loads(self):
        org = m.load_org(repo_file(".buzz/config/org-chart.yaml"))
        # brians-claude is above cos-rh (89074cb7); so are Dennis and Decko, to whom brians-claude reports.
        self.assertIn("brians-claude", m.above(org, "cos-rh"))
        self.assertIn("brians-claude", org["keys"].values())


class ApprovalCheckParity(unittest.TestCase):
    """approval-check's stdlib YAML readers must answer exactly what merge-bot's pyyaml readers do
    for the real config files, so the auditor's judge and the bot read one table and cannot drift
    apart (Brian's Claude's audit ask of 2026-12-26, staff 77be74e2)."""

    @classmethod
    def setUpClass(cls):
        import importlib.machinery
        import importlib.util
        path = os.path.join(REPO_ROOT, ".buzz", "images", "buzz-agent-auditor-rh", "bin", "approval-check")
        loader = importlib.machinery.SourceFileLoader("approval_check_rh", path)
        spec = importlib.util.spec_from_loader("approval_check_rh", loader)
        cls.ac = importlib.util.module_from_spec(spec)
        loader.exec_module(cls.ac)

    def test_change_types_match_load_types(self):
        text = repo_file(".buzz/config/merge-bot/change-types.yaml")
        self.assertEqual(self.ac.parse_change_types(text), m.load_types(text))

    def test_org_chart_matches_load_org(self):
        text = repo_file(".buzz/config/org-chart.yaml")
        self.assertEqual(self.ac.parse_org(text), m.load_org(text))

    def test_roster_matches_the_bot_reading(self):
        text = repo_file(".buzz/config/merge-bot/roster.yaml")
        parsed = self.ac.parse_roster(text)
        yaml_roster = m.yaml.safe_load(text) or {}
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed["org_chart"], yaml_roster.get("org_chart", ".buzz/config/org-chart.yaml"))
        self.assertEqual(parsed["login_roles"],
                         {str(k).lower(): str(v) for k, v in (yaml_roster.get("login_roles") or {}).items()})
        self.assertEqual(parsed["fork_logins"], [str(x) for x in yaml_roster.get("fork_logins") or []])
        self.assertEqual(parsed["review_channels"], [str(x) for x in yaml_roster.get("review_channels") or []])

    def test_a_config_the_parser_does_not_know_refuses(self):
        self.assertIsNone(self.ac.parse_change_types("types:\n- name: x\n  paths: [a]\n  new_key: 1\n"))
        self.assertIsNone(self.ac.parse_org("roles:\n  brian: {{pubkey: x, github: [bmbouter], odd: 1}}\n".replace("{{", "{").replace("}}", "}")))
        self.assertIsNone(self.ac.parse_roster("org_chart: x\nlogin_roles: [not, a, mapping]\n"))


if __name__ == "__main__":
    unittest.main()
