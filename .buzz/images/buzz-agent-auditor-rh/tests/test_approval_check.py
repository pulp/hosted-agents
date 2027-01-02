"""approval-check's review line path (RH #audit 515a8a28): a squash commit counts when its body cites an approver's
review line for the PR and head it squashes, and the commit's tree is that head merged onto its parent.

Run: python3 -m unittest discover -s .buzz/images/buzz-agent-auditor-rh/tests"""
import contextlib
import importlib.machinery
import io
import importlib.util
import json
import os
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "bin" / "approval-check"
CONFIG = Path(__file__).resolve().parents[4] / ".buzz/config/merge-bot/change-types.yaml"
ROSTER = Path(__file__).resolve().parents[4] / ".buzz/config/merge-bot/roster.yaml"
ORG = Path(__file__).resolve().parents[4] / ".buzz/config/org-chart.yaml"
BC = "b2c27984dfa4d40e8a221f76015b51202856735a3e65df03e374114419d2b4db"
COS = "6a14bf7b3d7259f77e5b40a4817a084b11002f54e585eda431c4befa5d150c0d"
BRIAN = "763c87084f3b5afb6c422411601d135c57545bdc14a8d46499c1130c1b5735c1"
OTHER = "1" * 64
EV = "e" * 64


def load(gm=True, approvers=BC, self_keys=BC, auto_roles="hosted-pulp-bot=cos-rh", closed=True):
    """The module under test. closed=False moves the direct-yes close past every commit, so the
    test exercises the behaviour older commits are still judged by (the classes that test it are
    the pre-close ones; DirectYesClosed below holds the rules since 2026-12-27)."""
    os.environ.update({"APPROVER_KEYS": approvers, "APPROVAL_CHANNELS": "c", "REVIEW_REPO": "pulp/hosted-agents",
                       "SELF_REVIEW_KEYS": self_keys, "SELF_REVIEW_LOGIN": "bmbouter",
                       "AUTO_LOGIN_ROLES": auto_roles})
    if gm:
        os.environ["GM_KEY"] = COS
    else:
        os.environ.pop("GM_KEY", None)
    loader = importlib.machinery.SourceFileLoader("approval_check_rh", str(SCRIPT))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    mod.event_valid = lambda e: None
    if not closed:
        mod.DIRECT_YES_CLOSED = 2 ** 40
    return mod


def git(r, *args):
    return subprocess.run(["git", "-C", str(r), "-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false",
                           *args], check=True, capture_output=True, text=True).stdout.strip()


class Repo(unittest.TestCase):
    """A scratch git repo with a main branch, and helpers for a PR head, its squash and a relay event."""
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.r = Path(self.tmp.name)
        git(self.r, "init", "-q", "-b", "main")
        (self.r / "a.txt").write_text("one\n")
        (self.r / "b.txt").write_text("b\n")
        git(self.r, "add", ".")
        git(self.r, "commit", "-q", "-m", "start")
        self.cwd = os.getcwd()
        os.chdir(self.r)

    def tearDown(self):
        os.chdir(self.cwd)
        self.tmp.cleanup()

    def pr_head(self, text="two\n"):
        """A PR branch off main with one commit; returns its head sha, main checked out again."""
        git(self.r, "checkout", "-q", "-b", "pr")
        (self.r / "a.txt").write_text(text)
        git(self.r, "commit", "-q", "-am", "pr change")
        head = git(self.r, "rev-parse", "HEAD")
        git(self.r, "checkout", "-q", "main")
        return head

    def squash(self, head, body, subject="change (#12)", extra=None):
        """Squash head onto main as GitHub does, optionally with an extra file change, and return the commit."""
        git(self.r, "merge", "-q", "--squash", head)
        if extra:
            (self.r / extra).write_text("sneaked\n")
            git(self.r, "add", extra)
        git(self.r, "commit", "-q", "-m", f"{subject}\n\n{body}")
        return git(self.r, "rev-parse", "HEAD")

    def event(self, ac, content, pubkey=BC, created_at=None, thread_keys=()):
        created_at = int(time.time()) - 60 if created_at is None else created_at
        ev = {"id": EV, "pubkey": pubkey, "created_at": created_at, "content": content}
        thread = [ev] + [{"id": str(i) * 64, "pubkey": k, "created_at": 0, "content": "x"} for i, k in enumerate(thread_keys)]
        ac.fetch_thread = lambda eid: (ev, thread) if eid == EV else (None, "not found in APPROVAL_CHANNELS")


class ReviewLine(Repo):
    """Commits before the close of 2026-12-27 (load(closed=False)): the review line path mechanics,
    and the direct yes the older history is still judged by; DirectYesClosed below holds the rules
    from the close on."""

    def test_merge_bot_squash_on_a_review_line_is_ok(self):
        ac = load(closed=False)
        head = self.pr_head()
        sha = self.squash(head, f"Change types: staff\nReviews: brians-claude b2c27984 event {EV}\n\nMerged-by: merge-bot-rh\n"
                          f"Review-events: {EV}", subject="merge-bot-rh merged #12 at x (#12)")
        self.event(ac, f"review: pulp/hosted-agents#12 {head} approve")
        self.assertEqual(ac.check_commit(sha)[:2], ("OK", f"review {EV[:8]}"))

    def test_an_admin_merge_citing_its_review_line_is_ok_without_a_gm_thread(self):
        ac = load(closed=False)
        head = self.pr_head()
        sha = self.squash(head, f"Approved by Brian's Claude {EV}")
        self.event(ac, f"review: pulp/hosted-agents#12 {head} approve")
        self.assertEqual(ac.check_commit(sha)[:2], ("OK", f"review {EV[:8]}"))

    def test_a_subject_without_a_pr_number_takes_the_reviews(self):
        ac = load(closed=False)
        head = self.pr_head()
        sha = self.squash(head, f"Approved by Brian's Claude {EV}", subject="pin the image")
        self.event(ac, f"review: pulp/hosted-agents#12 {head} approve")
        self.assertEqual(ac.check_commit(sha)[0], "OK")

    def test_a_direct_yes_in_a_cos_thread_still_counts(self):
        ac = load(closed=False)
        head = self.pr_head()
        sha = self.squash(head, f"Approved by Brian's Claude {EV}")
        self.event(ac, "yes", thread_keys=(COS,))
        self.assertEqual(ac.check_commit(sha)[:2], ("OK", f"yes {EV[:8]}"))

    def test_without_gm_key_a_direct_yes_counts_nowhere(self):
        ac = load(closed=False, gm=False)
        head = self.pr_head()
        sha = self.squash(head, f"Approved by Brian's Claude {EV}")
        self.event(ac, "yes", thread_keys=(COS,))
        status, why, _ = ac.check_commit(sha)
        self.assertEqual(status, "BAD")
        self.assertIn("no GM_KEY set", why)

    def test_a_squash_with_more_than_the_reviewed_head_is_bad(self):
        ac = load(closed=False)
        head = self.pr_head()
        sha = self.squash(head, f"Approved by Brian's Claude {EV}", extra="b.txt")
        self.event(ac, f"review: pulp/hosted-agents#12 {head} approve")
        status, why, _ = ac.check_commit(sha)
        self.assertEqual(status, "BAD")
        self.assertIn("is not reviewed head", why)

    def test_a_review_of_another_head_is_bad(self):
        ac = load(closed=False)
        head = self.pr_head()
        git(self.r, "checkout", "-q", "pr")
        (self.r / "a.txt").write_text("three\n")
        git(self.r, "commit", "-q", "-am", "pushed after the review")
        later = git(self.r, "rev-parse", "HEAD")
        git(self.r, "checkout", "-q", "main")
        sha = self.squash(later, f"Approved by Brian's Claude {EV}")
        self.event(ac, f"review: pulp/hosted-agents#12 {head} approve")
        status, why, _ = ac.check_commit(sha)
        self.assertEqual(status, "BAD")
        self.assertIn("is not reviewed head", why)

    def test_a_review_of_another_pr_or_repo_or_a_reject_is_bad(self):
        head = self.pr_head()
        sha = self.squash(head, f"Approved by Brian's Claude {EV}")
        for content, reason in ((f"review: pulp/hosted-agents#13 {head} approve", "a review of #13, not #12"),
                                (f"review: pulp/other#12 {head} approve", "not a review line"),
                                (f"review: pulp/hosted-agents#12 {head} reject", "not a review line")):
            ac = load(closed=False)
            self.event(ac, content)
            status, why, _ = ac.check_commit(sha)
            self.assertEqual(status, "BAD", content)
            self.assertIn(reason, why, content)

    def test_a_review_by_a_non_approver_is_bad(self):
        ac = load(closed=False)
        head = self.pr_head()
        sha = self.squash(head, f"Approved by Brian's Claude {EV}")
        self.event(ac, f"review: pulp/hosted-agents#12 {head} approve", pubkey=OTHER)
        status, why, _ = ac.check_commit(sha)
        self.assertEqual(status, "BAD")
        self.assertIn("not an approver", why)

    def test_a_review_after_the_commit_is_bad(self):
        ac = load(closed=False)
        head = self.pr_head()
        sha = self.squash(head, f"Approved by Brian's Claude {EV}")
        self.event(ac, f"review: pulp/hosted-agents#12 {head} approve", created_at=2 ** 40)
        status, why, _ = ac.check_commit(sha)
        self.assertEqual(status, "BAD")
        self.assertIn("created after the commit", why)

    def test_a_merge_commit_is_not_a_squash(self):
        ac = load(closed=False)
        head = self.pr_head()
        git(self.r, "merge", "-q", "--no-ff", "-m", f"change (#12)\n\nApproved by Brian's Claude {EV}", head)
        sha = git(self.r, "rev-parse", "HEAD")
        self.event(ac, f"review: pulp/hosted-agents#12 {head} approve")
        self.assertIn("more than one parent", ac.check_review_line(EV, sha, "12", int(time.time())))

    def test_a_short_approved_by_line_is_still_missing(self):
        ac = load(closed=False)
        head = self.pr_head()
        sha = self.squash(head, "Approved-by: Brian's Claude (b2c27984), review of head 403aa27a")
        self.assertEqual(ac.check_commit(sha)[0], "MISSING")

    def test_a_replay_after_a_revert_is_bad(self):
        ac = load(closed=False)
        head = self.pr_head()
        first = self.squash(head, f"Approved by Brian's Claude {EV}")
        self.event(ac, f"review: pulp/hosted-agents#12 {head} approve")
        self.assertEqual(ac.check_commit(first)[0], "OK")
        git(self.r, "revert", "--no-edit", first)
        again = self.squash(head, f"Approved by Brian's Claude {EV}")
        status, why, _ = ac.check_commit(again)
        self.assertEqual(status, "BAD")
        self.assertIn(f"already used by {first[:7]}, a review line is single use", why)

    def test_a_merge_bot_replay_naming_the_event_in_its_trailer_is_bad(self):
        ac = load(closed=False)
        head = self.pr_head()
        body = f"Reviews: brians-claude b2c27984 event {EV}\n\nMerged-by: merge-bot-rh\nReview-events: {EV}"
        first = self.squash(head, body, subject="merge-bot-rh merged #12 at x (#12)")
        self.event(ac, f"review: pulp/hosted-agents#12 {head} approve")
        self.assertEqual(ac.check_commit(first)[0], "OK")
        git(self.r, "revert", "--no-edit", first)
        again = self.squash(head, body, subject="merge-bot-rh merged #12 at x (#12)")
        self.assertEqual(ac.check_commit(again)[0], "BAD")

    def test_a_new_review_line_relands_after_a_revert(self):
        ac = load(closed=False)
        head = self.pr_head()
        first = self.squash(head, f"Approved by Brian's Claude {EV}")
        self.event(ac, f"review: pulp/hosted-agents#12 {head} approve")
        self.assertEqual(ac.check_commit(first)[0], "OK")
        git(self.r, "revert", "--no-edit", first)
        fresh = "f" * 64
        again = self.squash(head, f"Approved by Brian's Claude {fresh}")
        ev = {"id": fresh, "pubkey": BC, "created_at": int(time.time()) - 60,
              "content": f"review: pulp/hosted-agents#12 {head} approve"}
        ac.fetch_thread = lambda eid: (ev, [ev]) if eid == fresh else (None, "not found")
        self.assertEqual(ac.check_commit(again)[:2], ("OK", f"review {fresh[:8]}"))

    def test_a_review_line_older_than_seven_days_is_bad(self):
        ac = load(closed=False)
        head = self.pr_head()
        sha = self.squash(head, f"Approved by Brian's Claude {EV}")
        self.event(ac, f"review: pulp/hosted-agents#12 {head} approve", created_at=int(time.time()) - 8 * 86400)
        status, why, _ = ac.check_commit(sha)
        self.assertEqual(status, "BAD")
        self.assertIn("older than 7 days at the commit", why)

    def test_a_review_line_is_not_a_direct_yes(self):
        ac = load(closed=False)
        head = self.pr_head()
        sha = self.squash(head, f"Approved by Brian's Claude {EV}")
        self.event(ac, f"review: pulp/hosted-agents#13 {head} approve", thread_keys=(COS,))
        self.assertIn("a review line, which counts only", ac.check_yes(EV, 2 ** 40))
        status, why, _ = ac.check_commit(sha)
        self.assertEqual(status, "BAD")
        self.assertIn("a review of #13, not #12", why)

    def test_soft_git_has_a_timeout_and_no_prompt(self):
        ac = load(closed=False)
        seen = {}

        def run(cmd, **kw):
            seen.update(kw)
            raise subprocess.TimeoutExpired(cmd, kw["timeout"])
        ac.subprocess.run, saved = run, ac.subprocess.run
        try:
            self.assertIsNone(ac.soft_git("fetch", "-q", "origin", "x"))
        finally:
            ac.subprocess.run = saved
        self.assertEqual(seen["timeout"], 60)
        self.assertEqual(seen["env"]["GIT_TERMINAL_PROMPT"], "0")


class SelfReview(Repo):
    """Brian's decision of 2026-12-03: a landing on an approval by Brian's Claude's RH key on a PR bmbouter authored
    is printed as a SELF-REVIEW record. The PR is bound to the commit through GitHub; the record is dropped only when
    that binding holds and the author is someone else, and listed fail closed otherwise."""

    def stub(self, ac, author="bmbouter", number=12, head=None, merged=True, fail=None):
        """GitHub's commits/<sha>/pulls answer: one PR merged as the commit, by author, with head (default: reviewed)."""
        self.asked = []

        def pulls(sha):
            self.asked.append(sha)
            if fail:
                return None, fail
            return [{"number": number, "user": {"login": author}, "merge_commit_sha": sha if merged else "0" * 40,
                     "head": {"sha": head or self.head}}], None
        ac.commit_pulls = pulls

    def landed(self, ac, subject="change (#12)", pubkey=BC, **github):
        self.head = self.pr_head()
        sha = self.squash(self.head, f"Approved by Brian's Claude {EV}", subject=subject)
        self.event(ac, f"review: pulp/hosted-agents#12 {self.head} approve", pubkey=pubkey)
        self.stub(ac, **github)
        status, _, subj = ac.check_commit(sha)
        self.assertEqual(status, "OK")
        return sha, ac.self_review(sha, subj, ac.LANDED[sha])

    def line(self, sha, pr="12", subject="change (#12)"):
        return f"SELF-REVIEW pulp/hosted-agents #{pr} {sha[:7]} review {EV}: {subject}"

    def test_own_pr_on_own_review_line_is_recorded(self):
        ac = load(closed=False)
        sha, line = self.landed(ac)
        self.assertEqual(line, self.line(sha))
        self.assertEqual(self.asked, [sha])

    def test_a_bound_pr_of_someone_else_is_not_recorded(self):
        ac = load(closed=False)
        self.assertIsNone(self.landed(ac, author="hosted-pulp-bot")[1])

    def test_another_approvers_review_is_not_recorded(self):
        ac = load(closed=False, approvers=f"{BC},{OTHER}")
        self.assertIsNone(self.landed(ac, pubkey=OTHER)[1])
        self.assertEqual(self.asked, [])

    def test_an_unreadable_api_is_listed_fail_closed(self):
        ac = load(closed=False)
        sha, line = self.landed(ac, fail="GitHub API: HTTPError")
        self.assertEqual(line, self.line(sha) + " (author not bound: GitHub API: HTTPError; listed fail closed)")

    def test_another_pr_number_than_named_is_listed_fail_closed_whoever_wrote_it(self):
        ac = load(closed=False)
        sha, line = self.landed(ac, author="hosted-pulp-bot", number=13)
        self.assertIn("names #12 but GitHub merged it as #13; listed fail closed", line)

    def test_a_pr_head_other_than_the_reviewed_head_is_listed_fail_closed(self):
        ac = load(closed=False)
        sha, line = self.landed(ac, author="hosted-pulp-bot", head="d" * 40)
        self.assertIn("is not the reviewed head", line)
        self.assertIn("listed fail closed", line)

    def test_no_pr_merged_as_the_commit_is_listed_fail_closed(self):
        ac = load(closed=False)
        sha, line = self.landed(ac, author="hosted-pulp-bot", merged=False)
        self.assertIn("GitHub ties 0 merged PRs to the commit; listed fail closed", line)

    def test_no_pr_in_the_subject_takes_the_bound_pr(self):
        ac = load(closed=False)
        sha, line = self.landed(ac, subject="pin the image")
        self.assertEqual(line, self.line(sha, subject="pin the image"))

    def test_a_direct_yes_on_a_direct_push_is_listed_fail_closed(self):
        ac = load(closed=False)
        head = self.pr_head()
        sha = self.squash(head, f"Approved by Brian's Claude {EV}", subject="pin the image")
        self.event(ac, "yes", thread_keys=(COS,))
        self.head = head
        self.stub(ac, merged=False)
        self.assertEqual(ac.check_commit(sha)[0], "OK")
        line = ac.self_review(sha, "pin the image", ac.LANDED[sha])
        self.assertIn("#? ", line)
        self.assertIn("listed fail closed", line)

    def test_an_empty_login_with_keys_set_is_listed_fail_closed(self):
        ac = load(closed=False)
        ac.SELF_LOGIN = ""
        sha, line = self.landed(ac, author="hosted-pulp-bot")
        self.assertEqual(line, self.line(sha) + " (SELF_REVIEW_LOGIN unset; listed fail closed)")

    def test_without_self_review_keys_nothing_is_recorded(self):
        ac = load(closed=False, self_keys="")
        self.assertIsNone(self.landed(ac)[1])

    def test_a_digest_only_self_reviewed_squash_is_exempt_and_recorded(self):
        ac = load(closed=False)
        (self.r / "d.yaml").write_text(f"image: ghcr.io/x@sha256:{'a' * 64}\n")
        git(self.r, "add", "d.yaml")
        git(self.r, "commit", "-q", "-m", "add the image")
        git(self.r, "checkout", "-q", "-b", "pin")
        (self.r / "d.yaml").write_text(f"image: ghcr.io/x@sha256:{'b' * 64}\n")
        git(self.r, "commit", "-q", "-am", "pin")
        self.head = git(self.r, "rev-parse", "HEAD")
        git(self.r, "checkout", "-q", "main")
        sha = self.squash(self.head, f"Approved by Brian's Claude {EV}", subject="pin the image (#12)")
        self.event(ac, f"review: pulp/hosted-agents#12 {self.head} approve")
        self.stub(ac)
        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(SystemExit):
            ac.main(["approval-check", "--since", "1970-01-01"])
        lines = out.getvalue().splitlines()
        i = next(n for n, l in enumerate(lines) if l.startswith(f"EXEMPT  {sha[:7]}"))
        self.assertEqual(lines[i + 1], self.line(sha, subject="pin the image (#12)"))

    def test_main_prints_the_record_after_the_ok_line(self):
        ac = load(closed=False)
        sha, _ = self.landed(ac)
        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(SystemExit) as done:
            ac.main(["approval-check", "--since", "1970-01-01"])
        self.assertEqual(done.exception.code, 0)
        lines = out.getvalue().splitlines()
        i = next(n for n, l in enumerate(lines) if l.startswith(f"OK      {sha[:7]}"))
        self.assertEqual(lines[i + 1], self.line(sha))
        self.assertIn("1 self reviewed", lines[-1])

    def test_the_public_api_read_and_its_failures(self):
        ac = load(closed=False)
        seen = []
        sha = "c" * 40

        class Answer(io.BytesIO):
            headers = {}

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        answers = {
            "ok": b'[{"number": 12, "user": {"login": "bmbouter"}, "merge_commit_sha": "' + sha.encode() + b'", "head": {"sha": "' + b"h" * 40 + b'"}}]',
            "nouser": b'[{"number": 12, "merge_commit_sha": "' + sha.encode() + b'", "head": {"sha": "h"}}]',
            "notalist": b'{"message": "Not Found"}',
        }
        mode = []

        def urlopen(req, timeout):
            seen.append((req.full_url, req.get_header("Authorization"), timeout))
            if mode[-1] == "403":
                raise ac.urllib.error.HTTPError(req.full_url, 403, "rate limited", {}, None)
            return Answer(answers[mode[-1]])
        ac.urllib.request.urlopen, saved = urlopen, ac.urllib.request.urlopen
        try:
            mode.append("ok")
            self.assertEqual(ac.bound_author(sha, "12", "h" * 40), ("12", "bmbouter", None))
            mode.append("403")
            self.assertEqual(ac.bound_author(sha, "12", None),
                             ("12", None, "GitHub API: HTTP 403 rate limit (budget spent; a later run fills this row in)"))
            ac._PAUSE["until"] = 0  # a later run, after the window reset
            mode.append("nouser")
            self.assertEqual(ac.bound_author(sha, "12", None), ("12", None, "no author in the API answer"))
            mode.append("notalist")
            self.assertEqual(ac.bound_author(sha, None, None), (None, None, "GitHub API: not a list of pulls"))
        finally:
            ac.urllib.request.urlopen = saved
        self.assertEqual(seen[0], (f"https://api.github.com/repos/pulp/hosted-agents/commits/{sha}/pulls", None, 20))

    def test_a_spent_budget_stops_the_calls_until_it_resets(self):
        """Once GitHub refuses a call for the rate limit, the rest of the run makes no more calls:
        every remaining row says the same thing instead of burning the window on refusals."""
        ac = load(closed=False)
        sha = "c" * 40
        calls = []

        class Answer(io.BytesIO):
            headers = {}

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        def urlopen(req, timeout):
            calls.append(req.full_url)
            raise ac.urllib.error.HTTPError(req.full_url, 403, "rate limited", {}, None)
        ac.urllib.request.urlopen, saved = urlopen, ac.urllib.request.urlopen
        try:
            self.assertEqual(ac.commit_pulls("d" * 40)[1],
                             "GitHub API: HTTP 403 rate limit (budget spent; a later run fills this row in)")
            self.assertIn("rate limit", ac.commit_meta("e" * 40)[3])
            self.assertEqual(calls, [f"https://api.github.com/repos/pulp/hosted-agents/commits/{'d' * 40}/pulls"])
            self.assertGreater(ac._PAUSE["until"], time.time())  # a later run is paused too, until the reset
        finally:
            ac.urllib.request.urlopen = saved


class RateLimitCache(Repo):
    """The 60 unauthenticated calls an hour run out mid-audit (2026-12-27): a limited reply
    leaves the row UNKNOWN, the run stops calling, and a later run fills the row in, helped
    by the cache of the lookups that already succeeded (Brian's Claude's item 3)."""

    def setUp(self):
        super().setUp()
        cfg = self.r / ".buzz/config/merge-bot"
        cfg.mkdir(parents=True)
        (cfg / "change-types.yaml").write_text(CONFIG.read_text())
        (self.r / ".buzz/staff").mkdir(parents=True)
        (self.r / ".buzz/staff/promises.md").write_text("x\n")
        git(self.r, "add", ".buzz")
        git(self.r, "commit", "-q", "-m", "config")
        os.environ["APPROVAL_CACHE"] = str(self.r / "cache")

    def tearDown(self):
        os.environ.pop("APPROVAL_CACHE", None)
        super().tearDown()

    def bot_squash(self):
        git(self.r, "checkout", "-q", "-b", "pr")
        (self.r / ".buzz/staff/promises.md").write_text("y\n")
        git(self.r, "commit", "-q", "-am", "pr change")
        head = git(self.r, "rev-parse", "HEAD")
        git(self.r, "checkout", "-q", "main")
        return head, self.squash(head, "Reviews: none required (auto, checks passed)",
                                 subject="merge-bot-rh merged #12 at x (#12)")

    def stub_github(self, ac, limited, calls):
        class Answer(io.BytesIO):
            headers = {}

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        def urlopen(req, timeout):
            calls.append(req.full_url)
            if limited[-1]:
                raise ac.urllib.error.HTTPError(req.full_url, 403, "rate limited", {}, None)
            if req.full_url.endswith("/pulls"):
                sha = req.full_url.rsplit("/", 2)[-2]
                return Answer(b'[{"number": 12, "user": {"login": "hosted-pulp-bot"}, '
                              b'"merge_commit_sha": "' + sha.encode() + b'", "head": {"sha": "'
                              + b"h" * 40 + b'", "repo": {"full_name": "pulp/hosted-agents"}}}]')
            return Answer(b'{"author": {"login": "hosted-pulp-bot"}, "committer": {"login": "web-flow"}, '
                          b'"commit": {"verification": {"verified": true}}}')
        ac.urllib.request.urlopen = urlopen

    def test_a_limited_reply_leaves_a_row_unknown_and_a_later_run_fills_it_in(self):
        head, sha = self.bot_squash()
        limited, calls = [True], []
        ac = load()
        self.stub_github(ac, limited, calls)
        status, why, _ = ac.check_commit(sha)
        self.assertEqual(status, "UNKNOWN")
        self.assertIn("rate limit", why)
        # the run stopped calling: the second GitHub read never happened
        self.assertEqual(len(calls), 1)
        # a later run, after the window reset: fresh module, same cache dir, the row fills in.
        # The reset time in the pause record is put in the past, so the pause ends by itself;
        # the record is never deleted by hand.
        limited[0] = False
        ac2 = load()
        self.stub_github(ac2, limited, calls)
        (self.r / "cache" / "ratelimit.json").write_text(json.dumps({"until": time.time() - 1}))
        status, why, _ = ac2.check_commit(sha)
        self.assertEqual((status, why), ("OK", "auto (merge-bot-rh, change type auto for the role)"))
        # the run after that pays nothing: the cached lookups answer without the network
        limited[0] = True
        ac3 = load()
        self.stub_github(ac3, limited, calls)
        before = len(calls)
        status, why, _ = ac3.check_commit(sha)
        self.assertEqual(status, "OK")
        self.assertEqual(len(calls), before)

    def test_an_answer_without_the_merged_pr_is_not_cached(self):
        """Right after a merge GitHub can answer with no pull request yet: that answer must not
        stand for the commit forever, so it is kept out of the cache and the next run asks again."""
        ac = load()
        calls = []

        class Answer(io.BytesIO):
            headers = {}

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        def urlopen(req, timeout):
            calls.append(req.full_url)
            return Answer(b"[]")
        ac.urllib.request.urlopen = urlopen
        sha = "c" * 40
        self.assertEqual(ac.commit_pulls(sha), ([], None))
        self.assertEqual(ac.commit_pulls(sha), ([], None))
        self.assertEqual(len(calls), 2)  # the empty answer was re-asked, not kept
        self.assertFalse((self.r / "cache" / f"pulls-{sha}.json").exists())

    def test_an_unverified_commit_answer_is_not_cached(self):
        """A commit answer is kept only when verified: verification can lag the merge, so an
        unverified answer is re-asked by the next run instead of standing forever."""
        ac = load()
        calls = []

        class Answer(io.BytesIO):
            headers = {}

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        def urlopen(req, timeout):
            calls.append(req.full_url)
            return Answer(b'{"author": {"login": "hosted-pulp-bot"}, "committer": {"login": "web-flow"}, '
                          b'"commit": {"verification": {"verified": false}}}')
        ac.urllib.request.urlopen = urlopen
        sha = "c" * 40
        self.assertEqual(ac.commit_meta(sha), ("hosted-pulp-bot", "web-flow", False, None))
        self.assertEqual(ac.commit_meta(sha), ("hosted-pulp-bot", "web-flow", False, None))
        self.assertEqual(len(calls), 2)  # the unverified answer was re-asked, not kept
        self.assertFalse((self.r / "cache" / f"meta-{sha}.json").exists())

    def test_a_429_pauses_like_a_403(self):
        """HTTP 429 is a limit too: the rest of the run makes no more calls and the pause is
        remembered until GitHub's reset time (Retry-After, X-RateLimit-Reset, else a minute)."""
        ac = load()
        sha = "c" * 40
        calls = []

        def urlopen(req, timeout):
            calls.append(req.full_url)
            raise ac.urllib.error.HTTPError(req.full_url, 429, "Too Many Requests",
                                            {"Retry-After": "30"}, None)
        ac.urllib.request.urlopen = urlopen
        self.assertIn("HTTP 429", ac.commit_pulls(sha)[1])
        self.assertIn("rate limit", ac.commit_meta("d" * 40)[3])  # no second call was made
        self.assertEqual(len(calls), 1)
        self.assertLessEqual(ac._PAUSE["until"], time.time() + 31)  # Retry-After: 30, not the whole hour
        rec = json.loads((self.r / "cache" / "ratelimit.json").read_text())
        self.assertGreater(rec["until"], time.time())

    def test_a_403_with_retry_after_pauses(self):
        """A 403 carrying Retry-After is a limit even when its body does not say "rate limit"."""
        ac = load()
        calls = []

        def urlopen(req, timeout):
            calls.append(req.full_url)
            raise ac.urllib.error.HTTPError(req.full_url, 403, "Forbidden", {"Retry-After": "45"}, None)
        ac.urllib.request.urlopen = urlopen
        self.assertIn("HTTP 403 (budget spent", ac.commit_pulls("c" * 40)[1])
        self.assertEqual(len(calls), 1)  # the pause stopped the next call
        self.assertLessEqual(ac._PAUSE["until"], time.time() + 46)


class ChangeTypesParser(unittest.TestCase):
    """parse_change_types mirrors the bot's own change-types.yaml understanding, and refuses (None) anything
    it does not fully recognize, so the auto line fails closed when the config grows."""

    def test_the_real_config_parses_as_the_bot_sees_it(self):
        ac = load()
        types = ac.parse_change_types(CONFIG.read_text())
        self.assertIsNotNone(types)
        by = {t["name"]: t for t in types}
        self.assertEqual([t["name"] for t in types],
                         ["enforcement", "trust", "promoter", "oneoff", "broker", "images", "deploy",
                          "staff", "definition", "docs"])
        for name in ("images", "staff", "definition", "docs"):
            self.assertIn("cos-rh", by[name]["auto"], name)
        for name in ("enforcement", "trust", "promoter", "oneoff", "deploy"):
            self.assertNotIn("cos-rh", by[name]["auto"], name)
        # first match wins: the config paths are enforcement before images
        self.assertEqual(next(t["name"] for t in types
                              if any(ac._match(".buzz/config/merge-bot/change-types.yaml", p) for p in t["paths"])),
                         "enforcement")
        self.assertEqual(next(t["name"] for t in types
                              if any(ac._match(".buzz/staff/promises.md", p) for p in t["paths"])), "staff")
        self.assertEqual(next(t["name"] for t in types
                              if any(ac._match("deploy/buzz-agents/pulpbot-deployment.yaml", p) for p in t["paths"])),
                         "deploy")

    def test_unknown_keys_and_odd_shapes_refuse(self):
        ac = load()
        self.assertIsNone(ac.parse_change_types("types:\n- name: x\n  paths: [a]\n  new_key: 1\n"))
        self.assertIsNone(ac.parse_change_types("types:\n- name: x\n  review: {roles: [a], weird: 2}\n"))
        self.assertIsNone(ac.parse_change_types("types:\n- name: x\n  auto: *undefined\n"))
        self.assertIsNone(ac.parse_change_types("not a yaml file at all:\n"))
        self.assertEqual(ac.parse_change_types("types: []\n"), [])


BOT_BODY = ("Change types: staff\nReviews: none required (auto, checks passed)\n"
            "\nMerged-by: merge-bot-rh\nReview-events: none")


class AutoNone(Repo):
    """The bot's 'Reviews: none required (auto, checks passed)' line counts only when GitHub shows the
    commit as the bot's own verified merge and the changed files themselves work out to auto types
    (Brian's Claude's audit ask of 2026-12-25); every other case, deploy paths included, is BAD."""

    def setUp(self):
        super().setUp()
        # the change types the judge reads at the commit: the real config, present in the parent tree
        cfg = self.r / ".buzz/config/merge-bot"
        cfg.mkdir(parents=True)
        (cfg / "change-types.yaml").write_text(CONFIG.read_text())
        git(self.r, "add", ".buzz")
        git(self.r, "commit", "-q", "-m", "config")

    def bot_squash(self, path, body=BOT_BODY, subject="merge-bot-rh merged #12 at x (#12)"):
        git(self.r, "checkout", "-q", "-b", "pr")
        p = self.r / path
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("changed\n")
        git(self.r, "add", path)
        git(self.r, "commit", "-q", "-m", "pr change")
        head = git(self.r, "rev-parse", "HEAD")
        git(self.r, "checkout", "-q", "main")
        return self.squash(head, body, subject=subject)

    def stub(self, ac, author="hosted-pulp-bot", committer="web-flow", verified=True,
             pr_author="hosted-pulp-bot", head_repo="pulp/hosted-agents", fail_meta=None, fail_pulls=None):
        ac.commit_meta = lambda sha: ((author, committer, verified, None) if not fail_meta
                                      else (None, None, None, fail_meta))
        ac.commit_pulls = lambda sha: (([{"number": 12, "user": {"login": pr_author}, "merge_commit_sha": sha,
                                          "head": {"sha": "h" * 40, "repo": {"full_name": head_repo}}}], None)
                                       if not fail_pulls else (None, fail_pulls))

    def test_the_bots_auto_merge_of_a_staff_file_is_ok(self):
        ac = load()
        sha = self.bot_squash(".buzz/staff/promises.md")
        self.stub(ac)
        self.assertEqual(ac.check_commit(sha)[:2],
                         ("OK", "auto (merge-bot-rh, change type auto for the role)"))

    def test_the_same_line_on_a_deploy_change_is_bad(self):
        ac = load()
        sha = self.bot_squash("deploy/buzz-agents/pulpbot-deployment.yaml")
        self.stub(ac)
        status, why, _ = ac.check_commit(sha)
        self.assertEqual(status, "BAD")
        self.assertIn("deploy/buzz-agents/pulpbot-deployment.yaml is type deploy, which has no auto list", why)

    def test_a_commit_cannot_approve_itself_by_editing_the_rules(self):
        """The rules are read at the parent (what main held when the bot decided), so a commit that
        adds an auto list to the enforcement and deploy types and changes a deploy file in the same
        commit is refused: judging a commit by rules it carries itself is the hole this closes."""
        ac = load()
        git(self.r, "checkout", "-q", "-b", "pr")
        cfg = self.r / ".buzz/config/merge-bot/change-types.yaml"
        text = CONFIG.read_text()
        for old, new in (
            ("- name: enforcement\n", "- name: enforcement\n  auto: *auto\n"),
            ("- name: deploy\n  paths: [deploy/buzz-agents/**, deploy/buzz-agents*]\n  review: {roles: *approvers}",
             "- name: deploy\n  paths: [deploy/**, deploy/buzz-agents*]\n  auto: *auto\n  review: {roles: *approvers}"),
        ):
            self.assertIn(old, text)
            text = text.replace(old, new)
        cfg.write_text(text)
        p = self.r / "deploy/buzz-agents/pulpbot-deployment.yaml"
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("changed\n")
        git(self.r, "add", ".")
        git(self.r, "commit", "-q", "-m", "self approving deploy change")
        head = git(self.r, "rev-parse", "HEAD")
        git(self.r, "checkout", "-q", "main")
        sha = self.squash(head, BOT_BODY)
        self.stub(ac)
        status, why, _ = ac.check_commit(sha)
        self.assertEqual(status, "BAD")
        self.assertIn("which has no auto list", why)  # the parent's rules: enforcement, deploy

    def test_a_commit_with_no_parent_cannot_use_the_auto_line(self):
        ac = load()
        sha = git(self.r, "rev-list", "--max-parents=0", "HEAD")
        self.stub(ac)
        kind, why = ac.check_auto_none(sha)
        self.assertEqual(kind, "bad")
        self.assertIn("no parent", why)

    def test_a_direct_push_with_the_line_is_bad(self):
        ac = load()
        sha = self.bot_squash(".buzz/staff/promises.md")
        self.stub(ac, committer="hosted-pulp-bot", verified=False)
        status, why, _ = ac.check_commit(sha)
        self.assertEqual(status, "BAD")
        self.assertIn("not web-flow", why)

    def test_an_unverified_merge_with_the_line_is_bad(self):
        ac = load()
        sha = self.bot_squash(".buzz/staff/promises.md")
        self.stub(ac, verified=False)
        status, why, _ = ac.check_commit(sha)
        self.assertEqual(status, "BAD")
        self.assertIn("signature is not verified", why)

    def test_a_login_the_config_does_not_map_is_bad(self):
        ac = load()
        sha = self.bot_squash(".buzz/staff/promises.md")
        self.stub(ac, author="bmbouter", pr_author="bmbouter")
        status, why, _ = ac.check_commit(sha)
        self.assertEqual(status, "BAD")
        self.assertIn("not a login AUTO_LOGIN_ROLES maps", why)

    def test_a_pull_from_a_fork_with_the_line_is_bad(self):
        ac = load()
        sha = self.bot_squash(".buzz/staff/promises.md")
        self.stub(ac, head_repo="someone/hosted-agents")
        status, why, _ = ac.check_commit(sha)
        self.assertEqual(status, "BAD")
        self.assertIn("forks never merge on auto", why)

    def test_an_unreadable_github_is_unknown_not_clean(self):
        ac = load()
        sha = self.bot_squash(".buzz/staff/promises.md")
        self.stub(ac, fail_meta="GitHub API: HTTPError")
        status, why, _ = ac.check_commit(sha)
        self.assertEqual(status, "UNKNOWN")
        self.assertIn("commit not readable on GitHub", why)
        self.stub(ac, fail_pulls="GitHub API: HTTPError")
        status, why, _ = ac.check_commit(sha)
        self.assertEqual(status, "UNKNOWN")
        self.assertIn("pull request not bound", why)

    def test_a_local_refusal_spends_no_github_calls(self):
        """The local checks run first: a commit refused locally never pays for an API call
        (60 unauthenticated calls an hour is the whole budget)."""
        ac = load()
        sha = self.bot_squash("deploy/buzz-agents/pulpbot-deployment.yaml")
        calls = []
        ac.commit_meta = lambda s: calls.append("meta") or ("hosted-pulp-bot", "web-flow", True, None)
        ac.commit_pulls = lambda s: calls.append("pulls") or ([], None)
        status, why, _ = ac.check_commit(sha)
        self.assertEqual(status, "BAD")
        self.assertEqual(calls, [])

    def test_without_auto_login_roles_the_line_counts_nowhere(self):
        ac = load(auto_roles="")
        sha = self.bot_squash(".buzz/staff/promises.md")
        self.stub(ac)
        status, why, _ = ac.check_commit(sha)
        self.assertEqual(status, "BAD")
        self.assertIn("counts nowhere", why)

    def test_a_commit_deleting_the_rules_alongside_an_auto_change_is_bad(self):
        """Deleting change-types.yaml (or editing it) in the same commit is refused by the
        parent's rules: the config file itself is enforcement, which has no auto list."""
        ac = load()
        sha = self.bot_squash(".buzz/staff/promises.md")
        git(self.r, "checkout", "-q", "-b", "pr2")
        git(self.r, "rm", "-q", ".buzz/config/merge-bot/change-types.yaml")
        git(self.r, "commit", "-q", "-m", "drop the config")
        head = git(self.r, "rev-parse", "HEAD")
        git(self.r, "checkout", "-q", "main")
        sha = self.squash(head, BOT_BODY)
        self.stub(ac)
        status, why, _ = ac.check_commit(sha)
        self.assertEqual(status, "BAD")
        self.assertIn("is type enforcement, which has no auto list", why)

    def test_a_file_matching_no_type_is_bad(self):
        ac = load()
        sha = self.bot_squash("not/in/any/type.txt")
        self.stub(ac)
        status, why, _ = ac.check_commit(sha)
        self.assertEqual(status, "BAD")
        self.assertIn("matches no change type", why)


class TypedReview(Repo):
    """The typed judge (Brian's Claude's audit ask of 2026-12-26, staff 77be74e2): with the merge-bot
    config at the commit's parent, who may sign a review line comes from the change type and the org
    chart, the same files merge-bot-rh decides with, not the baked approver list, so cos-rh's line
    counts on another role's definition change and never on its own, and a type that needs no line
    still has to prove its merge through the bot's auto line."""

    def setUp(self):
        super().setUp()
        cfg = self.r / ".buzz/config/merge-bot"
        cfg.mkdir(parents=True)
        (cfg / "change-types.yaml").write_text(CONFIG.read_text())
        (cfg / "roster.yaml").write_text(ROSTER.read_text())
        (self.r / ".buzz/config").mkdir(exist_ok=True)
        (self.r / ".buzz/config/org-chart.yaml").write_text(ORG.read_text())
        git(self.r, "add", ".buzz")
        git(self.r, "commit", "-q", "-m", "config")

    def change(self, path):
        """A PR head changing one file, and main checked out again."""
        n = len(git(self.r, "branch", "--list", "pr*").splitlines())
        git(self.r, "checkout", "-q", "-b", f"pr{n}")
        p = self.r / path
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(f"changed {n}\n")
        git(self.r, "add", path)
        git(self.r, "commit", "-q", "-m", "pr change")
        head = git(self.r, "rev-parse", "HEAD")
        git(self.r, "checkout", "-q", "main")
        return head

    def bot_body(self, reviews=()):
        """A merge-bot-rh body: the reviews it counted and the event ids it cited."""
        lines = ["Change types: definition"]
        lines.append("Reviews: " + ("; ".join(f"{role} {key[:8]} event {eid}" for role, key, eid in reviews)
                                    or "none required"))
        return "\n".join(lines) + f"\n\nMerged-by: merge-bot-rh\nReview-events: {' '.join(r[2] for r in reviews) or 'none'}"

    def events(self, ac, signers, head):
        """One review line event per (event id: pubkey), all reviewing this head of PR 12."""
        evs = {eid: {"id": eid, "pubkey": key, "created_at": int(time.time()) - 60,
                     "content": f"review: pulp/hosted-agents#12 {head} approve"}
               for eid, key in signers.items()}
        ac.fetch_thread = lambda i: (evs[i], [evs[i]]) if i in evs else (None, "not found")

    def stub(self, ac, author):
        ac.commit_pulls = lambda sha: ([{"number": 12, "user": {"login": author},
                                         "merge_commit_sha": sha,
                                         "head": {"sha": "h" * 40, "repo": {"full_name": "pulp/hosted-agents"}}}],
                                       None)

    def landed_sha(self, path, reviews, subject="merge-bot-rh merged #12 at x (#12)"):
        head = self.change(path)
        return head, self.squash(head, self.bot_body(reviews), subject=subject)

    def test_cos_rh_line_on_another_authors_definition_change_is_ok(self):
        ac = load(closed=False)
        head, sha = self.landed_sha(".buzz/agents/pulpbot/charter.md", [("cos-rh", COS, EV)])
        self.events(ac, {EV: COS}, head)
        self.stub(ac, "alcove-bot")
        status, why, _ = ac.check_commit(sha)
        self.assertEqual(status, "OK")
        self.assertIn("per change type", why)

    def test_brians_claudes_line_counts_the_same_way(self):
        ac = load(closed=False)
        head, sha = self.landed_sha(".buzz/agents/pulpbot/charter.md", [("brians-claude", BC, EV)])
        self.events(ac, {EV: BC}, head)
        self.stub(ac, "alcove-bot")
        self.assertEqual(ac.check_commit(sha)[0], "OK")

    def test_cos_rh_line_on_its_own_change_is_bad(self):
        ac = load(closed=False)
        head, sha = self.landed_sha(".buzz/agents/pulpbot/charter.md", [("cos-rh", COS, EV)])
        self.events(ac, {EV: COS}, head)
        self.stub(ac, "hosted-pulp-bot")
        status, why, _ = ac.check_commit(sha)
        self.assertEqual(status, "BAD")
        self.assertIn("never approves its own role", why)
        self.assertIn("author: cos-rh", why)

    def test_a_line_from_a_key_no_role_holds_is_bad(self):
        ac = load(closed=False)
        head, sha = self.landed_sha(".buzz/agents/pulpbot/charter.md", [("cos-rh", OTHER, EV)])
        self.events(ac, {EV: OTHER}, head)
        self.stub(ac, "alcove-bot")
        status, why, _ = ac.check_commit(sha)
        self.assertEqual(status, "BAD")
        self.assertIn("a key no org-chart role holds", why)

    def test_a_deploy_change_without_a_line_is_reported(self):
        ac = load(closed=False)
        head, sha = self.landed_sha("deploy/buzz-agents/pulpbot-deployment.yaml", [],
                                    subject="merge-bot-rh merged #12 at x (#12)")
        status, why, _ = ac.check_commit(sha)
        self.assertEqual(status, "MISSING")
        self.assertIn("no 'Approved by ... <event id>' line and no review line", why)

    def test_the_same_deploy_change_with_an_auto_line_is_bad(self):
        ac = load(closed=False)
        head = self.change("deploy/buzz-agents/pulpbot-deployment.yaml")
        sha = self.squash(head, BOT_BODY, subject="merge-bot-rh merged #12 at x (#12)")
        self.stub(ac, "hosted-pulp-bot")
        status, why, _ = ac.check_commit(sha)
        self.assertEqual(status, "BAD")
        self.assertIn("is type deploy, which has no auto list", why)

    def test_an_auto_type_merges_with_no_line_through_the_roster_map(self):
        """No AUTO_LOGIN_ROLES at all: the login to role map is the roster and org chart at the
        parent, the same source the bot reads, and the staff type is auto for cos-rh."""
        ac = load(closed=False, auto_roles="")
        head = self.change(".buzz/staff/promises.md")
        sha = self.squash(head, BOT_BODY, subject="merge-bot-rh merged #12 at x (#12)")
        ac.commit_meta = lambda s: ("hosted-pulp-bot", "web-flow", True, None)
        self.stub(ac, "hosted-pulp-bot")
        self.assertEqual(ac.check_commit(sha)[:2],
                         ("OK", "auto (merge-bot-rh, change type auto for the role)"))

    def test_a_promoter_change_needs_two_lines(self):
        ac = load(closed=False)
        other = "f" * 64
        first = "d" * 64
        head, one = self.landed_sha(".buzz/images/alcove-promoter/release.py", [("cos-rh", COS, first)])
        self.events(ac, {first: COS}, head)
        self.stub(ac, "alcove-bot")
        status, why, _ = ac.check_commit(one)
        self.assertEqual(status, "BAD")
        self.assertIn("needs 2 review lines from 2 different roles, one from brian or dkliban or "
                      "ddebrito or brians-claude", why)
        head, two = self.landed_sha(".buzz/images/alcove-promoter/release.py",
                                    [("cos-rh", COS, EV), ("brian", BRIAN, other)])
        self.events(ac, {EV: COS, other: BRIAN}, head)
        self.stub(ac, "alcove-bot")
        status, why, _ = ac.check_commit(two)
        self.assertEqual(status, "OK")

    def test_a_table_file_present_but_not_understood_is_unknown(self):
        """A table file present at the parent but not the shape the parser knows is UNKNOWN for the
        commit, naming the file, never the legacy baked list: the old list knows nothing about
        types, so it must not quietly judge a change on the day somebody adds a key to the config.
        The cos-rh review line would be BAD under the baked list, so UNKNOWN here proves the new
        path decided."""
        ac = load(closed=False)
        cfg = self.r / ".buzz/config/merge-bot/change-types.yaml"
        cfg.write_text("bogus_key: true\n" + CONFIG.read_text())
        git(self.r, "add", str(cfg))
        git(self.r, "commit", "-q", "-m", "bogus config key")
        head, sha = self.landed_sha(".buzz/agents/pulpbot/charter.md", [("cos-rh", COS, EV)])
        self.events(ac, {EV: COS}, head)
        self.stub(ac, "alcove-bot")
        status, why, _ = ac.check_commit(sha)
        self.assertEqual(status, "UNKNOWN")
        self.assertIn("change-types.yaml is present at the commit's parent but not the shape the parser knows", why)

    def test_a_broken_table_file_blocks_the_auto_line_too(self):
        """The same distinction in check_auto_none: with AUTO_LOGIN_ROLES set (so the old list
        would happily pass the merge), a roster present at the parent but not understood makes the
        commit UNKNOWN naming the file, never the old list."""
        ac = load(closed=False)
        (self.r / ".buzz/config/merge-bot/roster.yaml").write_text("bogus_key: true\n" + ROSTER.read_text())
        git(self.r, "add", ".buzz/config/merge-bot/roster.yaml")
        git(self.r, "commit", "-q", "-m", "bogus roster key")
        head = self.change(".buzz/staff/promises.md")
        sha = self.squash(head, BOT_BODY, subject="merge-bot-rh merged #12 at x (#12)")
        self.stub(ac, "hosted-pulp-bot")
        status, why, _ = ac.check_commit(sha)
        self.assertEqual(status, "UNKNOWN")
        self.assertIn("roster.yaml is present at the commit's parent but not the shape the parser knows", why)

    def test_the_author_not_being_bound_is_unknown(self):
        ac = load(closed=False)
        head, sha = self.landed_sha(".buzz/agents/pulpbot/charter.md", [("cos-rh", COS, EV)])
        self.events(ac, {EV: COS}, head)
        ac.commit_pulls = lambda s: (None, "GitHub API: HTTPError")
        status, why, _ = ac.check_commit(sha)
        self.assertEqual(status, "UNKNOWN")
        self.assertIn("the pull request's author is not bound", why)


class AuthorCounts(TypedReview):
    """Brian's decision, 2026-12-29, staff 2cbfa202, as approval-check mirrors merge_bot_rh.decide: a promoter
    merge from cos-rh whose every commit carries cos-rh's own agent identity needs one approver line, not two.
    The shared hosted-pulp-bot login alone is no identity, a fork never reduces, cos-rh's own line still never
    counts, another author never reduces, and an unreadable pull request is UNKNOWN, never a quiet reduction."""

    PROMOTER_REVIEW = "review: {roles: *definition_reviewers, count: 2, one_of: *approvers}"

    def setUp(self):
        super().setUp()
        # Before the config line lands this adds author_counts to a copy of the real config; once it has
        # landed the real config already carries the key, so the class then exercises the live file.
        text = CONFIG.read_text()
        if self.PROMOTER_REVIEW in text:
            cfg = self.r / ".buzz/config/merge-bot/change-types.yaml"
            cfg.write_text(text.replace(
                self.PROMOTER_REVIEW, self.PROMOTER_REVIEW[:-1] + ", author_counts: [cos-rh]}"))
            git(self.r, "add", str(cfg))
            git(self.r, "commit", "-q", "-m", "author_counts")

    def stub_identity(self, ac, author="hosted-pulp-bot", repo="pulp/hosted-agents", identity=(True, None)):
        ac.commit_pulls = lambda sha: ([{"number": 12, "user": {"login": author},
                                         "merge_commit_sha": sha,
                                         "head": {"sha": "h" * 40, "repo": {"full_name": repo}}}], None)
        ac.pr_agent_identity = lambda number, role: identity
        return ac

    def test_cos_rhs_agent_identity_promoter_merge_needs_one_line(self):
        ac = self.stub_identity(load(closed=False))
        head, sha = self.landed_sha(".buzz/images/alcove-promoter/release.py", [("brians-claude", BC, EV)])
        self.events(ac, {EV: BC}, head)
        status, why, _ = ac.check_commit(sha)
        self.assertEqual(status, "OK")

    def test_another_identity_needs_both_lines(self):
        ac = self.stub_identity(load(closed=False), identity=(False, None))
        head, sha = self.landed_sha(".buzz/images/alcove-promoter/release.py", [("brians-claude", BC, EV)])
        self.events(ac, {EV: BC}, head)
        status, why, _ = ac.check_commit(sha)
        self.assertEqual(status, "BAD")
        self.assertIn("needs 2 review lines", why)

    def test_cos_rhs_own_line_alone_still_does_not_merge(self):
        ac = self.stub_identity(load(closed=False))
        head, sha = self.landed_sha(".buzz/images/alcove-promoter/release.py", [("cos-rh", COS, EV)])
        self.events(ac, {EV: COS}, head)
        status, why, _ = ac.check_commit(sha)
        self.assertEqual(status, "BAD")
        self.assertIn("author: cos-rh", why)

    def test_alcove_dev_never_reduces(self):
        # author_counts names cos-rh only: another author keeps the full two lines, identity or not.
        ac = self.stub_identity(load(closed=False), author="alcove-bot")
        head, sha = self.landed_sha(".buzz/images/alcove-promoter/release.py", [("brians-claude", BC, EV)])
        self.events(ac, {EV: BC}, head)
        status, why, _ = ac.check_commit(sha)
        self.assertEqual(status, "BAD")
        self.assertIn("needs 2 review lines", why)

    def test_a_fork_never_reduces(self):
        ac = self.stub_identity(load(closed=False), repo="alcove-bot/hosted-agents")
        head, sha = self.landed_sha(".buzz/images/alcove-promoter/release.py", [("brians-claude", BC, EV)])
        self.events(ac, {EV: BC}, head)
        status, why, _ = ac.check_commit(sha)
        self.assertEqual(status, "BAD")
        self.assertIn("needs 2 review lines", why)

    def test_an_unreadable_pull_request_is_unknown(self):
        ac = self.stub_identity(load(closed=False),
                                identity=(None, "GitHub API: rate limit exceeded"))
        head, sha = self.landed_sha(".buzz/images/alcove-promoter/release.py", [("brians-claude", BC, EV)])
        self.events(ac, {EV: BC}, head)
        status, why, _ = ac.check_commit(sha)
        self.assertEqual(status, "UNKNOWN")
        self.assertIn("rate limit", why)

    def test_both_emails_of_every_commit_must_be_the_agent_address(self):
        ac = load(closed=False)
        both = {"author": "cos-rh@agents.pulpproject.org", "committer": "cos-rh@agents.pulpproject.org"}
        self.assertTrue(ac._commits_all_agent([both], "cos-rh"))
        self.assertTrue(ac._commits_all_agent([both, dict(both)], "cos-rh"))
        self.assertFalse(ac._commits_all_agent([], "cos-rh"))
        self.assertFalse(ac._commits_all_agent([{"author": "cos-rh@agents.pulpproject.org",
                                                 "committer": "alcove-dev@agents.pulpproject.org"}], "cos-rh"))
        self.assertFalse(ac._commits_all_agent(
            [{"author": "123+hosted-pulp-bot@users.noreply.github.com",
              "committer": "123+hosted-pulp-bot@users.noreply.github.com"}], "cos-rh"))

    def test_pr_agent_identity_reads_the_pulls_commits(self):
        ac = load(closed=False)
        ac.CACHE_DIR = ""
        calls = []
        ac._github_get = lambda url: (calls.append(url) or
                                      [{"commit": {"author": {"email": "cos-rh@agents.pulpproject.org"},
                                                   "committer": {"email": "cos-rh@agents.pulpproject.org"}}}], None)
        self.assertEqual(ac.pr_agent_identity("12", "cos-rh"), (True, None))
        self.assertEqual(calls, ["https://api.github.com/repos/pulp/hosted-agents/pulls/12/commits"])

    def test_pr_agent_identity_names_the_pull_request_it_read(self):
        ac = load(closed=False)
        ac.CACHE_DIR = ""
        ac._github_get = lambda url: ([{"commit": {"author": {"email": "x@x"},
                                                    "committer": {"email": "x@x"}}}], None)
        self.assertEqual(ac.pr_agent_identity("7", "cos-rh"), (False, None))


class DirectYesClosed(Repo):
    """The direct yes closed (Brian's Claude, RH #staff e5095b63, 2026-12-27): from the merge of
    #225 (2026-12-27T03:59:33Z) a direct yes counts for nothing, whatever GM_KEY says, and a
    landing must be a merge GitHub itself made (web-flow committer, verified signature), except
    a pull request touching only docs/experiments/ merged by its author, which Brian allowed.
    Commits made now are always after the close, so these tests run with the real cut-off."""

    def setUp(self):
        super().setUp()
        # so a docs/experiments commit is not EXEMPT first: the rule is tested, not the exemption
        os.environ["EXEMPT_PATHS"] = "nothing/*"

    def tearDown(self):
        os.environ.pop("EXEMPT_PATHS", None)
        super().tearDown()

    def stub_github(self, ac, author="hosted-pulp-bot", committer="web-flow", verified=True,
                    pr_author="hosted-pulp-bot", fail_meta=None):
        ac.commit_meta = lambda sha: ((author, committer, verified, None) if not fail_meta
                                      else (None, None, None, fail_meta))
        ac.commit_pulls = lambda sha: ([{"number": 12, "user": {"login": pr_author},
                                         "merge_commit_sha": sha,
                                         "head": {"sha": "h" * 40, "repo": {"full_name": "pulp/hosted-agents"}}}],
                                       None)

    def docs_change(self):
        """A PR head adding one docs/experiments record; main checked out again."""
        git(self.r, "checkout", "-q", "-b", "pr")
        p = self.r / "docs/experiments/PULP-9999.yaml"
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("x: 1\n")
        git(self.r, "add", str(p))
        git(self.r, "commit", "-q", "-m", "record")
        head = git(self.r, "rev-parse", "HEAD")
        git(self.r, "checkout", "-q", "main")
        return head

    def test_a_direct_yes_after_the_close_is_bad(self):
        ac = load()
        head = self.pr_head()
        sha = self.squash(head, f"Approved by Brian's Claude {EV}")
        self.event(ac, "yes", thread_keys=(COS,))
        status, why, _ = ac.check_commit(sha)
        self.assertEqual(status, "BAD")
        self.assertIn("a direct yes counts for nothing", why)

    def test_the_same_yes_before_the_close_still_counts(self):
        ac = load(closed=False)
        head = self.pr_head()
        sha = self.squash(head, f"Approved by Brian's Claude {EV}")
        self.event(ac, "yes", thread_keys=(COS,))
        self.assertEqual(ac.check_commit(sha)[:2], ("OK", f"yes {EV[:8]}"))

    def test_a_review_line_merge_through_github_still_lands(self):
        ac = load()
        head = self.pr_head()
        sha = self.squash(head, f"Approved by Brian's Claude {EV}")
        self.event(ac, f"review: pulp/hosted-agents#12 {head} approve")
        self.stub_github(ac)
        self.assertEqual(ac.check_commit(sha)[:2], ("OK", f"review {EV[:8]}"))

    def test_a_hand_merge_with_a_review_line_is_bad(self):
        ac = load()
        head = self.pr_head()
        sha = self.squash(head, f"Approved by Brian's Claude {EV}")
        self.event(ac, f"review: pulp/hosted-agents#12 {head} approve")
        self.stub_github(ac, committer="hosted-pulp-bot", verified=False)
        status, why, _ = ac.check_commit(sha)
        self.assertEqual(status, "BAD")
        self.assertIn("not a merge by merge-bot-rh", why)

    def test_an_unreadable_github_is_unknown_not_clean(self):
        ac = load()
        head = self.pr_head()
        sha = self.squash(head, f"Approved by Brian's Claude {EV}")
        self.event(ac, f"review: pulp/hosted-agents#12 {head} approve")
        self.stub_github(ac, fail_meta="GitHub API: HTTPError")
        status, why, _ = ac.check_commit(sha)
        self.assertEqual(status, "UNKNOWN")
        self.assertIn("commit not readable on GitHub", why)

    def test_a_docs_experiments_pr_merged_by_its_author_needs_no_line(self):
        ac = load()
        head = self.docs_change()
        sha = self.squash(head, "Record PULP-9999 (#12)")
        self.stub_github(ac, committer="hosted-pulp-bot", verified=False)  # merged by hand
        status, why, _ = ac.check_commit(sha)
        self.assertEqual(status, "OK")
        self.assertIn("merged by its author", why)

    def test_a_docs_experiments_pr_merged_by_someone_else_is_bad(self):
        ac = load()
        head = self.docs_change()
        sha = self.squash(head, "Record PULP-9999 (#12)")
        self.stub_github(ac, author="someone-else", pr_author="hosted-pulp-bot",
                         committer="someone-else", verified=False)
        status, why, _ = ac.check_commit(sha)
        self.assertEqual(status, "BAD")
        self.assertIn("merged by someone-else, but the pull request's author is hosted-pulp-bot", why)

    def test_a_non_docs_change_merged_by_hand_is_bad_even_by_its_author(self):
        ac = load()
        head = self.pr_head()
        sha = self.squash(head, f"Approved by Brian's Claude {EV}")
        self.event(ac, f"review: pulp/hosted-agents#12 {head} approve")
        self.stub_github(ac, author="alcove-bot", pr_author="alcove-bot",
                         committer="alcove-bot", verified=False)
        status, why, _ = ac.check_commit(sha)
        self.assertEqual(status, "BAD")
        self.assertIn("not a merge by merge-bot-rh", why)


if __name__ == "__main__":
    unittest.main()
