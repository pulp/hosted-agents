# Tests for audit-merge-commit: the auditor's check that only merge-bot-rh
# merges to main on pulp/hosted-agents (staff d95a62cc, 2026-12-24;
# strengthened per Brian's Claude, event c9915fbb: the subject alone is
# forgeable, so the check verifies the merge record — trailer, Change types
# line, and review event ids that resolve to real review lines in the relay).
# The script's SKIPCLONE hook points it at a local repo instead of cloning,
# and a fake buzz on BUZZ_BIN answers the relay lookup, so these run offline.
# The fake relay caps each call at 200 messages and answers --before, like
# the real one, so the paging is exercised: a review line on page 3 is found,
# and history that stops too early is CHECK FAILED, never a HAND MERGE.
import json
import os
import stat
import subprocess
import tempfile
import time
import unittest

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(BASE, "bin", "audit-merge-commit")

HEAD = "b5e1d684d3348e06e57acf3ff6eb317d02dc056a"
OTHER_SHA = "a" * 40
EVENT_ID = "c" * 64
OLD_TS = 1_000_000_000  # older than any commit minus a day

FAKE_BUZZ = """#!/usr/bin/env python3
import json, os, sys
args = sys.argv[1:]
limit = int(args[args.index("--limit") + 1])
before = None
if "--before" in args:
    before = int(args[args.index("--before") + 1])
with open(os.environ["RELAY_FILE"]) as f:
    events = json.load(f)
if before is not None:
    events = [e for e in events if e["created_at"] < before]
print(json.dumps(events[:limit]))
"""


def bot_message(number=127, sha=HEAD, events=None, auto=False):
    lines = [f"merge-bot-rh merged #{number} at {sha} (#{number})",
             f"Change types: images"]
    if auto:
        lines.append("Reviews: none required (auto, checks passed)")
    else:
        lines.append("Reviews: cos-rh 763c8708 event " + EVENT_ID)
    lines += ["", "Merged-by: merge-bot-rh",
              f"Review-events: {' '.join(events) if events else 'none'}"]
    return "\n".join(lines)


class TestAuditMergeCommit(unittest.TestCase):
    def setUp(self):
        self.parent = tempfile.mkdtemp()
        self.tmp = os.path.join(self.parent, "repo")
        subprocess.run(["git", "init", "-q", "-b", "main", self.tmp], check=True)
        subprocess.run(["git", "-C", self.tmp, "config", "user.email", "t@t"], check=True)
        subprocess.run(["git", "-C", self.tmp, "config", "user.name", "t"], check=True)
        # A fake buzz that answers the relay pages from a file, newest first,
        # at most --limit per call, honouring --before like the real relay.
        self.buzz = os.path.join(self.parent, "fake-buzz")
        self.relay_file = os.path.join(self.parent, "relay.json")
        with open(self.buzz, "w") as f:
            f.write(FAKE_BUZZ)
        os.chmod(self.buzz, os.stat(self.buzz).st_mode | stat.S_IEXEC)
        self.set_relay({})

    def commit(self, message, author="Hosted Pulp Bot"):
        f = os.path.join(self.tmp, "f")
        with open(f, "a") as fh:
            fh.write(message.split("\n")[0] + "\n")
        subprocess.run(["git", "-C", self.tmp, "add", "f"], check=True)
        subprocess.run(["git", "-C", self.tmp, "-c", f"user.name={author}",
                        "commit", "-q", "-m", message], check=True)

    def set_relay(self, events, fill_old=True, now=None):
        """events: id -> event dict (created_at defaults to now, one second
        apart, newest first as dict order). fill_old adds one message far
        older than anything checked, so the pages reach back far enough."""
        now = int(time.time()) if now is None else now
        full = []
        for i, ev in enumerate(events.values()):
            ev = dict(ev)
            ev.setdefault("id", list(events)[i])
            ev.setdefault("created_at", now - i)
            full.append(ev)
        if fill_old:
            full.append({"id": "f" * 64, "kind": 9, "content": "old filler",
                         "created_at": OLD_TS})
        full.sort(key=lambda e: e["created_at"], reverse=True)
        with open(self.relay_file, "w") as f:
            json.dump(full, f)

    def run_script(self):
        env = dict(os.environ, BUZZ_BIN=self.buzz, RELAY_FILE=self.relay_file)
        return subprocess.run(["python3", SCRIPT, "SKIPCLONE", "repo"],
                              capture_output=True, text=True, cwd=self.parent,
                              env=env)

    def test_bot_merge_with_verified_review_clean(self):
        self.set_relay({EVENT_ID: {
            "id": EVENT_ID, "pubkey": "763c87084f3b5afb6c422411601d135c57545bdc14a8d46499c1130c1b5735c1",
            "kind": 9, "content": f"review: pulp/hosted-agents#127 {HEAD} approve",
            "tags": [["h", "ab32a1ee-7b21-4187-a556-de579d1c6a7a"]]}})
        self.commit(bot_message(events=[EVENT_ID]))
        r = self.run_script()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("HAND MERGE", r.stdout)
        self.assertIn("verified merge-bot-rh merge record", r.stdout)

    def test_auto_merge_clean(self):
        self.commit(bot_message(auto=True))
        r = self.run_script()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("HAND MERGE", r.stdout)

    def test_review_line_on_page_3_is_found(self):
        # 200 messages per page; the review line sits behind two full pages
        # of newer traffic, so the old single call never saw it.
        now = int(time.time())
        events = {}
        for i in range(600):
            events[f"{i:064x}"] = {"id": f"{i:064x}", "kind": 9,
                                   "content": f"traffic {i}",
                                   "created_at": now - 60 - i}
        events[EVENT_ID] = {"id": EVENT_ID, "kind": 9,
                            "content": f"review: pulp/hosted-agents#127 {HEAD} approve",
                            "created_at": now - 60 - 450}
        self.set_relay(events)
        self.commit(bot_message(events=[EVENT_ID]))
        r = self.run_script()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("HAND MERGE", r.stdout)
        self.assertIn("verified merge-bot-rh merge record", r.stdout)

    def test_history_that_stops_too_early_is_check_failed(self):
        # No old filler: the pages run out before a day before the oldest
        # commit, so nothing can be verified. That must be CHECK FAILED,
        # never a HAND MERGE a real one could hide behind.
        self.set_relay({}, fill_old=False)
        self.commit(bot_message(events=[EVENT_ID]))
        r = self.run_script()
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("CHECK FAILED", r.stdout)
        self.assertNotIn("HAND MERGE", r.stdout)

    def test_a_failing_page_is_check_failed(self):
        with open(self.buzz, "w") as f:
            f.write("#!/usr/bin/env python3\nimport sys\nsys.exit(1)\n")
        os.chmod(self.buzz, os.stat(self.buzz).st_mode | stat.S_IEXEC)
        self.commit(bot_message(events=[EVENT_ID]))
        r = self.run_script()
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("CHECK FAILED", r.stdout)
        self.assertNotIn("HAND MERGE", r.stdout)

    def test_review_event_missing_from_relay_flagged(self):
        self.set_relay({})
        self.commit(bot_message(events=[EVENT_ID]))
        r = self.run_script()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("HAND MERGE", r.stdout)
        self.assertIn("not found in the relay", r.stdout)

    def test_review_event_wrong_sha_flagged(self):
        self.set_relay({EVENT_ID: {
            "id": EVENT_ID, "kind": 9,
            "content": f"review: pulp/hosted-agents#127 {OTHER_SHA} approve"}})
        self.commit(bot_message(events=[EVENT_ID]))
        r = self.run_script()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("HAND MERGE", r.stdout)
        self.assertIn("is not a review line", r.stdout)

    def test_forged_subject_without_trailer_flagged(self):
        # Anyone with push access can write the subject; the trailer and the
        # relay-verifiable review events are what make the record real.
        self.commit(f"merge-bot-rh merged #127 at {HEAD} (#127)\n\nhand merge")
        r = self.run_script()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("HAND MERGE", r.stdout)
        self.assertIn("Merged-by", r.stdout)

    def test_plain_merge_flagged(self):
        self.commit("Merge #1: something", author="Brian Bouterse")
        r = self.run_script()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("HAND MERGE", r.stdout)
        self.assertIn("subject is not a merge-bot-rh merge", r.stdout)

    def test_missing_change_types_line_flagged(self):
        msg = (f"merge-bot-rh merged #127 at {HEAD} (#127)\n\n"
               "Reviews: cos-rh 763c8708 event " + EVENT_ID + "\n\n"
               "Merged-by: merge-bot-rh\nReview-events: " + EVENT_ID)
        self.commit(msg)
        r = self.run_script()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("HAND MERGE", r.stdout)
        self.assertIn("no Change types line", r.stdout)

    def test_no_reviews_without_none_required_line_flagged(self):
        msg = (f"merge-bot-rh merged #127 at {HEAD} (#127)\n\nChange types: images\n"
               "Merged-by: merge-bot-rh\nReview-events: none")
        self.commit(msg)
        r = self.run_script()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("HAND MERGE", r.stdout)
        self.assertIn("no reviews and no none-required line", r.stdout)


if __name__ == "__main__":
    unittest.main()
