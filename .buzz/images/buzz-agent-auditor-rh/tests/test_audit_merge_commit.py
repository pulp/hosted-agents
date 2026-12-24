# Tests for audit-merge-commit: the code check that only merge-bot-rh merges
# to main on pulp/hosted-agents (staff d95a62cc, 2026-12-24). The script's
# SKIPCLONE hook points it at a local repo instead of cloning, so these run
# offline; the clone path itself is exercised by the daily audit in the pod.
import os
import subprocess
import tempfile
import unittest

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(BASE, "bin", "audit-merge-commit")


class TestAuditMergeCommit(unittest.TestCase):
    def setUp(self):
        self.parent = tempfile.mkdtemp()
        self.tmp = os.path.join(self.parent, "repo")
        subprocess.run(["git", "init", "-q", "-b", "main", self.tmp], check=True)
        subprocess.run(["git", "-C", self.tmp, "config", "user.email", "t@t"], check=True)
        subprocess.run(["git", "-C", self.tmp, "config", "user.name", "t"], check=True)

    def commit(self, subject, author="Hosted Pulp Bot"):
        f = os.path.join(self.tmp, "f")
        with open(f, "a") as fh:
            fh.write(subject + "\n")
        subprocess.run(["git", "-C", self.tmp, "add", "f"], check=True)
        subprocess.run(["git", "-C", self.tmp, "-c", f"user.name={author}",
                        "commit", "-q", "-m", subject], check=True)

    def run_script(self):
        return subprocess.run(["bash", SCRIPT, "SKIPCLONE", "repo"],
                               capture_output=True, text=True, cwd=self.parent)

    def test_non_bot_merge_flagged(self):
        self.commit("Merge #1: something")
        r = self.run_script()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("HAND MERGE", r.stdout)
        self.assertIn("Merge #1: something", r.stdout)

    def test_person_merge_flagged_with_author(self):
        self.commit("Merge #2: hotfix", author="Brian Bouterse")
        r = self.run_script()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("HAND MERGE", r.stdout)
        self.assertIn("Brian Bouterse", r.stdout)

    def test_bot_merge_clean(self):
        self.commit("merge-bot-rh merged #1 at abcdef")
        r = self.run_script()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("HAND MERGE", r.stdout)
        self.assertIn("every first-parent commit", r.stdout)


if __name__ == "__main__":
    unittest.main()
