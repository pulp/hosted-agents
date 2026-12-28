#!/usr/bin/env python3
"""Tests for worktree.py.

Run from anywhere: python3 test_worktree.py

The integration part runs the real tool against a throwaway clone in a
temp dir (HOSTED_AGENTS_REPO), never against the shared checkout.
"""
import os
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

DAY = 24 * 3600


def sh(*args, cwd=None):
    r = subprocess.run(list(args), cwd=cwd, capture_output=True, text=True)
    assert r.returncode == 0, f"{args} failed:\n{r.stderr}"
    return r.stdout


def test_load_pr_map_keeps_first_seen(tmp):
    import worktree

    pages = [
        # newest page first, like GitHub's list endpoint
        [{"head": {"ref": "cos-rh/reused", "sha": "ccc"},
          "number": 99, "state": "open", "merged_at": None},
         {"head": {"ref": "cos-rh/other", "sha": "ddd"},
          "number": 50, "state": "closed", "merged_at": None}],
        # older page: same branch name, older PR; must not shadow PR 99
        [{"head": {"ref": "cos-rh/reused", "sha": "aaa"},
          "number": 12, "state": "closed", "merged_at": "2026-01-01T00:00:00Z"}],
    ]

    def fake_page(page):
        return pages[page - 1] if page <= len(pages) else []

    worktree.gh_page = fake_page
    m = worktree.load_pr_map()
    assert m["cos-rh/reused"][0] == 99, m["cos-rh/reused"]
    assert m["cos-rh/other"][0] == 50


def make_scratch(base):
    """A two-commit repo at <base>/repo cloning <base>/origin.git."""
    origin = os.path.join(base, "origin.git")
    sh("git", "init", "--bare", "-b", "main", origin)
    seed = os.path.join(base, "seed")
    os.makedirs(seed)
    sh("git", "init", "-b", "main", seed)
    with open(os.path.join(seed, "f"), "w") as f:
        f.write("one\n")
    sh("git", "add", ".", cwd=seed)
    sh("git", "-c", "user.email=t@t", "-c", "user.name=t",
       "commit", "-m", "one", cwd=seed)
    with open(os.path.join(seed, "f"), "w") as f:
        f.write("two\n")
    sh("git", "add", ".", cwd=seed)
    sh("git", "-c", "user.email=t@t", "-c", "user.name=t",
       "commit", "-m", "two", cwd=seed)
    sh("git", "push", "-q", origin, "main", cwd=seed)
    repo = os.path.join(base, "repo")
    sh("git", "clone", "-q", origin, repo)
    return repo


def backdate(wt_path, age):
    """Set the git dir files' mtimes to `age` seconds ago."""
    gd = sh("git", "rev-parse", "--git-dir", cwd=wt_path).strip()
    if not os.path.isabs(gd):
        gd = os.path.join(wt_path, gd)
    when = time.time() - age
    for rel in ("HEAD", "index", os.path.join("logs", "HEAD")):
        p = os.path.join(gd, rel)
        if os.path.exists(p):
            os.utime(p, (when, when))


def test_new_then_new_keeps_first(tmp):
    """new a, then new b: a must still be there."""
    import worktree

    repo = make_scratch(tmp)
    os.environ["HOSTED_AGENTS_REPO"] = repo
    import importlib
    importlib.reload(worktree)
    worktree.gh_page = lambda page: []

    worktree.new("a")
    a = os.path.join(os.path.dirname(repo), ".wt-a")
    assert os.path.isdir(a), "worktree a missing right after new a"
    worktree.new("b")
    assert os.path.isdir(a), (
        "new b pruned the worktree new a just made; the 24h recency "
        "guard is missing or wrong"
    )
    assert os.path.isdir(os.path.join(os.path.dirname(repo), ".wt-b"))

    # last_used agrees the fresh worktree was just used
    age = worktree.last_used(a)
    assert age is not None and age < 60, age


def test_prune_removes_only_old_worktrees(tmp):
    """Same clean in-main worktree: kept when fresh, removed when 25h old."""
    import worktree

    repo = make_scratch(tmp)
    os.environ["HOSTED_AGENTS_REPO"] = repo
    import importlib
    importlib.reload(worktree)
    worktree.gh_page = lambda page: []

    base = os.path.dirname(repo)
    old_main = sh("git", "rev-parse", "main~1", cwd=repo).strip()

    fresh = os.path.join(base, ".wt-fresh")
    sh("git", "worktree", "add", "--quiet", "--detach", fresh, old_main,
       cwd=repo)
    # fresh mtime: leave as just created

    stale = os.path.join(base, ".wt-stale")
    sh("git", "worktree", "add", "--quiet", "--detach", stale, old_main,
       cwd=repo)
    backdate(stale, 25 * 3600)

    removed, kept = worktree.prune(apply=True)
    removed_paths = [p for p, _ in removed]
    assert stale in removed_paths, (removed, kept)
    assert fresh not in removed_paths, (removed, kept)
    kept_reasons = {p: why for p, why in kept}
    assert "inside 24h" in kept_reasons[fresh], kept_reasons[fresh]

    # inspecting must not refresh the recency clock: run prune again and
    # confirm the surviving worktree's git dir files were not touched
    gd = sh("git", "rev-parse", "--git-dir", cwd=fresh).strip()
    if not os.path.isabs(gd):
        gd = os.path.join(fresh, gd)
    idx = os.path.join(gd, "index")
    sh("git", "status", "--porcelain", cwd=fresh)  # ensure index exists
    before = os.path.getmtime(idx)
    worktree.prune(apply=False)
    worktree.prune(apply=False)
    assert os.path.getmtime(idx) == before, (
        "prune's status read refreshed the index mtime; recency guard "
        "would never age out"
    )


def main():
    tests = [
        test_load_pr_map_keeps_first_seen,
        test_new_then_new_keeps_first,
        test_prune_removes_only_old_worktrees,
    ]
    for t in tests:
        tmp = tempfile.mkdtemp(prefix="worktree-test-")
        try:
            t(tmp)
            print(f"ok   {t.__name__}")
        finally:
            # detach from anything living in tmp before removing it
            repo = os.path.join(tmp, "repo")
            if os.path.isdir(repo):
                subprocess.run(["git", "worktree", "prune"], cwd=repo,
                               capture_output=True)
            shutil.rmtree(tmp, ignore_errors=True)
    print("all green")


if __name__ == "__main__":
    main()
