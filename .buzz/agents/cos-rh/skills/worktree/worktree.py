#!/usr/bin/env python3
"""The cos-rh worktree tool for the hosted-agents checkout.

Every session works in its own worktree; this tool creates them and keeps
them from piling up. `new` prunes first, then creates the worktree.

Removes a worktree only when all of these hold:
  - its working tree is clean (no uncommitted or untracked files);
  - its branch tip is exactly the head of a PR that was merged or closed
    on GitHub, or the tip is already reachable from origin/main.

Everything else is left alone and listed with the reason. Branches are
never deleted; only the worktree directories go.

Usage:
  worktree.py prune [--apply]   # default is a dry run
  worktree.py new <name>        # prune --apply, then create .wt-<name>
"""
import json
import os
import re
import subprocess
import sys

REPO = "/state/repos/hosted-agents"


def git(args, cwd=None):
    return subprocess.run(
        ["git"] + args, cwd=cwd or REPO, capture_output=True, text=True
    )


def die(msg):
    sys.exit(msg)


def gh_page(page):
    r = subprocess.run(
        ["github-api", "GET",
         f"repos/pulp/hosted-agents/pulls?state=all&per_page=100&page={page}"],
        capture_output=True, text=True,
    )
    if r.returncode != 0:
        die(f"github-api failed: {r.stderr}")
    return json.loads(r.stdout)


def load_pr_map():
    """head ref -> newest (number, state, merged_at, head_sha)"""
    m = {}
    page = 1
    while True:
        data = gh_page(page)
        for p in data:
            m[p["head"]["ref"]] = (p["number"], p["state"], p["merged_at"], p["head"]["sha"])
        if len(data) < 100:
            return m
        page += 1


def worktree_entries():
    out = git(["worktree", "list", "--porcelain"]).stdout
    entries, cur = [], {}
    for line in out.splitlines():
        if not line:
            if cur:
                entries.append(cur)
                cur = {}
            continue
        k, _, v = line.partition(" ")
        cur[k] = v
    if cur:
        entries.append(cur)
    return entries


def prune(apply):
    git(["fetch", "--quiet", "origin"])
    main_tip = git(["rev-parse", "origin/main"]).stdout.strip()
    pr_map = load_pr_map()

    removed, kept = [], []
    for e in worktree_entries():
        wt = e.get("worktree")
        if wt == REPO:
            continue
        if e.get("bare") == "true":
            kept.append((wt, "bare, not a worktree"))
            continue
        if not os.path.isdir(wt):
            removed.append((wt, "stale registration (directory gone)"))
            continue

        branch = e.get("branch")
        ref = branch.replace("refs/heads/", "") if branch else None
        tip = e.get("HEAD")
        label = f"{ref}@{tip[:12]}" if ref else f"detached {tip[:12]}"

        if git(["status", "--porcelain"], cwd=wt).stdout.strip():
            kept.append((wt, f"uncommitted/untracked files ({label})"))
            continue

        if git(["merge-base", "--is-ancestor", tip, main_tip]).returncode == 0:
            removed.append((wt, f"in main ({label})"))
            continue

        if not ref:
            kept.append((wt, f"detached, not in main ({label})"))
            continue

        pr = pr_map.get(ref)
        if not pr:
            kept.append((wt, f"no PR, not in main ({label})"))
            continue
        num, state, merged_at, head_sha = pr
        if merged_at:
            kind = "merged"
        elif state == "closed":
            kind = "closed"
        else:
            kept.append((wt, f"PR {num} still open ({label})"))
            continue
        if tip != head_sha:
            kept.append((wt, f"PR {num} {kind} but tip moved past it ({label})"))
            continue
        removed.append((wt, f"PR {num} {kind} ({label})"))

    for wt, why in removed:
        if apply:
            r = git(["worktree", "remove", wt])
            if r.returncode != 0:
                kept.append((wt, f"worktree remove failed: {r.stderr.strip()}"))
                continue
        print(f"{'removed' if apply else 'would remove'} {wt}  ({why})")
    if apply:
        git(["worktree", "prune"])
    print(f"{len(removed)} {'removals' if apply else 'would-be removals'}, {len(kept)} kept:")
    for wt, why in kept:
        print(f"  kept {wt}  ({why})")
    return removed, kept


def new(name):
    if not re.fullmatch(r"[a-z0-9][a-z0-9._-]*", name):
        die(f"bad worktree name: {name!r}")
    path = os.path.join(os.path.dirname(REPO), f".wt-{name}")
    branch = f"cos-rh/{name}"
    if os.path.exists(path):
        die(f"path already exists: {path}")
    if git(["rev-parse", "--verify", branch]).returncode == 0:
        die(f"branch already exists: {branch}")

    print("pruning merged, clean worktrees first:")
    prune(apply=True)

    git(["fetch", "--quiet", "origin"])
    r = git(["worktree", "add", "--quiet", "-b", branch, path, "origin/main"])
    if r.returncode != 0:
        die(r.stderr.strip())
    print(f"created {path} on {branch} from origin/main "
          f"({git(['rev-parse', '--short', 'origin/main']).stdout.strip()})")


if __name__ == "__main__":
    args = sys.argv[1:]
    if not args:
        die(__doc__)
    if args[0] == "prune":
        prune(apply="--apply" in args)
    elif args[0] == "new":
        if len(args) != 2:
            die("usage: worktree.py new <name>")
        new(args[1])
    else:
        die(__doc__)
