---
name: worktree
description: The way cos-rh sessions create and prune worktrees of the hosted-agents checkout. Use for every new session worktree, never run git worktree add by hand.
---

Every session works in its own worktree of the shared checkout at
/state/repos/hosted-agents, and never checks out or switches branches in
the shared checkout itself. This skill creates those worktrees and keeps
the disk from filling with abandoned ones.

```bash
# start a session worktree: prunes merged, clean worktrees first, then
# creates /state/repos/.wt-<name> on branch cos-rh/<name> from origin/main
.buzz/agents/cos-rh/skills/worktree/worktree.py new <name>

# prune without creating anything (dry run by default)
.buzz/agents/cos-rh/skills/worktree/worktree.py prune
.buzz/agents/cos-rh/skills/worktree/worktree.py prune --apply
```

A worktree is removed only when it is at least 24 hours stale (newest
mtime of its git dir's HEAD, index and logs/HEAD), its tree is clean, and
its branch is settled: the tip is exactly the head of a merged or closed
PR, or the tip is already in origin/main. The 24-hour guard is what keeps
one session's fresh worktree from being pruned by another session's `new`
while sessions run side by side. Anything dirty, recent, unpushed,
unPR'd or still open
is left alone and listed, so a refusal is information, not an obstacle:
report it in the thread that asked instead of working around it. Branches
are never deleted, only the worktree directories.
