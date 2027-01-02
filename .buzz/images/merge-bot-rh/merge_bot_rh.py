#!/usr/bin/env python3
"""merge-bot-rh: merges the Pulp team's Buzz agent pull requests in pulp/hosted-agents, by code.

No model decides anything here. For each open pull request whose every changed file is on a Buzz path, it maps the
files to change types (.buzz/config/merge-bot/change-types.yaml on main), checks the review each type needs (signed
Buzz posts in RH #staff, verified here) and merges with the record in the commit message. A pull request that touches
anything outside the Buzz paths is not its business and is left alone; one that mixes Buzz and non-Buzz paths still
gets a comment saying so, because a silent skip reads as the bot being broken (staff 9446c9af, 2026-12-18).

A type may also name `auto` roles (Brian's decision, 2026-12-17, staff a9878ceb): a pull request whose author's role
is in it needs no review line for that type and merges as soon as the head sha's check runs pass. Trust and
enforcement types keep their review line; the config decides which is which. A pull request from a fork never uses
auto, whatever its type or author (Brian's Claude, alcove-bench 7997d8ee, 2026-12-24): the roster's fork_logins
names the logins whose forks the bot reads at all, and those pull requests always need their review lines. Their
files and commits are read from the pull request's head at its exact sha, and the merge names that sha.

A count type may name `author_counts` (Brian's decision, 2026-12-29, staff 2cbfa202): when the author's role is in
it, no fork is involved and every commit in the pull request carries that role's own agent identity
(<slug>@agents.pulpproject.org as both author and committer, never the shared login alone), the author counts as
one of the type's review lines, so count drops by one. one_of still applies, so the line that remains comes from
an approver, and the author's own line still never counts.

It is automation plus an audit trail, not a hard fence: it merges with the hosted-pulp-bot token that cos-rh and
PulpBot also hold (Brian's choice of one shared GitHub identity), so anything holding that token could merge without
it. Every merge it makes carries a `Merged-by: merge-bot-rh` trailer with the review event ids, so the auditor can
flag any merge on a Buzz path that lacks one.

Copied from bmbouter/cluster images/merge-bot (the BIP340 check, the review line format, the forbidden file shapes),
with a GitHub layer instead of Gitea, and without the inspector, rotations, pins or renders, which RH does not use.

  merge-bot-rh run      poll forever
  merge-bot-rh once     one pass, then exit
  merge-bot-rh check N  decide pull request N and print the decision, change nothing
"""
import base64
import fnmatch
import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time

os.environ["BUZZ_OUTPUT_FORMAT"] = "json"  # agent output format drops sig and folds e tags; the bot verifies raw events
import urllib.error
import urllib.request

import yaml

REPO = os.environ.get("REPO", "pulp/hosted-agents")
BASE = "main"
API = os.environ.get("GITHUB_API", "https://api.github.com")
TOKEN_FILE = os.environ.get("GITHUB_TOKEN_FILE", "/run/secrets/github/token")
BUZZ = os.environ.get("BUZZ_BIN", "buzz")
WORK = os.environ.get("WORK_DIR", "/state/merge-bot-rh")
TYPES_PATH = ".buzz/config/merge-bot/change-types.yaml"
ROSTER_PATH = ".buzz/config/merge-bot/roster.yaml"
POLL_S = int(os.environ.get("POLL_S", "60"))
CLOCK_SLACK_S = 300
REVIEW_PAGE = int(os.environ.get("REVIEW_PAGE", "200"))
REVIEW_LOOKBACK_S = int(os.environ.get("REVIEW_LOOKBACK_S", str(7 * 86400)))
MAX_PAGES = int(os.environ.get("MAX_PAGES", "100"))
MARK = "<!-- merge-bot-rh -->"
# Only these paths are the bot's business; a pull request with any other file is left alone (with one comment when
# it mixes the two, in decide_one). They are the paths its change types can match (change-types.yaml), so the bot and
# its config agree: a path the config types but this list misses made the bot skip pull requests silently
# (Brian's Claude, staff 9446c9af, 2026-12-18). Grow them together; a test holds them to it.
BUZZ_PATHS = (".buzz/*", "deploy/buzz-agents/*", "deploy/buzz-agents*",
              ".github/workflows/build-buzz-*", ".github/workflows/test-buzz-*",
              ".github/workflows/test-broker-stubs.yml", ".github/workflows/validate-experiments-state.yml",
              ".github/workflows/build-alcove-promoter.yml",
              ".github/workflows/check-session-secrets.yml", ".github/workflows/check-agent-revisions.yml",
              "tools/experiments/*", "tools/agents/*", "tools/check_*",
              # The one-off agent definitions and their security profiles (goal 16, Brian's Claude,
              # alcove-bench 9e530d53, 2027-01-02): only these two subtrees below .alcove/, so any
              # other kind of file there stays off the bot's paths until someone decides on it.
              ".alcove/agents/*", ".alcove/security-profiles/*")


def log(*a):
    print(time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), *a, flush=True)


# ---------- BIP340 signatures (Nostr events), verify only; as bmbouter/cluster images/merge-bot ----------

_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
      0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)


def _add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    if p1[0] == p2[0] and p1[1] != p2[1]:
        return None
    if p1 == p2:
        lam = (3 * p1[0] * p1[0] * pow(2 * p1[1], _P - 2, _P)) % _P
    else:
        lam = ((p2[1] - p1[1]) * pow(p2[0] - p1[0], _P - 2, _P)) % _P
    x = (lam * lam - p1[0] - p2[0]) % _P
    return (x, (lam * (p1[0] - x) - p1[1]) % _P)


def _mul(p, k):
    r = None
    for i in range(256):
        if (k >> i) & 1:
            r = _add(r, p)
        p = _add(p, p)
    return r


def _lift_x(x):
    if x >= _P:
        return None
    y_sq = (pow(x, 3, _P) + 7) % _P
    y = pow(y_sq, (_P + 1) // 4, _P)
    if pow(y, 2, _P) != y_sq:
        return None
    return (x, y if y % 2 == 0 else _P - y)


def _tagged(tag, msg):
    t = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(t + t + msg).digest()


def schnorr_verify(msg, pubkey, sig):
    if len(msg) != 32 or len(pubkey) != 32 or len(sig) != 64:
        return False
    p = _lift_x(int.from_bytes(pubkey, "big"))
    r, s = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")
    if p is None or r >= _P or s >= _N:
        return False
    e = int.from_bytes(_tagged("BIP0340/challenge", sig[:32] + pubkey + msg), "big") % _N
    big_r = _add(_mul(_G, s), _mul(p, _N - e))
    return big_r is not None and big_r[1] % 2 == 0 and big_r[0] == r


def event_id(ev):
    ser = json.dumps([0, ev["pubkey"], ev["created_at"], ev["kind"], ev["tags"], ev["content"]],
                     separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(ser.encode()).hexdigest()


def verify_event(ev):
    """True only if the id is the hash of the event's own fields and the signature is the pubkey's."""
    try:
        eid = event_id(ev)
        if eid != ev.get("id"):
            return False
        return schnorr_verify(bytes.fromhex(eid), bytes.fromhex(ev["pubkey"]), bytes.fromhex(ev["sig"]))
    except (KeyError, TypeError, ValueError):
        return False


# ---------- Config, read from main only ----------

def load_org(text):
    """{"keys": {pubkey: role}, "logins": {github login: role}, "up": {role: [roles it reports to]}} from the org chart."""
    doc = yaml.safe_load(text) or {}
    keys, logins, up = {}, {}, {}
    for role, v in (doc.get("roles") or {}).items():
        v = v or {}
        if v.get("pubkey"):
            keys[str(v["pubkey"]).lower()] = str(role)
        for login in v.get("github") or []:
            logins[str(login).lower()] = str(role)
        r = v.get("reports_to")
        up[str(role)] = [str(x) for x in (r if isinstance(r, list) else [r] if r else [])]
    return {"keys": keys, "logins": logins, "up": up}


def with_login_roles(org, overrides):
    """org with roster.yaml's login_roles applied: a GitHub login whose pull requests count as another role (Brian's
    Claude pushes as bmbouter, so bmbouter's pull requests are Brian's Claude's, and Brian's own line approves them)."""
    logins = dict(org["logins"])
    for login, role in (overrides or {}).items():
        logins[str(login).lower()] = str(role)
    return {**org, "logins": logins}


def above(org, role):
    """Every role role reports to, directly or not."""
    out, todo = set(), list(org["up"].get(role, []))
    while todo:
        r = todo.pop()
        if r not in out:
            out.add(r)
            todo.extend(org["up"].get(r, []))
    return out


_TYPE_KEYS = {"name", "paths", "review", "authors", "author_alone", "auto"}
_REVIEW_KEYS = {"roles", "count", "one_of", "author_counts"}
_TOP_KEYS = {"people", "approvers", "auto", "definition_reviewers", "types"}


def load_types(text):
    """[{"name", "paths", "roles", "authors", "author_alone", "auto"}], first match wins. Unknown keys raise, so
    an image older than a config that grew a key refuses the whole config on every pass instead of silently
    ignoring the new key (Brian's Claude, staff d95a62cc, 2026-12-24); a new config key forces an image bump."""
    doc = yaml.safe_load(text) or {}
    unknown = set(doc) - _TOP_KEYS
    if unknown:
        raise ValueError(f"change-types.yaml: unknown top-level keys {sorted(unknown)}")
    out = []
    for t in doc.get("types") or []:
        unknown = set(t) - _TYPE_KEYS
        if unknown:
            raise ValueError(f"change-types.yaml: type {t.get('name')}: unknown keys {sorted(unknown)}")
        review = t.get("review") or {}
        if not isinstance(review, dict):
            raise ValueError(f"change-types.yaml: type {t['name']}: review must be a mapping")
        unknown = set(review) - _REVIEW_KEYS
        if unknown:
            raise ValueError(f"change-types.yaml: type {t['name']}: review: unknown keys {sorted(unknown)}")
        out.append({"name": str(t["name"]), "paths": [str(p) for p in t.get("paths") or []],
                    "roles": [str(r) for r in (review or {}).get("roles") or []],
                    # A type may ask for two lines instead of one (Brian's decision, 2026-12-24, staff d95a62cc):
                    # count lines from count different roles, at least one of them from one_of.
                    "count": int((review or {}).get("count") or 1),
                    "one_of": [str(r) for r in (review or {}).get("one_of") or []],
                    # The author's role counts as one of the count lines when it is listed here and every
                    # commit in the pull request carries that role's agent identity (Brian's decision,
                    # 2026-12-29, staff 2cbfa202); one_of still applies, so a line from an approver is still
                    # needed. Decided in decide, from commit_agent_roles.
                    "author_counts": [str(r) for r in (review or {}).get("author_counts") or []],
                    "authors": [str(r) for r in t.get("authors") or []],
                    "author_alone": [str(r) for r in t.get("author_alone") or []],
                    "auto": [str(r) for r in t.get("auto") or []]})
    return out


def match(path, pattern):
    if pattern.endswith("/**"):
        return path.startswith(pattern[:-2])
    return fnmatch.fnmatchcase(path, pattern)


def type_of(path, types):
    for t in types:
        if any(match(path, p) for p in t["paths"]):
            return t
    return None


def on_buzz_path(path):
    return any(fnmatch.fnmatchcase(path, p) for p in BUZZ_PATHS)


def foreign(pr, paths, act):
    """True when the pull request is not entirely the bot's business. A pull request entirely off the Buzz paths
    is left alone in silence, but one that mixes Buzz and non-Buzz paths gets one comment naming the off-Buzz
    files: the author learns why the bot will never merge it, instead of watching it sit green and unmerged
    (Brian's Claude, staff 9446c9af, 2026-12-18)."""
    off = sorted({p for p in paths if not on_buzz_path(p)})
    if not off:
        return False
    if act and any(on_buzz_path(p) for p in paths):
        count("waiting")
        comment_once(pr["number"], pr["head"],
                     "not merged: this pull request mixes Buzz and non-Buzz paths (" + ", ".join(off)
                     + "); the bot only merges pull requests entirely on Buzz paths")
    elif act and pr.get("listed_fork"):
        # A listed fork's pull request skipped for its paths says so too (alcove-bench 7997d8ee): silence there
        # cost us time, same as the mixed case.
        count("waiting")
        comment_once(pr["number"], pr["head"],
                     "not merged: this pull request is from a listed fork and touches no Buzz paths ("
                     + ", ".join(off) + "); the bot only merges pull requests entirely on Buzz paths")
    return True


# ---------- Files ----------

_BAD_PATH = re.compile("[`\n\r؜​-‏‪-‮⁠-⁩﻿]")


def forbidden(f):
    """Why this file change is never merged, or None (as bmbouter/cluster images/merge-bot)."""
    for path in filter(None, (f["path"], f.get("old_path"))):
        if _BAD_PATH.search(path):
            return f"{path!r}: the path holds a backtick, a newline, a bidi control or a zero width character"
        if os.path.basename(path) == ".gitattributes":
            return f"{path}: .gitattributes is not allowed"
    if f["mode"] == "120000" or f.get("old_mode") == "120000":
        return f"{f['path']}: symlinks are not allowed"
    if f["mode"] == "160000" or f.get("old_mode") == "160000":
        return f"{f['path']}: submodules are not allowed"
    if f["status"] not in ("added", "removed") and f.get("old_mode") and f["mode"] != f["old_mode"]:
        return f"{f['path']}: mode change {f['old_mode']} to {f['mode']} is not allowed"
    if f["status"] in ("removed", "renamed") and (f.get("old_path") or f["path"]).startswith(".buzz/config/merge-bot/"):
        return f"{f.get('old_path') or f['path']}: deleting or moving the bot's config is not allowed"
    return None


def parse_raw(text):
    """`git diff --raw -z -M --no-abbrev` output to [{"path", "old_path", "mode", "old_mode", "status"}]."""
    parts, out, i = text.split("\0"), [], 0
    status_of = {"A": "added", "D": "removed", "M": "modified", "R": "renamed", "T": "modified"}
    while i < len(parts) - 1:
        meta = parts[i]
        if not meta.startswith(":"):
            i += 1
            continue
        old_mode, mode, _, _, st = meta[1:].split(" ")
        if st[0] == "R":
            out.append({"old_path": parts[i + 1], "path": parts[i + 2], "mode": mode, "old_mode": old_mode,
                        "status": "renamed"})
            i += 3
        else:
            out.append({"path": parts[i + 1], "mode": mode, "old_mode": old_mode, "status": status_of.get(st[0], "modified")})
            i += 2
    return out


# ---------- Reviews ----------

_REVIEW = re.compile(r"\Areview: ([A-Za-z0-9._-]+/[A-Za-z0-9._-]+)#([0-9]+) ([0-9a-f]{40}) (approve)\s*(?:\n|\Z)")


def parse_review(content):
    m = _REVIEW.match(content or "")
    return (m.group(1), int(m.group(2)), m.group(3), m.group(4)) if m else None


def counted_reviews(events, repo, number, sha, org, channels, now=None):
    """Reviews that verify, are chat messages in a review channel, name this repo, pull request and head sha, and
    come from a key on the org chart. One dated more than CLOCK_SLACK_S in the future does not count."""
    now = time.time() if now is None else now
    out, seen = [], set()
    for ev in events:
        if int(ev.get("created_at") or 0) > now + CLOCK_SLACK_S:
            continue
        r = parse_review(ev.get("content"))
        if not r or r[:3] != (repo, number, sha) or ev.get("kind") != 9:
            continue
        if not any(isinstance(t, list) and len(t) >= 2 and t[0] == "h" and t[1] in channels for t in ev.get("tags") or []):
            continue
        key = str(ev.get("pubkey", "")).lower()
        role = org["keys"].get(key)
        if not role or key in seen or not verify_event(ev):
            continue
        seen.add(key)
        out.append({"role": role, "pubkey": key, "id": str(ev["id"]).lower()})
    return out


def email_roles(email, org):
    """The org-chart roles behind a commit email. Agent commits carry <slug>@agents.pulpproject.org, which GitHub
    maps to no login (author.login is null), so the role comes from the local part; every other address is matched
    against the logins both sides of a plus could name: the noreply form is <id>+<login>, a personal tag is
    <login>+<tag>, and the merge bot squashes as bmbouter+hosted-pulp-bot. Over-matching only drops a review line
    (the bot merges less), so every match is returned."""
    email = str(email or "").strip().lower()
    local, _, domain = email.partition("@")
    if domain == "agents.pulpproject.org":
        return {local} if local in org["up"] else set()
    out = set()
    for login in filter(None, {local, local.partition("+")[0], local.partition("+")[2]}):
        role = org["logins"].get(login)
        if role:
            out.add(role)
    return out


def commit_roles(pr, org):
    """Every org-chart role that authored or committed inside the pull request, from the commits API. A review line
    never approves a change its own role pushed commits to, whatever login opened the pull request (Brian's yes,
    2026-12-24, staff d95a62cc): the author check alone only looks at who opened it."""
    out = set()
    for c in github_pages(f"/repos/{REPO}/pulls/{pr['number']}/commits"):
        for login in (c.get("author") or {}).get("login"), (c.get("committer") or {}).get("login"):
            if login:
                role = org["logins"].get(str(login).lower())
                if role:
                    out.add(role)
        info = c.get("commit") or {}
        for email in (info.get("author") or {}).get("email"), (info.get("committer") or {}).get("email"):
            out |= email_roles(email, org)
    return out


def commit_agent_roles(commits):
    """The roles every commit carries as its own agent identity: both its author and its committer email are
    <slug>@agents.pulpproject.org, the same agent form email_roles reads. The shared hosted-pulp-bot login
    never satisfies this, whatever login pushed the commit (Brian's decision, 2026-12-29, staff 2cbfa202):
    only a commit made as the agent itself does. An empty answer, or a commit the shape is not, is no
    identity, so a pull request like that keeps its full review count."""
    out = None
    for c in commits or []:
        info = c.get("commit") or {}
        locals_ = []
        for who in (info.get("author") or {}).get("email"), (info.get("committer") or {}).get("email"):
            local, _, domain = str(who or "").strip().lower().partition("@")
            locals_.append(local if domain == "agents.pulpproject.org" and local else None)
        per = {locals_[0]} if locals_[0] and locals_[0] == locals_[1] else set()
        out = per if out is None else out & per
    return out or set()


# ---------- The decision ----------

def decide(pr, files, types, org, reviews, commit_agent=None):
    """{"merge": bool, "why": [...], "types": {...}, "reviews": [...]} for one pull request.

    pr: {"number", "author", "head", "draft", "base"}; files: parse_raw output; reviews: counted_reviews output.
    commit_agent, when the caller passes it, returns the roles every commit in the pull request carries as its
    own agent identity (commit_agent_roles); it is only read when a type's author_counts could reduce the
    count, never on a pass with no review lines, so it adds no API call to the passes that never use it."""
    why, used = [], {}
    if pr.get("draft"):
        return {"merge": False, "why": ["the pull request is a draft"], "types": {}, "reviews": []}
    if pr.get("base") != BASE:
        return {"merge": False, "why": [f"the base is {pr.get('base')}, not {BASE}"], "types": {}, "reviews": []}
    if not files:
        return {"merge": False, "why": ["no changed files"], "types": {}, "reviews": []}
    author_role = org["logins"].get(str(pr.get("author", "")).lower())
    for f in files:
        bad = forbidden(f)
        if bad:
            why.append(bad)
            continue
        for path in filter(None, (f["path"], f.get("old_path"))):
            t = type_of(path, types)
            if t is None:
                why.append(f"{path}: no change type matches")
                continue
            used.setdefault(t["name"], t)
    if why:
        return {"merge": False, "why": why, "types": sorted(used), "reviews": []}
    # A reviewer is a role the type names, never the author's own role, and never a role that reports to the author.
    below_author = {r for r in org["up"] if author_role and author_role in above(org, r)}
    counted, auto_used = [], set()
    for name, t in sorted(used.items()):
        if t["authors"] and author_role not in t["authors"]:
            why.append(f"{name}: only {' or '.join(t['authors'])} may author this type (author: {author_role or pr.get('author')})")
            continue
        if author_role and author_role in t["auto"] and not pr.get("from_fork"):
            # Routine change (staff a9878ceb): no review line, merged once the head sha's check runs pass. Never
            # from a fork (alcove-bench 7997d8ee): whatever the type or the author, a fork's pull request always
            # needs its review lines, so the requirement below applies instead.
            auto_used.add(name)
            continue
        if author_role and author_role in t["author_alone"] and not pr.get("from_fork"):
            continue
        ok = [r for r in reviews if r["role"] in t["roles"] and r["role"] != author_role and r["role"] not in below_author]
        who = author_role or f"login {pr.get('author')} (not on the org chart)"
        # Brian's decision, 2026-12-29, staff 2cbfa202: when the author's role is in the type's author_counts and
        # every commit in the pull request carries that same role's agent identity, the author counts as one of
        # the type's review lines, so count drops by one. one_of still applies, so the line that remains comes
        # from an approver; the author's own line still never counts (decide_one drops it from the same commits);
        # a fork never reduces; and with no review line at all the full count is asked for, so the comment on a
        # pull request nobody has lined yet names the unreduced requirement.
        count = t["count"]
        if (count > 1 and reviews and author_role and author_role in t["author_counts"]
                and not pr.get("from_fork")):
            agent = commit_agent() if commit_agent else set()
            if author_role in agent:
                count -= 1
        if not t["roles"]:
            why.append(f"{name}: no review can approve this type")
        elif count > 1:
            # Two lines from two different roles, at least one from one_of (Brian's decision, 2026-12-24, staff
            # d95a62cc): one from cos-rh and one from the approvers, or two different approvers when cos-rh's line
            # does not count. One role's line never counts twice.
            distinct = []
            for r in ok:
                if r["role"] not in [d["role"] for d in distinct]:
                    distinct.append(r)
            if len(distinct) < count or (t["one_of"] and not any(r["role"] in t["one_of"] for r in distinct)):
                # The comment names the roles still missing, not just the requirement, so a green pull request
                # short of a line says who it waits on (Brian's Claude, staff 346cf5c4, 2026-12-25).
                have = {r["role"] for r in distinct}
                waiting = [r for r in t["roles"] if r not in have and r != author_role and r not in below_author]
                why.append(f"{name}: needs {count} review lines from {count} different roles"
                           + (f", one from {' or '.join(t['one_of'])}" if t["one_of"] else "")
                           + f"; waiting on {' or '.join(waiting) or 'no role that may still approve it'}"
                           + f" (counted: {', '.join(sorted(have)) or 'none'}; author: {who})")
            else:
                counted.extend(distinct[:count])
        elif t["one_of"] and not any(r["role"] in t["one_of"] for r in ok):
            # A count reduced to one keeps its one_of (staff 2cbfa202): the one line must come from an approver,
            # so a line from another named role does not complete it.
            waiting = [r for r in t["one_of"] if r != author_role and r not in below_author]
            why.append(f"{name}: needs a review line from {' or '.join(waiting) or 'no role that may approve it'}"
                       f", one from {' or '.join(t['one_of'])} (author: {who})")
        elif not ok:
            # Same filter as ok: a line from the author's own role, or a role reporting to it, never counts, so
            # the comment names only the roles that can actually complete it.
            waiting = [r for r in t["roles"] if r != author_role and r not in below_author]
            why.append(f"{name}: needs a review line from {' or '.join(waiting) or 'no role that may approve it'}"
                       f" (author: {who})")
        else:
            counted.extend(r for r in ok if r not in counted)
    # Every type waits for the head sha's check runs (Brian's Claude, staff f7e854e9, 2026-12-25, after PR 177 merged
    # while its own test job was still running): the types that need review lines used to merge as soon as the lines
    # were there, and only GitHub's required contexts were left, so the changes that need the most care did not wait
    # for their tests. `auto` only marks the merge message's "auto" note now.
    return {"merge": not why, "why": why, "types": sorted(used), "reviews": counted,
            "checks": "required", "auto": bool(auto_used)}


def merge_message(pr, d):
    lines = [f"merge-bot-rh merged #{pr['number']} at {pr['head']}",
             f"Change types: {', '.join(d['types'])}"]
    if d["reviews"]:
        lines.append("Reviews: " + "; ".join(f"{r['role']} {r['pubkey'][:8]} event {r['id']}" for r in d["reviews"]))
    else:
        lines.append("Reviews: none required" + (" (auto, checks passed)" if d.get("auto") else ""))
    # The trailer the auditor's landing check looks for on every Buzz path merge.
    lines += ["", f"Merged-by: merge-bot-rh",
              f"Review-events: {' '.join(r['id'] for r in d['reviews']) or 'none'}"]
    return "\n".join(lines)


# ---------- GitHub ----------

def token():
    with open(TOKEN_FILE) as f:
        return f.read().strip()


RETRIES = 3


def _backoff(e, attempt):
    """Seconds to wait before retrying a rate limited call (403 or 429), or None for an error not worth retrying."""
    if e.code not in (403, 429) or attempt >= RETRIES:
        return None
    hdr = e.headers or {}
    if hdr.get("Retry-After", "").isdigit():
        return min(int(hdr["Retry-After"]), 120)
    if e.code == 403 and hdr.get("X-RateLimit-Remaining") != "0":
        return None  # a plain permission refusal, not a limit
    reset = hdr.get("X-RateLimit-Reset", "")
    return min(max(int(reset) - int(time.time()), 1), 120) if reset.isdigit() else 30


def _call(req):
    for attempt in range(RETRIES + 1):
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                return r.read(), r.headers
        except urllib.error.HTTPError as e:
            wait = _backoff(e, attempt)
            if wait is None:
                raise
            log(f"GitHub {e.code} on {req.full_url.split('?')[0]}; waiting {wait} s")
            time.sleep(wait)


def github(method, path, body=None):
    req = urllib.request.Request(API + path, method=method,
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": f"Bearer {token()}", "Accept": "application/vnd.github+json",
                                          "X-GitHub-Api-Version": "2022-11-28", "Content-Type": "application/json",
                                          "User-Agent": "merge-bot-rh"})
    data, _ = _call(req)
    return json.loads(data) if data else None


def github_pages(path):
    """Every item of a list endpoint, page by page."""
    out, page, sep = [], 1, "&" if "?" in path else "?"
    while True:
        batch = github("GET", f"{path}{sep}per_page=100&page={page}") or []
        out.extend(batch)
        if len(batch) < 100:
            return out
        page += 1


def open_prs():
    return [{"number": p["number"], "author": p["user"]["login"], "head": p["head"]["sha"],
             "draft": bool(p.get("draft")), "base": p["base"]["ref"],
             "head_repo": ((p["head"].get("repo") or {}).get("full_name") or "")}
            for p in github_pages(f"/repos/{REPO}/pulls?state=open&base={BASE}")]


def raw_file(path, ref=BASE):
    req = urllib.request.Request(f"{API}/repos/{REPO}/contents/{path}?ref={ref}",
                                 headers={"Authorization": f"Bearer {token()}", "Accept": "application/vnd.github.raw",
                                          "User-Agent": "merge-bot-rh"})
    data, _ = _call(req)
    return data.decode()


def comments(number):
    return github_pages(f"/repos/{REPO}/issues/{number}/comments")


def comment_once(number, head, text):
    """One decision comment per head sha and decision text, so a pass does not repeat itself."""
    body = f"{MARK}\nmerge-bot-rh, head {head[:12]}: {text}"
    if any(c.get("body", "").strip() == body.strip() for c in comments(number)):
        return
    github("POST", f"/repos/{REPO}/issues/{number}/comments", {"body": body})


def merge(pr, d):
    title, _, rest = merge_message(pr, d).partition("\n")
    return github("PUT", f"/repos/{REPO}/pulls/{pr['number']}/merge",
                  {"sha": pr["head"], "merge_method": "squash", "commit_title": f"{title} (#{pr['number']})",
                   "commit_message": rest})


def checks_state(sha):
    """("pass"|"pending"|"fail", names) for the head sha's check runs: every merge waits for a pass (staff f7e854e9).
    A head sha no workflow ran on has no check runs, which passes: the tests that exist are the gate that exists.
    One page of 100 is read; more check runs than that is waited for as pending, so an unread run can never hide a
    pending or failing check behind a passing one."""
    got = github("GET", f"/repos/{REPO}/commits/{sha}/check-runs?per_page=100") or {}
    runs = got.get("check_runs") or []
    total = got.get("total_count")
    if total is not None and int(total) > len(runs):
        return "pending", f"{total} check runs, {len(runs)} read"
    names = ", ".join(str(r.get("name") or "?") for r in runs)
    pending = [r for r in runs if r.get("status") != "completed" or r.get("conclusion") is None]
    if pending:
        return "pending", ", ".join(str(r.get("name") or "?") for r in pending)
    failed = [r for r in runs if r.get("conclusion") not in ("success", "skipped", "neutral")]
    if failed:
        return "fail", names
    return "pass", names


# ---------- git (for modes and renames, which the files API does not give) ----------
#
# The state clone is a bare, blobless partial clone in WORK. The token never goes into a URL or a git argument: a URL
# with the token in it becomes the promisor remote's name in WORK/config (on disk, and one new section per token), and
# arguments show in the process list. It goes to git through the environment (GIT_CONFIG_COUNT), read fresh from the
# mounted secret on every call, so a rotated token is used at once, also by git's own lazy fetches of missing blobs.

GIT_URL = f"https://github.com/{REPO}.git"
GIT_TIMEOUT_S = int(os.environ.get("GIT_TIMEOUT_S", "300"))
GIT_STDERR_MAX = 1500  # the tail of stderr, where git puts the fatal line


def redact(text, secret=None):
    """Text safe to log: the token (when given) and anything shaped like a credential are masked."""
    text = text or ""
    if secret:
        text = text.replace(secret, "***")
        text = text.replace(base64.b64encode(f"x-access-token:{secret}".encode()).decode(), "***")
    text = re.sub(r"(?i)(authorization:\s*\w+\s+)\S+", r"\1***", text)
    return re.sub(r"(https?://)[^/@\s]+@", r"\1***@", text)


def git_env(tok):
    """The header is sent up front. A token in the URL is not: git offers it only after a 401, which a public
    repository never sends, so the old fetches ran anonymously and under GitHub's anonymous limits."""
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}
    # A stalled transfer ends by itself: git-remote-https is a grandchild the timeout below cannot always reach.
    conf = [("http.lowSpeedLimit", "1000"), ("http.lowSpeedTime", "60"),
            # gc runs inside the fetch that triggers it, never detached in its own session where it would still be
            # repacking the clone while the next fetch writes to it.
            ("gc.autoDetach", "false"), ("maintenance.autoDetach", "false")]
    if tok:
        basic = base64.b64encode(f"x-access-token:{tok}".encode()).decode()
        conf.append(("http.https://github.com/.extraheader", f"Authorization: Basic {basic}"))
    env["GIT_CONFIG_COUNT"] = str(len(conf))
    for i, (k, v) in enumerate(conf):
        env[f"GIT_CONFIG_KEY_{i}"], env[f"GIT_CONFIG_VALUE_{i}"] = k, v
    return env


class GitFailed(Exception):
    """A git command failed; its message is the command and its stderr, already redacted."""


class GitTimedOut(GitFailed):
    """A git command ran past GIT_TIMEOUT_S: the network or GitHub, not the clone."""


def run_git(*args, cwd=True):
    tok = token()
    cmd = ["git", "-C", WORK, *args] if cwd else ["git", *args]
    # Its own process group, so a timeout kills git and every helper it started, not only the direct child.
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=git_env(tok),
                         start_new_session=True)
    try:
        out, err = p.communicate(timeout=GIT_TIMEOUT_S)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        p.communicate()
        raise GitTimedOut(redact(f"`{' '.join(cmd)}` timed out after {GIT_TIMEOUT_S} s", tok)) from None
    if p.returncode != 0:
        # Redact the whole stderr first, then cut it, so a token straddling the cut is never left half masked.
        err = redact(" | ".join(line for line in (err or "").strip().splitlines() if line.strip()), tok)
        err = err if len(err) <= GIT_STDERR_MAX else "..." + err[-GIT_STDERR_MAX:]
        raise GitFailed(redact(f"`{' '.join(cmd)}` exited {p.returncode}: {err}", tok))
    return out


def git(*args):
    return run_git(*args)


def _read_files(pr):
    if not os.path.isdir(os.path.join(WORK, "objects")):
        os.makedirs(WORK, exist_ok=True)
        run_git("init", "--bare", "-q", WORK, cwd=False)
    n = pr["number"]
    # refs/pull/N/head is the pull request's own head ref, which GitHub mirrors for fork pull requests too, so
    # files and commits are read from the head at its exact sha wherever the branch lives (alcove-bench 7997d8ee).
    run_git("fetch", "-q", "--filter=blob:none", GIT_URL,
            f"+refs/heads/{BASE}:refs/remotes/main", f"+refs/pull/{n}/head:refs/pr/{n}")
    if git("rev-parse", f"refs/pr/{n}").strip() != pr["head"]:
        raise RuntimeError("the head moved while fetching")
    base = git("merge-base", "refs/remotes/main", f"refs/pr/{n}").strip()
    return parse_raw(git("diff", "--raw", "-z", "-M", "--no-abbrev", base, f"refs/pr/{n}"))


def changed_files(pr):
    """The pull request's files from the state clone. A git failure there may be the clone itself (a stale lock, a
    broken pack, a bad config left by an earlier pass), which no later pass would fix, so it is logged, the clone is
    wiped and made again, and the read is tried once more. A second failure goes to the caller, for the next pass.
    A timeout is the network, not the clone: wiping would only make the next fetch a full one, so it goes straight to
    the caller and the next pass tries again with the clone as it is."""
    try:
        return _read_files(pr)
    except GitTimedOut:
        raise
    except GitFailed as e:
        log(f"#{pr['number']}: git failed: {e}; wiping {WORK} and cloning again")
    shutil.rmtree(WORK, ignore_errors=True)
    return _read_files(pr)


# ---------- Buzz ----------

def review_events(channels, now=None):
    """Every review-line candidate in the review channels, read page by page.

    The relay caps one call at 200 messages, which on a busy day is not a
    whole review window, so this pages with --before back to REVIEW_LOOKBACK_S
    ago. A channel read that fails raises (the pass errors and nothing merges,
    the safe side); a channel that never reaches that far back is logged and
    what was read is used, so a busy window drops approvals with a word, not
    silently."""
    now = time.time() if now is None else now
    out = []
    for ch in channels:
        before, pages, reached = None, 0, False
        while pages < MAX_PAGES:
            pages += 1
            cmd = [BUZZ, "messages", "get", "--channel", ch, "--limit", str(REVIEW_PAGE)]
            if before is not None:
                cmd += ["--before", str(int(before))]
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
            if p.returncode != 0:
                raise RuntimeError(f"buzz messages get {ch} failed")
            events = json.loads(p.stdout or "[]")
            if not events:
                break
            out.extend(events)
            stamps = [int(e.get("created_at") or 0) for e in events]
            oldest = min(stamps)
            if oldest <= now - REVIEW_LOOKBACK_S:
                reached = True
                break
            if before is not None and oldest >= before:
                break  # the page did not move; nothing older is coming
            before = oldest
        if not reached:
            log(f"{ch}: read {pages} page(s) without reaching {REVIEW_LOOKBACK_S} s back; "
                f"review lines older than what was read are not seen")
    return out


# ---------- The pass ----------

# What the last pass did, so a quiet bot is visibly alive: one line when that changes, else every HEARTBEAT_S.
HEARTBEAT_S = int(os.environ.get("HEARTBEAT_S", "1800"))
_tally = {}
_last = {"summary": None, "at": 0.0}


def count(outcome):
    _tally[outcome] = _tally.get(outcome, 0) + 1


def pass_summary(n_open, seconds, now=None):
    """Logs `pass: ...` when the counts differ from the last pass's, or HEARTBEAT_S after the last such line."""
    now = time.time() if now is None else now
    summary = f"{n_open} open, " + ", ".join(f"{k} {_tally.get(k, 0)}" for k in
                                             ("mine", "waiting", "pending", "checks", "merged", "refused", "unread",
                                              "errors"))
    if summary != _last["summary"] or now - _last["at"] >= HEARTBEAT_S:
        log(f"pass: {summary} ({seconds:.0f} s)")
        _last.update(summary=summary, at=now)

def bot_prs(prs, only, forks):
    """The pull requests the bot considers: drafts wait silently, a branch in the repository itself is always the
    bot's business, and a fork's branch only when its author's login is listed in the roster's fork_logins
    (Brian's Claude, alcove-bench 7997d8ee, 2026-12-24). An unlisted fork is not the bot's business, as before.
    A considered fork pull request is marked from_fork: auto never applies to it, whatever its type or author."""
    out = []
    for p in prs:
        if only is not None and p["number"] != only:
            continue
        if p["draft"]:
            continue
        p = {**p, "from_fork": p["head_repo"] != REPO}
        if p["from_fork"]:
            if str(p["author"]).lower() not in forks:
                continue
            p["listed_fork"] = True
        out.append(p)
    return out


def one_pass(only=None, act=True):
    roster = yaml.safe_load(raw_file(ROSTER_PATH)) or {}
    org = with_login_roles(load_org(raw_file(roster.get("org_chart", ".buzz/config/org-chart.yaml"))), roster.get("login_roles"))
    channels = [str(c) for c in roster.get("review_channels") or []]
    types = load_types(raw_file(TYPES_PATH))
    forks = {str(l).lower() for l in roster.get("fork_logins") or []}
    prs = bot_prs(open_prs(), only, forks)
    events = None
    _tally.clear()
    started = time.time()
    for pr in prs:
        try:
            events = decide_one(pr, org, channels, types, events, act, only)
        except (urllib.error.URLError, OSError, ValueError, RuntimeError) as e:
            count("errors")
            log(f"#{pr['number']}: {e.__class__.__name__}: {e}; next pass")
    if act and only is None:
        pass_summary(len(prs), time.time() - started)


def api_paths(pr):
    """Every path the pull request touches, from the files API (old and new names); cheap, so a pull request that is
    not the bot's business is skipped before any git fetch."""
    out = []
    for f in github_pages(f"/repos/{REPO}/pulls/{pr['number']}/files"):
        out.append(f["filename"])
        if f.get("previous_filename"):
            out.append(f["previous_filename"])
    return out


def decide_one(pr, org, channels, types, events, act, only):
    """Decide one pull request and act on it; returns the review events, read once per pass when first needed."""
    paths = api_paths(pr)
    if not paths or foreign(pr, paths, act):
        if only is not None:
            print(json.dumps({"number": pr["number"], "mine": False}))
        return events
    count("mine")
    try:
        files = changed_files(pr)
    except (GitFailed, RuntimeError) as e:
        count("unread")
        log(f"#{pr['number']}: could not read its files ({e.__class__.__name__}: {e}); next pass")
        return events
    if foreign(pr, [p for f in files for p in filter(None, (f["path"], f.get("old_path")))], act):
        return events
    if events is None:
        events = review_events(channels)
    reviews = counted_reviews(events, REPO, pr["number"], pr["head"], org, channels)
    dropped = []
    if reviews:
        # A review line never approves a change its own role authored or committed inside, whatever login opened
        # the pull request (Brian's yes, 2026-12-24, staff d95a62cc). Only fetched when a line exists to drop.
        in_commits = commit_roles(pr, org)
        dropped = [r for r in reviews if r["role"] in in_commits]
        if dropped:
            reviews = [r for r in reviews if r["role"] not in in_commits]
    d = decide(pr, files, types, org, reviews,
               # Read only when a type's author_counts could reduce the count (see decide), so it adds no call
               # to a pass that never uses it.
               commit_agent=lambda: commit_agent_roles(
                   github_pages(f"/repos/{REPO}/pulls/{pr['number']}/commits")))
    if dropped and not d["merge"]:
        d = {**d, "why": d["why"] + [f"not counted: a review line from {' and '.join(sorted(r['role'] for r in dropped))}"
                                     ", its login or agent identity authored or committed in this pull request"]}
    if d["merge"]:
        # Every type waits for the head sha's check runs (staff f7e854e9): pending waits silently for the next pass,
        # a failure says so once, and only a pass reaches the merge.
        state, names = checks_state(pr["head"])
        d = {**d, "checks": state}
        if state == "pending":
            count("pending")
            if not act or only is not None:
                print(json.dumps({"number": pr["number"], **d, "checks_names": names}, indent=1))
            return events
        if state == "fail":
            count("checks")
            if not act:
                print(json.dumps({"number": pr["number"], **d, "checks_names": names}, indent=1))
                return events
            comment_once(pr["number"], pr["head"], f"not merged: failing checks on {pr['head'][:12]}: {names}")
            return events
    if not act:
        print(json.dumps({"number": pr["number"], **d}, indent=1))
        return events
    if not d["merge"]:
        count("waiting")
        comment_once(pr["number"], pr["head"], "not merged: " + "; ".join(d["why"]))
        return events
    try:
        merge(pr, d)
        count("merged")
        log(f"#{pr['number']}: merged at {pr['head']} ({', '.join(d['types'])})")
    except urllib.error.HTTPError as e:
        count("refused")
        comment_once(pr["number"], pr["head"], f"merge refused by GitHub (HTTP {e.code})")
    return events


def main(argv):
    cmd = argv[1] if len(argv) > 1 else "run"
    if cmd == "check":
        one_pass(only=int(argv[2]), act=False)
    elif cmd == "once":
        one_pass()
    elif cmd == "run":
        while True:
            try:
                one_pass()
            except Exception as e:  # noqa: BLE001  a failed pass waits for the next one; it never merges on error
                log(f"pass failed: {e.__class__.__name__}: {e}")
            time.sleep(POLL_S)
    else:
        print(__doc__)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
