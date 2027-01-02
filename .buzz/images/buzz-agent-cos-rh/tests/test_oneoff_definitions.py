"""Tests for the one-off agent definitions and their security profile.

These load .alcove/agents/investigator.yml, .alcove/agents/reviewer.yml and
.alcove/security-profiles/oneoff-read-only.yml from the repository root and
check the invariants cos-rh's one-off runs rely on: enforce mode, no
credentials, the fixed public repositories plus any one public repository
of the pulp GitHub organization, a dated model, and a profile whose rules
allow no push and no other write. The Bridge's ParseSecurityProfile
requires a non-empty tools map; the test pins the profile's tools entry to
stay empty so it grants nothing and asks for no credential.

The profile's glob rules (a * matching exactly one path segment, ** zero
or more) are tested against a reimplementation of the Gate's own matcher
(internal/gate/policy.go matchSegments), carrying over that code's own
test cases, so a rule that silently reaches past one repository cannot
pass here.
"""

import os
import re
import unittest

import yaml

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..", ".."))
AGENTS_DIR = os.path.join(REPO_ROOT, ".alcove", "agents")
PROFILES_DIR = os.path.join(REPO_ROOT, ".alcove", "security-profiles")
TYPES_DIR = os.path.join(REPO_ROOT, ".buzz", "images", "buzz-agent-cos-rh",
                         "oneoff-types")

EXPECTED_REPOS = [
    "https://github.com/alcove-ai/alcove.git",
    "https://github.com/pulp/hosted-agents.git",
]

EXPECTED_NAMES = {
    "investigator": "One-off investigator",
    "reviewer": "One-off reviewer",
}

# The git clone/fetch paths the profile allows on github.com: GET
# info/refs and POST git-upload-pack for alcove-ai/alcove (both URL
# spellings spelled out) and, with a one-segment *, for any one public
# repository of the pulp organization (a * also covers the .git spelling
# of the same repository). git-receive-pack (push) is deliberately absent.
EXPECTED_GITHUB_PATHS = {
    ("GET", "/alcove-ai/alcove/info/refs"),
    ("GET", "/alcove-ai/alcove.git/info/refs"),
    ("POST", "/alcove-ai/alcove/git-upload-pack"),
    ("POST", "/alcove-ai/alcove.git/git-upload-pack"),
    ("GET", "/pulp/*/info/refs"),
    ("POST", "/pulp/*/git-upload-pack"),
}

EXPECTED_API_PATHS = {
    ("GET", "/repos/alcove-ai/alcove/**"),
    ("GET", "/repos/pulp/*/**"),
}


# The Gate's own glob semantics (internal/gate/policy.go: * matches
# exactly one path segment, ** zero or more), reimplemented so the cases
# below run without Go. Kept line-for-line close to matchSegments.
def split_path(p):
    p = p.lstrip("/")
    return [] if p == "" else p.split("/")


def match_segments(path_segs, pat_segs):
    pi = pp = 0
    while pp < len(pat_segs):
        if pat_segs[pp] == "**":
            remaining = pat_segs[pp + 1:]
            return any(match_segments(path_segs[i:], remaining)
                       for i in range(pi, len(path_segs) + 1))
        if pi >= len(path_segs):
            return False
        if pat_segs[pp] == "*":
            pi += 1
            pp += 1
            continue
        if path_segs[pi] != pat_segs[pp]:
            return False
        pi += 1
        pp += 1
    return pi == len(path_segs)


def match_path_glob(path, pattern):
    return match_segments(split_path(path), split_path(pattern))


def load_yaml(path):
    with open(path) as f:
        return yaml.safe_load(f)


class TestOneoffDefinitions(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.investigator = load_yaml(os.path.join(AGENTS_DIR, "investigator.yml"))
        cls.reviewer = load_yaml(os.path.join(AGENTS_DIR, "reviewer.yml"))
        cls.profile = load_yaml(os.path.join(PROFILES_DIR, "oneoff-read-only.yml"))
        cls.defs = {"investigator": cls.investigator, "reviewer": cls.reviewer}

    def test_agent_names(self):
        # No other agent in the shared team carries these names, and the
        # type files' first line must name them exactly.
        for key, name in EXPECTED_NAMES.items():
            self.assertEqual(self.defs[key]["name"], name, key)
            with open(os.path.join(TYPES_DIR, key + ".txt")) as f:
                first = f.readline().strip()
            self.assertEqual(first, "agent: " + name, key)

    def test_enforce_mode(self):
        for name, d in self.defs.items():
            self.assertEqual(d.get("enforcement_mode"), "enforce", name)

    def test_no_credentials(self):
        for name, d in self.defs.items():
            self.assertNotIn("credentials", d, name)

    def test_exactly_the_two_fixed_repositories(self):
        # The definition clones only the two fixed repositories at the
        # start of a run; anything else in the pulp organization the run
        # clones itself through the profile's rules.
        for name, d in self.defs.items():
            urls = [r["url"] for r in d["repos"]]
            self.assertEqual(sorted(urls), sorted(EXPECTED_REPOS), name)

    def test_budget_and_time_limit_are_pinned(self):
        # Goal 16 criterion 4: every run has a time limit and a budget.
        # Without budget_usd nothing in the chain supplies a cap, so the
        # number must sit in the definition, pinned here like the timeout.
        expected = {"investigator": (3600, 3), "reviewer": (1800, 2)}
        for name, d in self.defs.items():
            timeout, budget = expected[name]
            self.assertEqual(d["timeout"], timeout, name)
            self.assertEqual(d["budget_usd"], budget, name)

    def test_dated_model(self):
        # A date in the name is required: the provider refuses undated
        # model names, so a model without @YYYYMMDD (or -YYYYMMDD) fails
        # at run time.
        for name, d in self.defs.items():
            self.assertRegex(d["model"], r"@\d{8}$", name)

    def test_no_dev_container(self):
        # The agents only read: no Go toolchain is needed, and its module
        # downloads would not pass the Gate anyway.
        for name, d in self.defs.items():
            self.assertNotIn("dev_container", d, name)

    def test_definitions_name_the_profile(self):
        for name, d in self.defs.items():
            self.assertEqual(d.get("profiles"), ["oneoff-read-only"], name)

    def test_profile_tools_grant_nothing_and_request_no_credential(self):
        tools = self.profile["tools"]
        self.assertEqual(list(tools), ["github"])
        self.assertEqual(tools["github"], {})

    def test_profile_rules_allow_no_push_or_other_write(self):
        github_paths = set()
        api_paths = set()
        for rule in self.profile["rules"]:
            self.assertEqual(list(rule), ["allow"], "rules carry only allow entries")
            allow = rule["allow"]
            method = allow["method"]
            host = allow["host"]
            path = allow["path"]
            self.assertIn(method, ("GET", "POST"), "only read methods")
            if host == "github.com":
                self.assertNotIn("git-receive-pack", path)
                if method == "POST":
                    self.assertIn(path, [p for m, p in EXPECTED_GITHUB_PATHS if m == "POST"],
                                  "the only allowed POST is git-upload-pack")
                github_paths.add((method, path))
            elif host == "api.github.com":
                self.assertEqual(method, "GET", "the API is read only")
                self.assertIn((method, path), EXPECTED_API_PATHS,
                              "an unexpected API rule: %s" % path)
                api_paths.add((method, path))
            else:
                self.fail("unexpected host %s" % host)
        self.assertEqual(github_paths, EXPECTED_GITHUB_PATHS)
        self.assertEqual(api_paths, EXPECTED_API_PATHS)

    def test_profile_covers_both_fixed_repositories_clone_paths(self):
        # Every repository a definition names must be clonable through the
        # profile: both URL spellings (with and without .git) of the repo
        # path, for both info/refs and git-upload-pack.
        for repo in EXPECTED_REPOS:
            path_base = "/" + repo.split("github.com/")[1]
            for suffix in (path_base, path_base[:-4] if path_base.endswith(".git") else path_base):
                for leaf in ("info/refs", "git-upload-pack"):
                    method = "POST" if leaf == "git-upload-pack" else "GET"
                    path = "%s/%s" % (suffix, leaf)
                    self.assertTrue(
                        any(match_path_glob(path, p) and m == method
                            for m, p in EXPECTED_GITHUB_PATHS),
                        "no rule covers %s %s" % (method, path))

    def test_the_glob_stays_inside_one_pulp_repository(self):
        # The Gate's own matcher, with the Gate's own edge cases
        # (policy_test.go) plus the one-off ones: * is exactly one
        # segment, ** zero or more, and a query string is not matched
        # against at all (it is not part of the path the Gate sees).
        cases = [
            # a * covers one repository name, .git spelling included
            ("/pulp/pulpcore/info/refs", "/pulp/*/info/refs", True),
            ("/pulp/pulpcore.git/info/refs", "/pulp/*/info/refs", True),
            ("/pulp/hosted-agents/git-upload-pack", "/pulp/*/git-upload-pack", True),
            ("/pulp/hosted-agents.git/git-upload-pack", "/pulp/*/git-upload-pack", True),
            # ...and never zero or two segments
            ("/pulp/info/refs", "/pulp/*/info/refs", False),
            ("/pulp/a/b/info/refs", "/pulp/*/info/refs", False),
            ("/pulp/a/../../etc/info/refs", "/pulp/*/info/refs", False),
            ("/pulp/a/git-upload-pack/b", "/pulp/*/git-upload-pack", False),
            # ** covers everything below one repository, and the
            # repository itself
            ("/repos/pulp/pulpcore", "/repos/pulp/*/**", True),
            ("/repos/pulp/pulpcore/commits/abc", "/repos/pulp/*/**", True),
            ("/repos/pulp/a/b/c", "/repos/pulp/*/**", True),
            # ...but never a second repository
            ("/repos/pulp/a/../b/c", "/repos/pulp/*/**", True),  # one string segment
            ("/repos/other/a", "/repos/pulp/*/**", False),
            ("/repos/pulp", "/repos/pulp/*/**", False),
            # the Gate's own cases, verbatim semantics
            ("/repos/owner/repo/issues", "/repos/*/repo/issues", True),
            ("/repos/issues", "/repos/*/issues", False),
            ("/repos/owner/sub/repo/issues", "/repos/*/repo/issues", False),
            ("/repos/owner", "/repos/*", True),
            ("/repos/owner/repo", "/repos/*", False),
            ("/repos/issues", "/repos/**/issues", True),
            ("/repos/owner/repo/sub/issues", "/repos/**/issues", True),
            ("/repos/owner/repo/anything", "/repos/**", True),
            ("/repos", "/repos/**", True),
            ("/any/path/here", "/**", True),
        ]
        for path, pattern, want in cases:
            got = match_path_glob(path, pattern)
            self.assertEqual(got, want, "%s vs %s" % (path, pattern))
        # every glob rule in the profile behaves like the matcher above
        for rule in self.profile["rules"]:
            allow = rule["allow"]
            for path, pattern, want in cases:
                if pattern == allow["path"]:
                    self.assertEqual(
                        match_path_glob(path, allow["path"]), want,
                        "rule %s disagrees on %s" % (allow["path"], path))


if __name__ == "__main__":
    unittest.main()
