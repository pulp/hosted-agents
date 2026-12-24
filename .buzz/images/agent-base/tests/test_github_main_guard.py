# Tests for github-main-guard (staff d95a62cc, 2026-12-24): only merge-bot-rh
# merges on pulp/hosted-agents. One test per refused form and one per allowed
# form, each through the guard's own CLI (api, gh, push), the surface the
# wrappers call. The guard is pure bash over jq, so the tests run it in place
# with no broker, no token and no network.
import os
import subprocess
import tempfile
import unittest

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GUARD = os.path.join(BASE, "github-main-guard")
REPO = "pulp/hosted-agents"


class Guard:
    """One guard invocation. push() feeds refspec lines on stdin."""

    def __init__(self, sub):
        self.sub = sub
        self.args = []

    def __call__(self, *args, stdin=None):
        return subprocess.run(
            ["bash", GUARD, self.sub, *args],
            input=stdin, capture_output=True, text=True,
        )

    def ok(self, *args, **kw):
        r = self(*args, **kw)
        self.last = r
        return r.returncode == 0, r

    def refused(self, *args, **kw):
        r = self(*args, **kw)
        self.last = r
        return r.returncode == 2, r


class GuardCase(unittest.TestCase):
    def assertOk(self, ok, r, what):
        self.assertTrue(ok, f"{what} should pass:\n{r.stderr}")

    def assertRefused(self, ok, r, what, needle="merge-bot-rh"):
        self.assertTrue(ok, f"{what} should be refused, exit was {r.returncode}")
        self.assertIn("github-main-guard", r.stderr)
        self.assertIn(needle, r.stderr)


class TestApi(GuardCase):
    g = Guard("api")

    def test_merge_pull_request_refused(self):
        self.assertRefused(*self.g.refused(
            "PUT", f"/repos/{REPO}/pulls/12/merge", '{"merge_method":"merge"}'),
            "PUT pulls/N/merge")

    def test_merge_branches_endpoint_refused(self):
        self.assertRefused(*self.g.refused(
            "POST", f"/repos/{REPO}/merges", "{}"), "POST merges")

    def test_write_main_ref_refused(self):
        self.assertRefused(*self.g.refused(
            "PUT", f"/repos/{REPO}/git/refs/heads/main", '{"sha":"abc"}'),
            "PUT git/refs/heads/main")

    def test_create_main_ref_refused(self):
        self.assertRefused(*self.g.refused(
            "POST", f"/repos/{REPO}/git/refs", '{"ref":"refs/heads/main","sha":"abc"}'),
            "POST git/refs with refs/heads/main")

    def test_contents_write_on_main_refused(self):
        self.assertRefused(*self.g.refused(
            "PUT", f"/repos/{REPO}/contents/README.md", '{"message":"m","content":"QQ=="}'),
            "contents write with no branch named")

    def test_contents_write_branch_main_refused(self):
        self.assertRefused(*self.g.refused(
            "PUT", f"/repos/{REPO}/contents/README.md", '{"branch":"main","message":"m"}'),
            "contents write naming main")

    def test_off_allowlist_write_refused(self):
        self.assertRefused(*self.g.refused(
            "PATCH", f"/repos/{REPO}", '{"default_branch":"x"}'),
            "repo edit")

    def test_graphql_merge_mutation_refused(self):
        self.assertRefused(*self.g.refused(
            "POST", "/graphql", '{"query":"mutation{mergePullRequest(input:{}){}}"}'),
            "graphql mergePullRequest")

    def test_open_pull_request_allowed(self):
        self.assertOk(*self.g.ok(
            "POST", f"/repos/{REPO}/pulls", '{"title":"t","head":"b","base":"main"}'),
            "POST pulls (base main is fine: a PR is not a merge)")

    def test_edit_pull_request_allowed(self):
        self.assertOk(*self.g.ok(
            "PATCH", f"/repos/{REPO}/pulls/12", '{"title":"t"}'), "PATCH pulls/N")

    def test_comment_allowed(self):
        self.assertOk(*self.g.ok(
            "POST", f"/repos/{REPO}/issues/3/comments", '{"body":"b"}'), "issue comment")

    def test_labels_allowed(self):
        self.assertOk(*self.g.ok(
            "POST", f"/repos/{REPO}/issues/3/labels", '{"labels":["x"]}'), "add labels")
        self.assertOk(*self.g.ok(
            "DELETE", f"/repos/{REPO}/issues/3/labels/bug"), "delete label")

    def test_create_branch_ref_allowed(self):
        self.assertOk(*self.g.ok(
            "POST", f"/repos/{REPO}/git/refs", '{"ref":"refs/heads/feature","sha":"abc"}'),
            "POST git/refs branch")

    def test_create_tag_ref_allowed(self):
        self.assertOk(*self.g.ok(
            "POST", f"/repos/{REPO}/git/refs", '{"ref":"refs/tags/buzz-agent-pulpbot-v0.1.0","sha":"abc"}'),
            "POST git/refs tag")

    def test_contents_write_named_branch_allowed(self):
        self.assertOk(*self.g.ok(
            "PUT", f"/repos/{REPO}/contents/README.md", '{"branch":"feature","message":"m"}'),
            "contents write on a branch")

    def test_read_allowed(self):
        self.assertOk(*self.g.ok("GET", f"/repos/{REPO}/pulls"), "GET")
        self.assertOk(*self.g.ok("HEAD", f"/repos/{REPO}/pulls/12"), "HEAD")

    def test_other_repo_merge_allowed(self):
        # The guard is scoped to the one repo whose main merge-bot-rh merges.
        self.assertOk(*self.g.ok(
            "PUT", "/repos/pulp/pulp-service/pulls/12/merge", "{}"),
            "merge on another repo")

    def test_graphql_query_allowed(self):
        self.assertOk(*self.g.ok(
            "POST", "/graphql", '{"query":"query{viewer{login}}"}'), "graphql query")


class TestGh(GuardCase):
    g = Guard("gh")

    def test_pr_merge_refused(self):
        self.assertRefused(*self.g.refused("pr", "merge", "12", "-R", REPO),
                            "gh pr merge -R")

    def test_pr_merge_auto_refused(self):
        self.assertRefused(*self.g.refused("pr", "merge", "12", "--repo", REPO, "--auto"),
                            "gh pr merge --auto")

    def test_pr_merge_repo_flag_attached_refused(self):
        self.assertRefused(*self.g.refused("pr", "merge", "12", f"-R{REPO}"),
                            "gh pr merge -Rrepo")

    def test_pr_merge_in_cwd_hosted_repo_refused(self):
        with tempfile.TemporaryDirectory() as d:
            subprocess.run(["git", "init", "-q", d], check=True)
            subprocess.run(["git", "-C", d, "remote", "add", "origin",
                            "https://github.com/pulp/hosted-agents.git"], check=True)
            r = subprocess.run(["bash", GUARD, "gh", "pr", "merge", "12"],
                               cwd=d, capture_output=True, text=True)
            self.assertEqual(r.returncode, 2, r.stderr + " should be refused")
            self.assertIn("merge-bot-rh", r.stderr)

    def test_pr_merge_other_repo_allowed(self):
        self.assertOk(*self.g.ok("pr", "merge", "12", "-R", "pulp/pulp-service"),
                      "gh pr merge on another repo")

    def test_pr_edit_allowed(self):
        self.assertOk(*self.g.ok("pr", "edit", "12", "-R", REPO, "--title", "t"),
                      "gh pr edit")

    def test_api_merge_refused(self):
        self.assertRefused(*self.g.refused(
            "api", "-X", "PUT", f"repos/{REPO}/pulls/1/merge"), "gh api merge")

    def test_api_main_ref_refused(self):
        self.assertRefused(*self.g.refused(
            "api", "--method", "PUT", f"repos/{REPO}/git/refs/heads/main", "-f", "sha=abc"),
            "gh api main ref write")

    def test_api_create_main_ref_refused(self):
        self.assertRefused(*self.g.refused(
            "api", "-X", "POST", f"repos/{REPO}/git/refs",
            "-f", "ref=refs/heads/main", "-f", "sha=abc"),
            "gh api create refs/heads/main")

    def test_api_contents_without_branch_refused(self):
        self.assertRefused(*self.g.refused(
            "api", "-X", "PUT", f"repos/{REPO}/contents/x.md",
            "-f", "message=m", "-f", "content=QQ"),
            "gh api contents with no branch")

    def test_api_graphql_merge_mutation_refused(self):
        self.assertRefused(*self.g.refused(
            "api", "graphql", "-f", "query=mutation{mergePullRequest(input:{}){}}"),
            "gh api graphql merge")

    def test_graphql_auto_merge_mutation_refused(self):
        self.assertRefused(*self.g.refused(
            "graphql", "-f", "query=mutation{enablePullRequestAutoMerge(input:{}){}}"),
            "gh graphql auto-merge")

    def test_graphql_input_refused(self):
        self.assertRefused(*self.g.refused(
            "graphql", "--input", "/tmp/q.txt"), "gh graphql --input", needle="cannot be screened")

    def test_api_open_pr_allowed(self):
        self.assertOk(*self.g.ok(
            "api", "-X", "POST", f"repos/{REPO}/pulls",
            "-f", "title=t", "-f", "head=b", "-f", "base=main"),
            "gh api open a pull request")

    def test_api_create_branch_allowed(self):
        self.assertOk(*self.g.ok(
            "api", "-X", "POST", f"repos/{REPO}/git/refs",
            "-f", "ref=refs/heads/feature", "-f", "sha=abc"),
            "gh api create a branch ref")

    def test_api_read_allowed(self):
        self.assertOk(*self.g.ok("api", f"repos/{REPO}/pulls"), "gh api GET")

    def test_api_other_repo_merge_allowed(self):
        self.assertOk(*self.g.ok(
            "api", "-X", "PUT", "repos/pulp/pulp-service/pulls/1/merge"),
            "gh api merge on another repo")


class TestPush(GuardCase):
    g = Guard("push")

    def push(self, url, lines):
        return self.g("origin", url, stdin="".join(l + "\n" for l in lines))

    def test_push_to_main_refused(self):
        r = self.push("https://github.com/pulp/hosted-agents.git",
                      ["refs/heads/x abcdef refs/heads/main 000000"])
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertIn("merge-bot-rh", r.stderr)

    def test_head_colon_main_refused(self):
        # HEAD:main arrives at the hook as refs/heads/main.
        r = self.push("https://github.com/pulp/hosted-agents",
                      ["refs/heads/x abcdef refs/heads/main 000000"])
        self.assertEqual(r.returncode, 2, r.stderr)

    def test_force_push_main_refused(self):
        # +x:refs/heads/main also arrives as refs/heads/main.
        r = self.push("git@github.com:pulp/hosted-agents.git",
                      ["refs/heads/x abcdef refs/heads/main 000000"])
        self.assertEqual(r.returncode, 2, r.stderr)

    def test_push_all_with_main_refused(self):
        r = self.push("https://github.com/pulp/hosted-agents.git",
                      ["refs/heads/a abc refs/heads/a 000",
                       "refs/heads/b abc refs/heads/main 000"])
        self.assertEqual(r.returncode, 2, r.stderr)

    def test_delete_main_refused(self):
        r = self.push("https://github.com/pulp/hosted-agents.git",
                      ["(delete) 000000 refs/heads/main abcdef"])
        self.assertEqual(r.returncode, 2, r.stderr)

    def test_branch_push_allowed(self):
        r = self.push("https://github.com/pulp/hosted-agents.git",
                      ["refs/heads/feature abc refs/heads/feature 000"])
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_tag_push_allowed(self):
        r = self.push("git@github.com:pulp/hosted-agents.git",
                      ["refs/tags/buzz-agent-pulpbot-v0.1.0 abc refs/tags/buzz-agent-pulpbot-v0.1.0 000"])
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_main_push_other_repo_allowed(self):
        r = self.push("https://github.com/pulp/pulp-service.git",
                      ["refs/heads/x abc refs/heads/main 000"])
        self.assertEqual(r.returncode, 0, r.stderr)


class TestWrapperCallSites(unittest.TestCase):
    """The wrappers call the guard before anything is forwarded."""

    def test_github_api_calls_the_guard(self):
        s = open(os.path.join(BASE, "..", "buzz-agent-cos-rh", "bin", "github-api")).read()
        self.assertIn('github-main-guard api "$method" "$path"', s)
        self.assertLess(s.index('github-main-guard api "$method" "$path"'),
                        s.index('exec broker-client github-api'))

    def test_gh_stubs_call_the_guard_in_both_paths(self):
        for img in ("buzz-agent-pulpbot", "buzz-agent-experiments-rh"):
            s = open(os.path.join(BASE, "..", img, "bin", "gh")).read()
            self.assertIn('github-main-guard gh "$@"', s)
            # Session path: before the forward to the sidecar.
            self.assertLess(s.index('github-main-guard gh "$@"'),
                            s.index('exec gh-file-args session'))
            # Broker path: before the token is loaded and gh runs.
            self.assertLess(s.rindex('github-main-guard gh "$@"'),
                            s.index('export GH_TOKEN') if 'export GH_TOKEN' in s
                            else s.index('GH_TOKEN="$(cat'))

    def test_entrypoint_sets_hooks_path(self):
        s = open(os.path.join(BASE, "agent-entrypoint")).read()
        self.assertIn("git config --global core.hooksPath /usr/local/share/agent-hooks", s)

    def test_pre_push_forwards_to_the_guard(self):
        s = open(os.path.join(BASE, "pre-push")).read()
        self.assertIn('exec github-main-guard push "$@"', s)


if __name__ == "__main__":
    unittest.main()
