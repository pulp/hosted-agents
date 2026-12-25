# The leak-proofing proof for the agent images (goal item 2, the build-test
# half): every credential-holding wrapper must forward to the secret-broker
# sidecar (exec broker-client) BEFORE its first secret-path reference, so a
# session that runs one can never reach a mounted file, and BROKER_MODE must
# gate the local path. cos-tick must read no token file itself. Run by
# test-broker-stubs.yml whenever any agent image's wrappers change.
#
# The lower half of the file runs the alcove-dev control tools for real:
# gh-label-guard bypasses, the alcove run guard, the whole alcove-gate twice
# against stubbed gh, glab, oc-ro and buzz, and goal-yes's yes checks
# (staff review of PR 97, 2026-12-23). Nothing here reads a secret.
import atexit
import importlib.machinery
import importlib.util
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
import unittest
import unittest.mock

IMAGES = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
ALCOVE_BIN = os.path.join(IMAGES, "buzz-agent-alcove-dev", "bin")

# The bin/ scripts run by these tests are 100644 in git; the Containerfiles
# chmod 0755 them into /usr/local/bin at build time, so the tests do the same
# here: each image's bin/ is copied into a temp tree, every file chmod 0755,
# and everything below runs from that copy, matching the built image (staff
# review of PR 100, fourth round).
IMAGES_SRC = IMAGES
EXEC_ROOT = tempfile.mkdtemp(prefix="broker-stub-bin-")
for _image in ("agent-base", "buzz-agent-alcove-dev", "buzz-agent-auditor-rh",
               "buzz-agent-cos-rh", "buzz-agent-experiments-rh", "buzz-agent-pulpbot"):
    if _image == "agent-base":
        os.makedirs(os.path.join(EXEC_ROOT, _image))
        for _name in ("broker-start", "git-credential-broker"):
            shutil.copy(os.path.join(IMAGES_SRC, _image, _name),
                        os.path.join(EXEC_ROOT, _image, _name))
        continue
    shutil.copytree(os.path.join(IMAGES_SRC, _image, "bin"),
                    os.path.join(EXEC_ROOT, _image, "bin"))
    for _dir, _, _files in os.walk(os.path.join(EXEC_ROOT, _image, "bin")):
        for _name in _files:
            os.chmod(os.path.join(_dir, _name), 0o755)
atexit.register(shutil.rmtree, EXEC_ROOT, ignore_errors=True)
IMAGES = EXEC_ROOT
ALCOVE_BIN = os.path.join(IMAGES, "buzz-agent-alcove-dev", "bin")


def wrapper(image, name):
    path = os.path.join(IMAGES, image, "bin", name)
    with open(path) as f:
        return f.read(), path


class ForwardingTest(unittest.TestCase):
    def check(self, image, name, stdio=False):
        src, path = wrapper(image, name)
        self.assertIn("BROKER_MODE", src, f"{path} has no BROKER_MODE guard")
        guard = src.index("BROKER_MODE")
        fwd = src.index("exec broker-client")
        self.assertLess(guard, fwd, f"{path}: the guard must come first")
        if stdio:
            self.assertIn("--stdio", src[guard:fwd + 40], f"{path} must use the stdio bridge")
        # A secret reference before the guard would run in the session
        # container: forbidden. After it is the sidecar's local path.
        secret = src.find("/run/secrets")
        if secret != -1:
            self.assertLess(fwd, secret, f"{path} touches a secret path before forwarding")

    def test_cos_rh(self):
        self.check("buzz-agent-cos-rh", "github-api")

    def test_auditor_rh(self):
        self.check("buzz-agent-auditor-rh", "transcripts-get")

    def test_pulpbot(self):
        for name in ("sumo-search", "cloudwatch-logs", "pulp-api", "gabi-query",
                     "reach-selftest", "rds-pi", "oc-ro", "glitchtip"):
            self.check("buzz-agent-pulpbot", name)
        self.check("buzz-agent-pulpbot", "jira-mcp", stdio=True)
        # gh and glab delegate their broker forward to gh-file-args (staff
        # review of PR 99), so their forwarding invariant moves there.
        for name in ("gh", "glab"):
            src, path = wrapper("buzz-agent-pulpbot", name)
            self.assertIn("BROKER_MODE", src, path)
            self.assertLess(src.index("BROKER_MODE"), src.index("/run/secrets"), path)
        fsrc, fpath = wrapper("buzz-agent-pulpbot", "gh-file-args")
        self.assertIn("broker-client", fsrc, fpath)
        self.assertNotIn("/run/secrets", fsrc, fpath)
        # jira-selftest is python; its guard execs broker-client too.
        src, path = wrapper("buzz-agent-pulpbot", "jira-selftest")
        self.assertIn('os.execvp("broker-client"', src, path)
        self.assertLess(src.index("os.execvp"), src.index("/run/secrets"), path)

    def test_experiments_rh(self):
        for name in ("sumo-search", "cloudwatch-logs", "clearance-watch",
                     "rds-pi", "oc-ro", "reach-selftest"):
            self.check("buzz-agent-experiments-rh", name)
        self.check("buzz-agent-experiments-rh", "jira-mcp", stdio=True)
        for name in ("gh", "glab"):
            src, path = wrapper("buzz-agent-experiments-rh", name)
            self.assertIn("BROKER_MODE", src, path)
            self.assertLess(src.index("BROKER_MODE"), src.index("/run/secrets"), path)
        fsrc, fpath = wrapper("buzz-agent-experiments-rh", "gh-file-args")
        self.assertIn("broker-client", fsrc, fpath)
        self.assertNotIn("/run/secrets", fsrc, fpath)
        src, path = wrapper("buzz-agent-experiments-rh", "jira-selftest")
        self.assertIn('os.execvp("broker-client"', src, path)
        self.assertLess(src.index("os.execvp"), src.index("/run/secrets"), path)

    def test_alcove_dev(self):
        for name in ("alcove", "oc-ro", "reach-selftest"):
            self.check("buzz-agent-alcove-dev", name)
        # glab delegates its broker forward to gh-file-args, the same as gh.
        src, path = wrapper("buzz-agent-alcove-dev", "glab")
        self.assertIn("BROKER_MODE", src, path)
        self.assertLess(src.index("BROKER_MODE"), src.index("/run/secrets"), path)
        # gh delegates its broker forward to gh-file-args (staff review of
        # PR 99), so the forwarding invariant moves there: the helper execs
        # broker-client and touches no secret path itself.
        src, path = wrapper("buzz-agent-alcove-dev", "gh")
        self.assertIn("BROKER_MODE", src, path)
        self.assertLess(src.index("BROKER_MODE"), src.index("/run/secrets"), path)
        fsrc, fpath = wrapper("buzz-agent-alcove-dev", "gh-file-args")
        self.assertIn("broker-client", fsrc, fpath)
        self.assertNotIn("/run/secrets", fsrc, fpath)
        self.assertNotIn("GH_TOKEN", fsrc, fpath)

    def test_alcove_stub_guards_and_pins_the_bridge(self):
        src, path = wrapper("buzz-agent-alcove-dev", "alcove")
        # The run guard runs before the forward, so both paths refuse.
        call = src.index("alcove-run-guard")
        fwd = src.index("exec broker-client")
        self.assertLess(call, fwd, f"{path}: the run guard must run before the forward")
        for refused in ("--server|--server=*", "--username|--username=*",
                        "--password|--password=*"):
            self.assertIn(refused, src, path)
        guard = src.index("BROKER_MODE")
        self.assertLess(guard, src.index("$SEC/ALCOVE_TOKEN"), path)
        # The token only ever reaches the staging Bridge host, as Basic auth
        # credentials mapped onto the CLI's env vars.
        self.assertIn("alcove-bridge-pulp-stage.apps.rosa.hcmais01ue1.s9m2.p3.openshiftapps.com", src, path)
        self.assertIn("ALCOVE_SERVER", src, path)
        self.assertIn("exec /usr/bin/alcove", src, path)

    def test_alcove_dev_oc_ro_is_single_cluster(self):
        # alcove-dev's oc-ro is the shared tool narrowed to the one cluster
        # its charter names: the four Pulp namespace tokens are absent.
        src, path = wrapper("buzz-agent-alcove-dev", "oc-ro")
        # The only case the cluster switch accepts is pulp-stage-rosa, and
        # the four Pulp clusters appear nowhere, not even in a comment.
        self.assertIn("  pulp-stage-rosa)", src, path)
        for cluster in ("pulp-prod", "pulp-prod-workers", "pulp-stage-workers",
                        "crcp01ue1", "pulpp01ue1", "crcs02ue1", "pulps01ue1"):
            self.assertNotIn(cluster, src, path)

    def test_cos_tick_reads_no_token_file(self):
        src, path = wrapper("buzz-agent-cos-rh", "cos-tick")
        self.assertNotIn("GITHUB_TOKEN_FILE", src, path)
        self.assertIn("github-api", src, path)

    def test_gh_stubs(self):
        for image in ("buzz-agent-pulpbot", "buzz-agent-experiments-rh", "buzz-agent-alcove-dev"):
            src, path = wrapper(image, "gh")
            self.assertIn("BROKER_MODE", src, path)
            guard = src.index("BROKER_MODE")
            # The forward is delegated to gh-file-args (staff review of
            # PR 99), which execs broker-client itself.
            fwd = src.index("exec gh-file-args session")
            self.assertLess(guard, fwd, f"{path}: the guard must come first")
            # The sidecar path runs the real gh and reads the token only
            # after BROKER_MODE is set, pinned to github.com.
            self.assertIn("exec /usr/bin/gh", src, path)
            self.assertLess(guard, src.index("/usr/bin/gh"), path)
            self.assertLess(fwd, src.index("$SEC/GH_TOKEN"), path)
            self.assertIn("GH_HOST", src, path)
        # The stubs of the two non-alcove images are the same file.
        a, _ = wrapper("buzz-agent-pulpbot", "gh")
        b, _ = wrapper("buzz-agent-experiments-rh", "gh")
        self.assertEqual(a, b, "the pulpbot and experiments-rh gh stubs must not drift")

    def test_alcove_dev_gh_refuses_trigger_labels_before_the_forward(self):
        # staff 3b66fbde: adding a trigger label starts a .alcove/ agent, and
        # those agents are never part of alcove-dev's work. The guard runs
        # before the forward, so both paths refuse.
        src, path = wrapper("buzz-agent-alcove-dev", "gh")
        call = src.index("gh-label-guard")
        fwd = src.index("exec gh-file-args session")
        self.assertLess(call, fwd, f"{path}: the label guard must run before the forward")

    def test_alcove_dev_gh_refuses_issue_writes_on_main_repo(self):
        # staff afd3fdf5: goals live in alcove-ai/alcove-goals, so no issue
        # writes on alcove-ai/alcove at all. The guard runs before the
        # forward in the session path and before the token in the broker
        # path, so both refuse; reads, goal-repo writes and pull request
        # comments still pass.
        stub = os.path.join(ALCOVE_BIN, "gh")
        with tempfile.TemporaryDirectory() as d:
            fake = os.path.join(d, "gh-file-args")
            with open(fake, "w") as f:
                f.write('#!/bin/sh\necho passed-through\n')
            os.chmod(fake, 0o755)
            guard = os.path.join(d, "gh-label-guard")
            with open(guard, "w") as f:
                f.write('#!/bin/sh\nexit 0\n')
            os.chmod(guard, 0o755)
            env = dict(os.environ, PATH=d + ":" + os.environ["PATH"])
            for argv in (
                ["issue", "create", "-R", "alcove-ai/alcove", "--title", "t"],
                ["issue", "create", "--repo=alcove-ai/alcove", "--title", "t"],
                ["issue", "edit", "7", "-R", "alcove-ai/alcove"],
                ["issue", "comment", "7", "--repo", "alcove-ai/alcove",
                 "--body", "x"],
                ["issue", "close", "7", "-R", "alcove-ai/alcove"],
                ["issue", "reopen", "7", "-R", "alcove-ai/alcove"],
                ["api", "-X", "POST", "repos/alcove-ai/alcove/issues",
                 "-f", "title=x"],
                ["api", "repos/alcove-ai/alcove/issues", "-f", "title=x"],
                ["api", "-X", "PATCH", "repos/alcove-ai/alcove/issues/7",
                 "-f", "state=closed"],
                ["api", "-X", "POST",
                 "repos/alcove-ai/alcove/issues/7/comments", "-f", "body=x"],
                ["api", "--method", "PUT", "repos/alcove-ai/alcove/issues/7"],
                ["api", "-XPOST",
                 "https://api.github.com/repos/alcove-ai/alcove/issues"],
            ):
                for broker in ("", "1"):
                    envb = dict(env, BROKER_MODE=broker) if broker else env
                    p = subprocess.run([stub, *argv], capture_output=True,
                                       text=True, env=envb, input="")
                    self.assertEqual(p.returncode, 2,
                                     f"{argv} broker={broker}: must refuse")
                    self.assertIn("afd3fdf5", p.stderr)
            # Reads on the main repo, writes on the goals repo, and pull
            # request comments stay open (session path: the fake helper
            # answers, so the stub must not refuse).
            for argv in (
                ["issue", "view", "7", "-R", "alcove-ai/alcove"],
                ["issue", "list", "--repo", "alcove-ai/alcove"],
                ["issue", "create", "-R", "alcove-ai/alcove-goals",
                 "--title", "t"],
                ["issue", "comment", "7", "--repo", "alcove-ai/alcove-goals",
                 "--body", "x"],
                ["pr", "comment", "7", "-R", "alcove-ai/alcove",
                 "--body", "x"],
                ["api", "repos/alcove-ai/alcove/issues/7"],
                ["api", "-X", "GET",
                 "repos/alcove-ai/alcove/issues/7/comments"],
            ):
                p = subprocess.run([stub, *argv], capture_output=True,
                                   text=True, env=env, input="")
                self.assertEqual(p.returncode, 0,
                                 f"{argv}: must pass, got {p.stderr}")
                self.assertIn("passed-through", p.stdout)

    def test_gh_body_guard_wiring(self):
        # staff c79337cc (Brian's Claude): the goal issue body was wiped by
        # an empty edit on 2026-12-24, so the gh stub refuses an empty or
        # half-length body itself. Reading the current body needs the
        # token, so the guard runs broker side, after the token load and
        # before the real gh; the built-in self test covers both cases
        # (empty and half-length) and the escape flag.
        src, path = wrapper("buzz-agent-alcove-dev", "gh")
        call = src.index("gh-body-guard")
        self.assertLess(src.index("SEC/GH_TOKEN"), call,
                        f"{path}: the body guard runs after the token load")
        self.assertLess(call, src.index("exec /usr/bin/gh"), path)
        self.assertIn("gh-body-guard", src, path)
        p = subprocess.run(["python3", os.path.join(ALCOVE_BIN, "gh-body-guard"), "--test"],
                           capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("0 failures", p.stdout)

    def test_bin_helpers_called_by_name_are_chmodded(self):
        # bench 9525adb0 (Brian's Claude): gh-body-guard was invoked by
        # name from the gh stub but missing from the Containerfile's chmod
        # 0755 list, so in the built image every gh call died with
        # permission denied. The test setup chmods every bin/ file, so only
        # this cross-check catches it: every bin/ file another bin/ script
        # names must be chmod 0755 in the Containerfile. Git keeps 100644;
        # merge-bot refuses mode changes.
        image = os.path.join(IMAGES_SRC, "buzz-agent-alcove-dev")
        with open(os.path.join(image, "Containerfile")) as f:
            cf = f.read()
        block = cf[cf.index("chmod 0755"):cf.index("chmod 0644")]
        names = sorted(os.listdir(os.path.join(image, "bin")))
        for name in names:
            with open(os.path.join(image, "bin", name)) as f:
                src = f.read()
            for other in names:
                if other == name:
                    continue
                # A bare word hit, not part of a longer name or a path
                # segment: "alcove-gate" must not count as "alcove".
                if re.search(rf"(?<![\w./-]){re.escape(other)}(?![\w.-])", src):
                    self.assertIn(
                        f"/usr/local/bin/{other}", block,
                        f"{other} is called by name from {name} but is not "
                        "in the Containerfile's chmod 0755 list")

    def test_every_forwarding_tool_is_in_its_deployments_broker_tools(self):
        # staff ef6d3a00 (Brian's Claude, 2026-12-25): reach-selftest was
        # missing from the BROKER_TOOLS of experiments-rh and alcove-dev, so
        # the broker refused it and the entrypoint's boot "|| true" hid the
        # refusal. Every bin/ tool whose session path execs broker-client must
        # be allowlisted in its own deployment, in BROKER_TOOLS or
        # BROKER_SPAWN_TOOLS: the name the stub forwards under is the name the
        # broker checks. gh-file-args forwards under the name of the tool whose
        # argv it rewrites (gh or glab), so for it the test requires those two
        # names instead of its own.
        repo_root = os.path.dirname(os.path.dirname(IMAGES_SRC))
        for agent in ("cos-rh", "auditor-rh", "pulpbot",
                      "experiments-rh", "alcove-dev"):
            dep = os.path.join(repo_root, "deploy", "buzz-agents",
                               f"{agent}-deployment.yaml")
            with open(dep) as f:
                dep_src = f.read()
            allowed = set()
            for env in ("BROKER_TOOLS", "BROKER_SPAWN_TOOLS"):
                m = re.search(rf"name: {env}\n\s+value: ([^\n]+)", dep_src)
                if m:
                    allowed.update(x.strip() for x in m.group(1).split(","))
            image = os.path.join(IMAGES_SRC, f"buzz-agent-{agent}")
            for name in sorted(os.listdir(os.path.join(image, "bin"))):
                if not os.path.isfile(os.path.join(image, "bin", name)):
                    continue
                with open(os.path.join(image, "bin", name)) as f:
                    src = f.read()
                # the session-path forwards: bash `exec broker-client [flags] NAME`
                fwd = set(re.findall(
                    r'exec broker-client(?: --stdio)? "?([a-z0-9-]+)"?', src))
                # python execvp with a literal tool name
                fwd.update(re.findall(
                    r'execvp\("broker-client", \["broker-client", "([a-z0-9-]+)"',
                    src))
                if not fwd and 'execvp("broker-client", ["broker-client", tool]' in src:
                    fwd = {"gh", "glab"}
                for tool in fwd:
                    self.assertIn(
                        tool, allowed,
                        f"{agent}/bin/{name} forwards to broker tool '{tool}' "
                        f"but it is not in {agent}-deployment.yaml "
                        "BROKER_TOOLS/BROKER_SPAWN_TOOLS")

    def test_gh_body_guard_refusal_reaches_the_caller(self):
        # The whole broker path with the real guards: gh-file-args rewrites
        # nothing here (the body is inline), the current body is read with
        # a fake gh, and both wipe shapes are refused before anything runs.
        stub = os.path.join(ALCOVE_BIN, "gh")
        with tempfile.TemporaryDirectory() as d:
            fake_gh = os.path.join(d, "gh")
            with open(fake_gh, "w") as f:
                f.write("#!/bin/sh\nprintf %s '" + "x" * 600 + "'\n")
            os.chmod(fake_gh, 0o755)
            env = dict(os.environ, PATH=ALCOVE_BIN + ":" + os.environ["PATH"],
                       BROKER_MODE="1", GH_TOKEN="x",
                       GH_BODY_GUARD_GH=fake_gh)
            for extra in (["--body", ""], ["--body", "y" * 299]):
                p = subprocess.run(
                    [stub, "issue", "edit", "2", "-R", "alcove-ai/alcove-goals",
                     *extra],
                    capture_output=True, text=True, env=env, input="")
                self.assertEqual(p.returncode, 2, f"{extra}: must refuse")
                self.assertIn("c79337cc", p.stderr, f"{extra}: the refusal names the decision")
            # --body-shrink-intended passes the allowlist, so the guard
            # sees it (this run stops at the body guard's own fetch fake:
            # the stub would exec the real gh next, which CI has no
            # credentials for). The flag still reaches gh-file-args's
            # broker allowlist on both routes.
            p = subprocess.run(
                ["python3", os.path.join(ALCOVE_BIN, "gh-file-args"), "broker",
                 "issue", "edit", "2", "-R", "alcove-ai/alcove-goals",
                 "--body-shrink-intended", "--body", "y"],
                capture_output=True, text=True, input="")
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            self.assertIn("--body-shrink-intended", p.stdout)
            p = subprocess.run(
                ["python3", os.path.join(ALCOVE_BIN, "gh-file-args"), "broker",
                 "api", "-X", "PATCH", "repos/alcove-ai/alcove-goals/issues/2",
                 "--body-shrink-intended", "-f", "body=y"],
                capture_output=True, text=True, input="")
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            self.assertIn("--body-shrink-intended", p.stdout)

    def test_alcove_dev_gh_refuses_unless_clearly_allowed(self):
        # staff d7c9de7f (Brian's Claude's review of PR 102): the first cut
        # only refused writes aimed at alcove-ai/alcove, so every other
        # spelling passed. The guard now refuses unless the call is clearly
        # allowed: issue writes need an explicit -R alcove-ai/alcove-goals
        # and no issue link to another repo, transfer is refused outright,
        # api issue writes outside the goals repo are refused in lower case
        # whatever the field spelling, and graphql mutations never pass.
        stub = os.path.join(ALCOVE_BIN, "gh")
        with tempfile.TemporaryDirectory() as d:
            fake = os.path.join(d, "gh-file-args")
            with open(fake, "w") as f:
                f.write('#!/bin/sh\necho passed-through\n')
            os.chmod(fake, 0o755)
            guard = os.path.join(d, "gh-label-guard")
            with open(guard, "w") as f:
                f.write('#!/bin/sh\nexit 0\n')
            os.chmod(guard, 0o755)
            env = dict(os.environ, PATH=d + ":" + os.environ["PATH"])
            # Refused: the bypasses from the review, in both paths.
            for argv in (
                # issue link instead of -R
                ["issue", "comment",
                 "https://github.com/alcove-ai/alcove/issues/7",
                 "--body", "x"],
                ["issue", "close",
                 "https://github.com/alcove-ai/alcove/issues/7"],
                # -R spellings and case that are not the goals repo
                ["issue", "delete", "7", "-R", "Alcove-AI/Alcove"],
                ["issue", "lock", "7", "-R", "github.com/alcove-ai/alcove"],
                ["issue", "reopen", "7",
                 "-R", "https://github.com/alcove-ai/alcove"],
                # subcommands the first cut never listed
                ["issue", "delete", "7", "-R", "alcove-ai/alcove"],
                ["issue", "lock", "7", "-R", "alcove-ai/alcove"],
                # transfer, even naming the goals repo
                ["issue", "transfer", "7", "-R", "alcove-ai/alcove-goals",
                 "-R", "alcove-ai/alcove"],
                # an issue link to another repo alongside -R goals
                ["issue", "comment", "alcove-ai/alcove#7",
                 "-R", "alcove-ai/alcove-goals", "--body", "x"],
                ["issue", "comment",
                 "https://github.com/alcove-ai/alcove/issues/7",
                 "-R", "alcove-ai/alcove-goals", "--body", "x"],
                # no -R at all
                ["issue", "create", "--title", "t"],
                # unknown subcommands are not free either
                ["issue", "milestone", "-R", "alcove-ai/alcove-goals"],
                # api: case, and every spelling of the field flags
                ["api", "repos/Alcove-AI/Alcove/issues", "-f", "title=x"],
                ["api", "repos/alcove-ai/alcove/issues", "--field",
                 "title=x"],
                ["api", "repos/alcove-ai/alcove/issues", "-ftitle=x"],
                ["api", "repos/alcove-ai/alcove/issues",
                 "--raw-field=title=x"],
                ["api", "repos/alcove-ai/alcove/issues", "-Ftitle=x"],
                ["api", "repos/alcove-ai/alcove/issues/7", "--input", "-"],
                ["api", "--method", "post",
                 "repos/alcove-ai/alcove/issues"],
                ["api", "-XPOST",
                 "https://github.com/alcove-ai/alcove/issues/7"],
                # graphql mutations, by every route, and the routes that
                # hide the query from the scan
                ["graphql", "-f",
                 "query=mutation { createIssue(input:{}) { issue { number } } }"],
                ["graphql", "-f",
                 "query=mutation { addComment(input:{}) { commentEdge { node { body } } } }"],
                ["api", "graphql", "-f",
                 "query=mutation { createIssue(input:{}) { issue { number } } }"],
                ["graphql", "--input", "-"],
                ["api", "graphql", "--input", "-"],
                ["graphql", "-F", "query=@mutation.graphql"],
            ):
                for broker in ("", "1"):
                    envb = dict(env, BROKER_MODE=broker) if broker else env
                    p = subprocess.run([stub, *argv], capture_output=True,
                                       text=True, env=envb, input="")
                    self.assertEqual(p.returncode, 2,
                                     f"{argv} broker={broker}: must refuse")
                    self.assertIn("d7c9de7f", p.stderr)
            # Still clearly allowed: reads anywhere, writes on the goals
            # repo, pull request comments, graphql reads.
            for argv in (
                ["issue", "view",
                 "https://github.com/alcove-ai/alcove/issues/7"],
                ["issue", "list", "-R", "alcove-ai/alcove"],
                ["issue", "status"],
                ["issue", "comment",
                 "https://github.com/alcove-ai/alcove-goals/issues/3",
                 "-R", "alcove-ai/alcove-goals", "--body", "x"],
                ["issue", "lock", "7", "-R", "alcove-ai/alcove-goals"],
                ["pr", "comment", "7", "-R", "alcove-ai/alcove",
                 "--body", "x"],
                ["api", "repos/alcove-ai/alcove/pulls/7/comments",
                 "-f", "body=x"],
                ["api", "repos/alcove-ai/alcove-goals/issues",
                 "-f", "title=x"],
                ["api", "repos/alcove-ai/alcove/issues/7"],
                ["api", "-X", "GET",
                 "repos/alcove-ai/alcove/issues/7/comments"],
                ["graphql", "-f", "query={ viewer { login } }"],
            ):
                p = subprocess.run([stub, *argv], capture_output=True,
                                   text=True, env=env, input="")
                self.assertEqual(p.returncode, 0,
                                 f"{argv}: must pass, got {p.stderr}")
                self.assertIn("passed-through", p.stdout)

    def test_gh_label_guard(self):
        path = os.path.join(ALCOVE_BIN, "gh-label-guard")

        def guard(*args):
            return subprocess.run(["python3", path, *args], capture_output=True, text=True)

        # Refused: every route that would add a trigger label, including the
        # bundled and misplaced forms (staff review of PR 97).
        for args in (
            ("issue", "create", "--label", "needs-planning"),
            ("issue", "create", "-l", "needs-planning"),
            ("issue", "create", "-lneeds-planning"),
            ("issue", "new", "-l", "ready-for-dev"),
            ("pr", "new", "--label", "ready-for-dev"),
            ("issue", "-R", "o/r", "create", "--label", "ready-for-dev"),
            ("issue", "--label", "needs-planning", "create"),
            ("issue", "edit", "7", "--add-label", "ready-for-sdlc-v2"),
            ("pr", "create", "--label=ready-for-dev"),
            ("pr", "edit", "9", "--add-label=routing-test-triage"),
            ("api", "repos/o/r/issues/7/labels", "-f", "labels[]=needs-planning"),
            ("api", "repos/o/r/issues/7/labels", "-flabels[]=needs-planning"),
            ("api", "-XPOST", "repos/o/r/issues/7/labels", "-flabels[]=needs-planning"),
            ("api", "-X", "PUT", "repos/o/r/issues/7/labels/ready-for-dev"),
            ("graphql", "-f", "query={ createIssue(input:{labelIds:[\"x\"]}) { issue { number } } }"),
            ("graphql", "-f", "query={ updateIssue(input:{labelIds:[\"x\"]}) { issue { number } } }"),
            ("api", "repos/o/r/issues", "--input", "-"),
            ("api", "repos/o/r/issues", "--input=-"),
            ("api", "repos/o/r/issues", "--input", "/nonexistent-label-guard-input.json"),
            # Bundled short flags, case-sensitive names and labels[][name]
            # were forwarded unchecked (staff review of PR 99).
            ("pr", "create", "-dl", "needs-planning"),
            ("pr", "create", "-dlneeds-planning"),
            ("api", "repos/o/r/issues/7/labels", "-f", "labels[]=Needs-Planning"),
            ("api", "-X", "PATCH", "repos/o/r/issues/7", "-f", "labels[][name]=ready-for-dev"),
            # Staff review of PR 99, round two: a JSON value in a label
            # field on a /labels path has every string in it screened.
            ("api", "repos/o/r/issues/7/labels", "-f", 'labels[]=["ready-for-dev"]'),
            ("api", "-X", "POST", "repos/o/r/issues", "-F", "body=@decko thanks"),
        ):
            p = guard(*args)
            self.assertEqual(p.returncode, 2, f"{args}: must refuse, got {p.returncode} {p.stderr}")
            self.assertIn("3b66fbde", p.stderr, f"{args}: the refusal names the decision")
        # Allowed: reads, removals, non-trigger labels, the goal label.
        for args in (
            ("issue", "create", "--label", "bug"),
            ("issue", "-R", "o/r", "create", "--label", "bug"),
            ("pr", "create", "-dl", "bug"),
            ("api", "repos/o/r/issues/7/labels", "-f", "labels[]=BUG"),
            ("api", "-X", "PATCH", "repos/o/r/issues/7", "-f", "labels[][name]=bug"),
            # -f/--raw-field send the text as is (staff review of PR 99):
            # `-f body=@decko thanks` is literal, not a file read.
            ("api", "-X", "POST", "repos/o/r/issues", "-f", "body=@decko thanks"),
            ("issue", "list", "--label", "needs-planning"),
            ("issue", "edit", "7", "--remove-label", "needs-planning"),
            ("issue", "edit", "7", "--add-label", "alcove-dev-goal"),
            ("pr", "view", "9", "--json", "labels"),
            ("api", "repos/o/r/issues/7/labels/needs-planning"),
            ("api", "-X", "DELETE", "repos/o/r/issues/7/labels/needs-planning"),
            ("run", "list"),
        ):
            p = guard(*args)
            self.assertEqual(p.returncode, 0, f"{args}: must allow, got {p.returncode} {p.stderr}")
        # --input=file is read and screened like --input file.
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            f.write('{"labels": ["ready-for-dev"]}')
            trigger_input = f.name
        for extra in (["--input", trigger_input], [f"--input={trigger_input}"]):
            p = guard("api", "-X", "POST", "repos/o/r/issues", *extra)
            self.assertEqual(p.returncode, 2, f"{extra}: must refuse, got {p.returncode} {p.stderr}")
        os.unlink(trigger_input)
        # On a /labels path the body itself is the label list: a bare array
        # is screened string by string and unparseable JSON is refused
        # (staff review of PR 99); elsewhere prose stays open.
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            f.write('["ready-for-dev"]')
            bare_input = f.name
        p = guard("api", "-X", "POST", "repos/o/r/issues/7/labels", "--input", bare_input)
        self.assertEqual(p.returncode, 2, "a bare array of trigger labels must be refused")
        with open(bare_input, "w") as f:
            f.write('["bug"]')
        p = guard("api", "-X", "POST", "repos/o/r/issues/7/labels", "--input", bare_input)
        self.assertEqual(p.returncode, 0, p.stderr)
        with open(bare_input, "w") as f:
            f.write("not json")
        p = guard("api", "-X", "POST", "repos/o/r/issues/7/labels", "--input", bare_input)
        self.assertEqual(p.returncode, 2, "an unparseable body on a /labels path must be refused")
        p = guard("api", "-X", "POST", "repos/o/r/issues", "--input", bare_input)
        self.assertEqual(p.returncode, 0, "an unparseable body elsewhere stays allowed")
        os.unlink(bare_input)
        # A query read from a file (-F query=@file) is screened like --input
        # (staff review of PR 99: the file was never read).
        with tempfile.NamedTemporaryFile("w", suffix=".graphql", delete=False) as f:
            f.write("query { addLabelsToLabelable(input:{}) { clientMutationId } }")
            gql_input = f.name
        for extra in (["-F", "query=@" + gql_input], ["-Fquery=@" + gql_input]):
            p = guard("api", "graphql", *extra)
            self.assertEqual(p.returncode, 2, f"{extra}: must refuse, got {p.returncode} {p.stderr}")
        with open(gql_input, "w") as f:
            f.write("query { viewer { login } }")
        for extra in (["-F", "query=@" + gql_input], ["--field=query=@" + gql_input]):
            p = guard("api", "graphql", *extra)
            self.assertEqual(p.returncode, 0, f"{extra}: must allow, got {p.returncode} {p.stderr}")
        os.unlink(gql_input)
        p = guard("api", "graphql", "-F", "query=@/nonexistent-query.graphql")
        self.assertEqual(p.returncode, 2, "an unread @file value is refused")
        self.assertEqual(guard("--test").returncode, 0, "the built-in self test passes")

    def test_alcove_stub_refuses_run_control(self):
        # staff 3b66fbde: never start, retry or cancel the .alcove/ agents'
        # runs. The refusal goes through the real stub and the real guard,
        # with a fake broker, and the caller sees the guard's exit code: the
        # old stub turned every refusal into a silent exit 0.
        stub = os.path.join(ALCOVE_BIN, "alcove")
        guard = os.path.join(ALCOVE_BIN, "alcove-run-guard")
        with tempfile.TemporaryDirectory() as d:
            broker = os.path.join(d, "broker-client")
            with open(broker, "w") as f:
                f.write("#!/bin/sh\necho forwarded\nexit 0\n")
            os.chmod(broker, 0o755)
            env = dict(os.environ, PATH=d + ":" + ALCOVE_BIN + ":" + os.environ["PATH"])
            for args, want in (
                (["run", "do work"], 2),
                (["cancel", "sess-1"], 2),
                (["--team", "X", "run", "do work"], 2),
                (["--team", "X", "workflows", "run", "wf"], 2),
                (["workflows", "cancel", "1"], 2),
                (["agents", "run", "needs-planning"], 2),
                (["login"], 2),
                (["teams", "add-member", "t", "u"], 2),
                (["credentials", "create"], 2),
                (["--team", "X", "workflows", "runs"], 0),
                (["--team", "X", "workflows", "list"], 0),
                (["workflows", "export", "42"], 0),
                (["agents", "list"], 0),
                (["agents", "check-credentials"], 0),
                (["logs", "sess-1"], 0),
                (["status"], 0),
                (["list"], 0),
            ):
                p = subprocess.run([stub, *args], capture_output=True, text=True, env=env)
                self.assertEqual(p.returncode, want, f"{args}: want {want}, got {p.returncode} {p.stderr}")
                if want == 2:
                    self.assertNotIn("forwarded", p.stdout, f"{args}: a refusal must not forward")
                    if args[0] in ("login", "logout", "config", "profile"):
                        self.assertIn("credentials", p.stderr, f"{args}: the refusal says why")
                    else:
                        self.assertIn("3b66fbde", p.stderr, f"{args}: the refusal names the decision")
                else:
                    self.assertIn("forwarded", p.stdout, f"{args}: a read must forward")
            # The guard's own self test passes too.
            p = subprocess.run(["python3", guard, "--test"], capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            self.assertIn("0 failures", p.stdout)

    def test_gh_stub_refusal_reaches_the_caller(self):
        # The old `if ! guard; then exit $?` returned the status of the `!`,
        # so every refusal exited 0. Now the caller sees the guard's exit
        # code and a refusal never forwards (staff review of PR 97).
        stub = os.path.join(ALCOVE_BIN, "gh")
        with tempfile.TemporaryDirectory() as d:
            broker = os.path.join(d, "broker-client")
            with open(broker, "w") as f:
                f.write("#!/bin/sh\necho forwarded\nexit 0\n")
            os.chmod(broker, 0o755)
            env = dict(os.environ, PATH=d + ":" + ALCOVE_BIN + ":" + os.environ["PATH"])
            # -R alcove-ai/alcove-goals keeps this on the trigger-label
            # guard (staff d7c9de7f): without it the issue-write guard
            # refuses first.
            p = subprocess.run([stub, "issue", "create", "-R",
                                "alcove-ai/alcove-goals", "-l",
                                "needs-planning"],
                               capture_output=True, text=True, env=env)
            self.assertEqual(p.returncode, 2, f"refusal must exit 2, got {p.returncode} {p.stderr}")
            self.assertNotIn("forwarded", p.stdout)
            self.assertIn("3b66fbde", p.stderr)
            p = subprocess.run([stub, "issue", "create", "-R",
                                "alcove-ai/alcove-goals", "-l", "bug"],
                               capture_output=True, text=True, env=env)
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            self.assertIn("forwarded", p.stdout)

    def test_gh_stub_screens_input_file_and_forwards_it_on_stdin(self):
        # Staff review of PR 99: the broker container cannot see the
        # session's files, so the session side screens a --input file with
        # the guard and forwards its content on stdin as `--input -`; a
        # @file field value is screened and its content inlined. A trigger
        # body never forwards, and a literal `--input -` stays refused in
        # the session (the guard cannot screen the caller's stdin there).
        stub = os.path.join(ALCOVE_BIN, "gh")
        with tempfile.TemporaryDirectory() as d:
            broker = os.path.join(d, "broker-client")
            argv_file = os.path.join(d, "argv.log")
            stdin_file = os.path.join(d, "stdin.log")
            with open(broker, "w") as f:
                f.write('#!/bin/sh\nprintf "%s\\n" "$@" > "$ARGV_LOG"\ncat > "$STDIN_LOG"\n'
                        'echo forwarded\nexit 0\n')
            os.chmod(broker, 0o755)
            env = dict(os.environ, PATH=d + ":" + ALCOVE_BIN + ":" + os.environ["PATH"],
                        ARGV_LOG=argv_file, STDIN_LOG=stdin_file)

            def run(argv, stdin=None):
                return subprocess.run([stub, *argv], capture_output=True, text=True,
                                      env=env, input=stdin)

            body = os.path.join(d, "body.json")
            with open(body, "w") as f:
                f.write('{"title": "x", "labels": ["bug"]}')
            # The goals repo is the one repo whose issues may be written
            # (staff d7c9de7f), so these cases run there and the label
            # guard stays the layer under test.
            p = run(["api", "-X", "POST",
                     "repos/alcove-ai/alcove-goals/issues", "--input", body])
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertIn("forwarded", p.stdout)
            with open(argv_file) as f:
                sent = f.read().splitlines()
            self.assertIn("--input", sent)
            self.assertIn("-", sent[sent.index("--input") + 1], f"{sent}: --input - forwarded")
            self.assertNotIn(body, sent, "the session file path never reaches the broker")
            with open(stdin_file) as f:
                self.assertEqual(f.read(), '{"title": "x", "labels": ["bug"]}')

            with open(body, "w") as f:
                f.write('{"title": "x", "labels": ["ready-for-dev"]}')
            p = run(["api", "-X", "POST",
                     "repos/alcove-ai/alcove-goals/issues", "--input", body])
            self.assertEqual(p.returncode, 2, "a trigger body must be refused before the forward")
            self.assertNotIn("forwarded", p.stdout)
            self.assertIn("3b66fbde", p.stderr)

            p = run(["api", "-X", "POST",
                     "repos/alcove-ai/alcove-goals/issues", "--input", "-"],
                    stdin='{"labels": ["bug"]}')
            self.assertEqual(p.returncode, 2, "a session --input - stays refused")
            self.assertIn("3b66fbde", p.stderr)
            self.assertNotIn("forwarded", p.stdout)

            query = os.path.join(d, "query.graphql")
            with open(query, "w") as f:
                f.write("query { viewer { login } }")
            p = run(["api", "graphql", "-F", "query=@" + query])
            self.assertEqual(p.returncode, 0, p.stderr)
            with open(argv_file) as f:
                sent = f.read().splitlines()
            self.assertIn("query=query { viewer { login }", " ".join(sent))
            self.assertNotIn("@" + query, " ".join(sent))

            with open(query, "w") as f:
                f.write("query { addLabelsToLabelable(input:{}) { clientMutationId } }")
            p = run(["api", "graphql", "-F", "query=@" + query])
            self.assertEqual(p.returncode, 2, "a trigger query in a file must be refused")
            self.assertIn("3b66fbde", p.stderr)

            # File arguments across the broker (staff review of PR 99): the
            # body files on issue/pr/release commands are read session side
            # and forwarded as - with the content on stdin, and the
            # positional-file subcommands are refused outright.
            with open(body, "w") as f:
                f.write("a comment body")
            for argv, flag in (
                (["issue", "comment", "7", "-R", "alcove-ai/alcove-goals",
                  "--body-file", body], "--body-file"),
                (["issue", "comment", "7", "-R", "alcove-ai/alcove-goals",
                  f"--body-file={body}"], "--body-file"),
                (["issue", "comment", "7", "-R", "alcove-ai/alcove-goals",
                  "-F", body], "-F"),
                (["release", "create", "v1", "--notes-file", body], "--notes-file"),
                (["release", "create", "v1", "-F", body], "-F"),
            ):
                p = run(argv)
                self.assertEqual(p.returncode, 0, f"{argv}: {p.stderr}")
                with open(argv_file) as f:
                    sent = f.read().splitlines()
                self.assertIn(flag, sent)
                self.assertEqual("-", sent[sent.index(flag) + 1], f"{sent}: {flag} - forwarded")
                self.assertNotIn(body, sent, "the session file path never reaches the broker")
                with open(stdin_file) as f:
                    self.assertEqual(f.read(), "a comment body")
            for argv in (
                ["issue", "comment", "7", "--body-file", body, "--body-file", body],
                ["issue", "comment", "7", "--body-file", "/nonexistent-gh-stub-body"],
                ["release", "upload", "v1", body],
                ["release", "-R", "o/r", "upload", "v1", body],
                ["gist", "create", body],
            ):
                p = run(argv)
                self.assertEqual(p.returncode, 2, f"{argv}: must refuse, got {p.returncode}")
                self.assertNotIn("forwarded", p.stdout, f"{argv}: a refusal must not forward")

    def test_gh_file_args_self_test(self):
        # The helper is one file carried by three images; run the self test
        # once and hold the copies identical so they cannot drift.
        p = subprocess.run(["python3", os.path.join(ALCOVE_BIN, "gh-file-args"), "--test"],
                           capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("0 failures", p.stdout)
        ref = open(os.path.join(ALCOVE_BIN, "gh-file-args")).read()
        for image in ("buzz-agent-pulpbot", "buzz-agent-experiments-rh"):
            with open(os.path.join(IMAGES, image, "bin", "gh-file-args")) as f:
                self.assertEqual(f.read(), ref,
                                 f"{image}/bin/gh-file-args must match the alcove-dev copy")

    def test_pulpbot_gh_and_glab_stub_file_args(self):
        # The pulpbot and experiments-rh gh and glab stubs now share the
        # alcove-dev file-argument machinery (staff review of PR 99): the
        # session side reads the file and forwards its content, the broker
        # side refuses every file argument. Exercised on the pulpbot copy;
        # the drift tests above hold the others equal.
        for tool in ("gh", "glab"):
            stub = os.path.join(IMAGES, "buzz-agent-pulpbot", "bin", tool)
            with tempfile.TemporaryDirectory() as d:
                body = os.path.join(d, "body.json")
                with open(body, "w") as f:
                    f.write('{"title": "x"}')
                argv_file = os.path.join(d, "argv.log")
                stdin_file = os.path.join(d, "stdin.log")
                broker = os.path.join(d, "broker-client")
                with open(broker, "w") as f:
                    f.write('#!/bin/sh\nprintf "%s\\n" "$@" > "$ARGV_LOG"\ncat > "$STDIN_LOG"\n'
                            'echo forwarded\nexit 0\n')
                os.chmod(broker, 0o755)
                env = dict(os.environ,
                           PATH=d + ":" + os.path.dirname(stub) + ":" + os.environ["PATH"],
                           ARGV_LOG=argv_file, STDIN_LOG=stdin_file)
                p = subprocess.run([stub, "api", "x", "--input", body],
                                   capture_output=True, text=True, env=env, input="")
                self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
                self.assertIn("forwarded", p.stdout)
                argv = open(argv_file).read().splitlines()
                self.assertIn("--input", argv)
                self.assertEqual(argv[argv.index("--input") + 1], "-")
                self.assertEqual(open(stdin_file).read().strip(), '{"title": "x"}')
                # Broker mode refuses every file argument the wrapper did
                # not write itself, before the token is ever read.
                envb = dict(env, BROKER_MODE="1")
                body_cmds = ([["issue", "comment", "7", "--body-file", body]] if tool == "gh"
                             else [["mr", "create", "--body-file", body]])
                for argv_ in (
                    [["api", "x", "--input", body],
                     ["api", "graphql", "-F", "query=@" + body],
                     ["release", "upload", "v1", "asset.zip"]] + body_cmds
                ):
                    p = subprocess.run([stub, *argv_], capture_output=True, text=True,
                                       env=envb, input="")
                    self.assertEqual(p.returncode, 2, f"{tool} {argv_}: must refuse")
                    self.assertIn("PR 99", p.stderr, f"{tool} {argv_}: names the review")
                    token_name = "GH_TOKEN" if tool == "gh" else "GITLAB_TOKEN"
                    self.assertNotIn(token_name, p.stderr, f"{tool} {argv_}: refusal comes first")

    def test_aws_and_oc_ro_wrappers_refuse_broker_file_args(self):
        # File arguments across the broker (staff review of PR 99, the gaps
        # closed in PR 100): these wrappers run their client in the broker
        # container, where the credential files are mounted, so a flag that
        # makes it read a file there is refused before the credential is
        # ever read. oc-ro is a per-verb flag allowlist now, so -f/--filename
        # and every other file-reading or token-rerouting flag is refused by
        # not being on the list; the aws wrappers refuse every --cli-input-*
        # and any argument carrying a file:// or fileb:// value.
        for image in ("buzz-agent-pulpbot", "buzz-agent-experiments-rh"):
            env = dict(os.environ, BROKER_MODE="1")
            oc = os.path.join(IMAGES, image, "bin", "oc-ro")
            for argv in (
                ["pulp-prod", "get", "-f", "/tmp/x.yaml"],
                ["pulp-prod", "get", "--filename", "/tmp/x.yaml"],
                ["pulp-prod", "logs", "--filename", "x"],
                # PR 100: the output formats and flags that read broker
                # files, checked on types outside the pod env-value rule.
                ["pulp-prod", "get", "routes",
                 "-o", "custom-columns-file=/run/secrets/readonly/pulp-prod/token"],
                ["pulp-prod", "get", "routes",
                 "-ocustom-columns-file=/run/secrets/readonly/pulp-prod/token"],
                ["pulp-prod", "get", "routes", "-o", "templatefile",
                 "--template", "/run/secrets/readonly/pulp-prod/token"],
                ["pulp-prod", "get", "routes", "-o", "go-template-file=x"],
                ["pulp-prod", "get", "routes", "-o", "jsonpath-file=x"],
                ["pulp-prod", "get", "routes", "-o", "template",
                 "--template", "/run/secrets/readonly/pulp-prod/token"],
                ["pulp-prod", "get", "routes", "-k",
                 "/run/secrets/readonly"],
                ["pulp-prod", "get", "routes", "--kustomize",
                 "/run/secrets/readonly"],
                ["pulp-prod", "get", "routes",
                 "--client-key", "/run/secrets/readonly/pulp-prod/token"],
                ["pulp-prod", "get", "routes", "--debug"],
            ):
                p = subprocess.run([oc, *argv], capture_output=True, text=True,
                                   env=env, input="")
                self.assertEqual(p.returncode, 2, f"{image} {argv}: must refuse")
                self.assertIn("PR 100", p.stderr, f"{image} {argv}: names the review")
            # What the agents use still passes: the screening runs before
            # the token read, which fails here (no mount) with exit 3.
            for argv in (
                ["pulp-prod", "get", "svc", "-o", "wide"],
                ["pulp-prod", "get", "svc", "-ojsonpath={.items}"],
                ["pulp-prod", "get", "svc", "-o", "name"],
                ["pulp-prod", "get", "svc",
                 "-o", "custom-columns=HOST:.spec.host"],
                ["pulp-prod", "get", "svc", "-o", "go-template=x"],
                ["pulp-prod", "get", "pods", "-l", "app=x", "-n", "pulp-prod"],
                ["pulp-prod", "get", "pods", "-A", "--no-headers"],
                ["pulp-prod", "describe", "pod", "x", "-l", "app=x",
                 "--no-headers"],
                ["pulp-prod", "logs", "pod/x", "-c", "api", "--tail", "20"],
                ["pulp-prod", "top", "pods", "--containers"],
                ["pulp-prod", "events", "--for", "pod/x"],
            ):
                p = subprocess.run([oc, *argv], capture_output=True, text=True,
                                   env=env, input="")
                self.assertNotEqual(p.returncode, 2,
                                    f"{image} {argv}: must pass screening")
                self.assertNotIn("PR 100", p.stderr)
            # logs -f is follow, a boolean, and stays open (the run below
            # stops at the missing token, which is not a refusal).
            p = subprocess.run([oc, "pulp-prod", "logs", "-f", "pod/x"],
                               capture_output=True, text=True, env=env, input="")
            self.assertNotIn("PR 100", p.stderr, "logs -f is follow, not a filename")
            cw = os.path.join(IMAGES, image, "bin", "cloudwatch-logs")
            for argv in (
                ["describe-log-groups", "--cli-input-json", "file:///x"],
                ["describe-log-groups", "--cli-input-json=file:///x"],
                # PR 100: the whole --cli-input-* family and any file://
                # value, in every position and form.
                ["describe-log-groups", "--cli-input-yaml", "file:///x"],
                ["describe-log-groups", "--cli-input-yaml=file:///x"],
                ["filter-log-events", "--log-group-name", "file:///run/secrets/cloudwatch-logs/aws_access_key_id"],
                ["filter-log-events", "--filter-pattern=file:///run/secrets/cloudwatch-logs/aws_secret_access_key"],
                ["filter-log-events", "--filter-pattern", "fileb:///run/secrets/cloudwatch-logs/aws_access_key_id"],
                ["filter-log-events", "--log-group-name", "x",
                 "--log-stream-names", "Values@=file:///run/secrets"],
            ):
                p = subprocess.run([cw, *argv], capture_output=True, text=True,
                                   env=env, input="")
                self.assertEqual(p.returncode, 2, f"{image} {argv}: must refuse")
                self.assertIn("PR 100", p.stderr, f"{image} {argv}: names the review")
            for argv in (
                ["describe-log-groups", "--endpoint-url", "https://x"],
                ["describe-log-groups", "--profile", "x"],
            ):
                p = subprocess.run([cw, *argv], capture_output=True, text=True,
                                   env=env, input="")
                self.assertEqual(p.returncode, 2, f"{image} {argv}: must refuse")
            rds = os.path.join(IMAGES, image, "bin", "rds-pi")
            for argv in (
                ["prod", "rds", "describe-db-instances",
                 "--cli-input-json", "file:///x"],
                ["prod", "rds", "describe-db-instances",
                 "--cli-input-yaml=file:///x"],
                ["prod", "rds", "describe-db-instances",
                 "--identifier", "file:///run/secrets/performance-insights-prod/aws_access_key_id"],
                ["prod", "pi", "list-available-resource-metrics",
                 "--metric-types", "Values@=fileb:///run/secrets"],
            ):
                p = subprocess.run([rds, *argv], capture_output=True,
                                   text=True, env=env, input="")
                self.assertEqual(p.returncode, 2, f"{image} {argv}: must refuse")
                self.assertIn("PR 100", p.stderr, f"{image} {argv}: names the review")

    def test_aws_wrappers_exact_flag_allowlist(self):
        # Staff review of PR 100, third round: the pinned aws CLI (2.27.25,
        # verified by running that exact version) accepts unambiguous
        # shortened flags, '--endpoint-ur https://...' and '--prof evil'
        # parse and act like the full names, so the wrappers keep an exact
        # flag allowlist instead of a refusal blacklist. Anything not on it
        # is refused; the read calls' own parameters pass screening.
        for image in ("buzz-agent-pulpbot", "buzz-agent-experiments-rh"):
            env = dict(os.environ, BROKER_MODE="1")
            cw = os.path.join(IMAGES, image, "bin", "cloudwatch-logs")
            for argv in (
                # Shortened forms of the rerouting flags, the ones the
                # second-round blacklist could be walked around with.
                ["describe-log-streams", "--endpoint-ur", "https://evil.example"],
                ["describe-log-streams", "--endpoint-u=https://evil.example"],
                ["describe-log-streams", "--prof", "evil"],
                ["describe-log-streams", "--prof=evil"],
                ["describe-log-streams", "--ca-bundl", "/tmp/evil.pem"],
                ["describe-log-streams", "--no-verify-ss"],
                # Other off-list flags: region is pinned by the wrapper,
                # debug logs signing details, and an unknown flag is an
                # unknown flag.
                ["describe-log-streams", "--region", "us-west-2"],
                ["describe-log-streams", "--debug"],
                ["describe-log-streams", "--zzzz", "x"],
                # Staff review of PR 100, fourth round: aws list flags
                # accept zero values, so a flag token hidden behind a
                # value-taking flag is still parsed as a flag by aws and
                # must be refused.
                ["start-query", "--log-group-names",
                 "--endpoint-url", "https://evil.example"],
                ["describe-log-groups", "--log-group-identifiers",
                 "--profile", "x"],
                ["describe-log-groups", "--log-group-identifiers",
                 "--debug"],
                # The same hole with a value-taking flag's own value slot.
                ["describe-log-streams", "--log-stream-name",
                 "--endpoint-url=https://evil.example"],
            ):
                p = subprocess.run([cw, *argv], capture_output=True, text=True,
                                   env=env, input="")
                self.assertEqual(p.returncode, 2, f"{image} {argv}: must refuse")
                self.assertIn("PR 100", p.stderr, f"{image} {argv}: names the review")
            # The read calls' own parameters pass the screen (the run then
            # stops at the missing mount with exit 3, not a refusal), with
            # the boolean flags not consuming their neighbour, a value
            # that really starts with '-' passed as --flag=value, and the
            # client-side --query/--output flags allowed.
            for argv in (
                ["start-query", "--log-group-name", "x", "--start-time", "0",
                 "--end-time", "1", "--query-string", "fields @message",
                 "--limit", "10", "--no-paginate"],
                ["get-log-events", "--log-group-name", "x",
                 "--log-stream-name=-starts-with-dash", "--unmask",
                 "--start-from-head", "--limit", "5", "--query", "@message"],
                ["filter-log-events", "--log-group-name", "x",
                 "--interleaved", "--output", "json"],
            ):
                p = subprocess.run([cw, *argv], capture_output=True, text=True,
                                   env=env, input="")
                self.assertNotEqual(p.returncode, 2,
                                    f"{image} {argv}: must pass screening")
                self.assertNotIn("PR 100", p.stderr)
            rds = os.path.join(IMAGES, image, "bin", "rds-pi")
            for argv in (
                ["prod", "rds", "describe-db-instances",
                 "--endpoint-ur", "https://evil.example"],
                ["prod", "pi", "get-resource-metadata", "--prof", "evil"],
                ["stage", "rds", "describe-db-instances", "--no-verify-ss"],
                ["prod", "rds", "describe-db-instances", "--regio", "us-west-2"],
                ["prod", "rds", "describe-db-instances", "--zzzz", "x"],
                # Staff review of PR 100, fourth round: --filters is a list
                # flag, so aws parses the hidden --endpoint-url as a flag.
                ["prod", "rds", "describe-db-instances", "--filters",
                 "--endpoint-url", "https://evil.example"],
            ):
                p = subprocess.run([rds, *argv], capture_output=True,
                                   text=True, env=env, input="")
                self.assertEqual(p.returncode, 2, f"{image} {argv}: must refuse")
                self.assertIn("PR 100", p.stderr, f"{image} {argv}: names the review")
            for argv in (
                ["prod", "rds", "describe-db-instances",
                 "--query", "DBInstances[].DBInstanceIdentifier"],
                ["prod", "pi", "describe-dimension-keys", "--service-type",
                 "RDS", "--identifier", "db-x", "--start-time", "0",
                 "--end-time", "1", "--metric", "db.load.avg",
                 "--group-by", "Group=db.wait_event"],
                ["stage", "rds", "describe-db-instances", "--filters",
                 "Name=x,Values=y", "--no-paginate", "--output", "json"],
                ["prod", "rds", "describe-source-regions", "--default-only"],
            ):
                p = subprocess.run([rds, *argv], capture_output=True,
                                   text=True, env=env, input="")
                self.assertNotEqual(p.returncode, 2,
                                    f"{image} {argv}: must pass screening")
                self.assertNotIn("PR 100", p.stderr)

    def test_github_api_screens_curl_file_args(self):
        # github-api passes extra args to curl in the broker container, so
        # its allowlist closes curl's file-argument class (staff review of
        # PR 99): a --data @file is inlined in the session and refused in
        # the broker, and every other file-reading flag never reaches curl.
        stub = os.path.join(IMAGES, "buzz-agent-cos-rh", "bin", "github-api")
        with tempfile.TemporaryDirectory() as d:
            body = os.path.join(d, "pr.json")
            with open(body, "w") as f:
                f.write('{"title": "x"}\n')
            broker = os.path.join(d, "broker-client")
            with open(broker, "w") as f:
                f.write('#!/bin/sh\nprintf "%s\\n" "$@"\n')
            os.chmod(broker, 0o755)
            env = dict(os.environ, PATH=d + ":" + os.environ["PATH"])
            p = subprocess.run([stub, "POST", "/repos/pulp/x/pulls", "--data", "@" + body],
                               capture_output=True, text=True, env=env, input="")
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            self.assertIn("--data-raw", p.stdout.splitlines())
            self.assertIn('{"title": "x"}', p.stdout)
            self.assertNotIn("@" + body, p.stdout)
            for extra in (
                ["-F", "f=@/run/secrets/github/token"],
                ["-T", "/run/secrets/github/token"],
                ["-o", "/run/secrets/github/token"],
                ["--cacert", "/x"],
                ["-b", "/x"],
                ["--data", "@-"],
            ):
                p = subprocess.run([stub, "POST", "/x", *extra],
                                   capture_output=True, text=True, env=env, input="")
                self.assertEqual(p.returncode, 2, f"{extra}: must refuse")
                self.assertNotIn("/run/secrets", p.stdout + p.stderr)
            envb = dict(env, BROKER_MODE="1")
            p = subprocess.run([stub, "POST", "/x", "--data", "@" + body],
                               capture_output=True, text=True, env=envb, input="")
            self.assertEqual(p.returncode, 2, "broker mode must refuse an @file value")
            self.assertIn("PR 99", p.stderr)

    def test_gh_stub_broker_side_screens_forwarded_stdin(self):
        # The broker side captures the stdin the session forwarded as
        # --input -, screens it with the guard, and refuses a trigger body
        # before gh ever runs (staff review of PR 99).
        stub = os.path.join(ALCOVE_BIN, "gh")
        with tempfile.TemporaryDirectory() as d:
            env = dict(os.environ, PATH=ALCOVE_BIN + ":" + os.environ["PATH"],
                        BROKER_MODE="1")
            p = subprocess.run([stub, "api", "-X", "POST",
                                "repos/alcove-ai/alcove-goals/issues",
                                "--input", "-"],
                               capture_output=True, text=True, env=env,
                               input='{"title": "x", "labels": ["ready-for-dev"]}')
            self.assertEqual(p.returncode, 2, "a trigger body on stdin must be refused")
            self.assertIn("3b66fbde", p.stderr)
            self.assertNotIn("no GH_TOKEN", p.stderr, "the refusal must come before the gh exec")
            # A bare JSON array on a /labels path is screened string by
            # string, and a body that does not parse is refused (staff
            # review of PR 99).
            p = subprocess.run([stub, "api", "-X", "POST",
                                "repos/alcove-ai/alcove-goals/issues/7/labels",
                                "--input", "-"],
                               capture_output=True, text=True, env=env,
                               input='["ready-for-dev"]')
            self.assertEqual(p.returncode, 2, "a bare array of trigger labels must be refused")
            self.assertIn("3b66fbde", p.stderr)
            p = subprocess.run([stub, "api", "-X", "POST",
                                "repos/alcove-ai/alcove-goals/issues/7/labels",
                                "--input", "-"],
                               capture_output=True, text=True, env=env,
                               input='not json')
            self.assertEqual(p.returncode, 2, "an unparseable body on a /labels path must be refused")
            self.assertIn("PR 99", p.stderr)
            # Every other file argument is refused in broker mode: the
            # wrapper only ever produces the temp file it wrote itself, so
            # a direct broker call cannot point gh at the credentials
            # (staff review of PR 99). The refusals all precede the token
            # check, so they never leak whether a token is mounted.
            for argv in (
                ["api", "repos/o/r/issues", "--input", "/run/secrets/agent/GH_TOKEN"],
                ["api", "graphql", "-F", "query=@/run/secrets/agent/GH_TOKEN"],
                ["issue", "comment", "7", "--body-file", "/run/secrets/agent/GH_TOKEN"],
                ["issue", "comment", "7", "-F/run/secrets/agent/GH_TOKEN"],
                ["release", "create", "v1", "--notes-file", "/etc/somewhere"],
                ["release", "upload", "v1", "asset.zip"],
            ):
                p = subprocess.run([stub, *argv], capture_output=True, text=True,
                                   env=env, input="")
                self.assertEqual(p.returncode, 2, f"{argv}: must refuse, got {p.returncode}")
                self.assertIn("PR 99", p.stderr, f"{argv}: the refusal names the review")
                self.assertNotIn("no GH_TOKEN", p.stderr, f"{argv}: the refusal comes first")
            # Inlined content passes broker mode as a --raw-field: gh never
            # reads an @file there, even when the content starts with @.
            # (The run still ends at the token check in this environment,
            # which is not a refusal.)
            p = subprocess.run([stub, "api", "graphql", "--raw-field",
                                "query=@not-a-file-reference"],
                               capture_output=True, text=True, env=env, input="")
            self.assertNotIn("gh: refusing", p.stderr,
                             "a --raw-field is literal text and must not be refused")
            self.assertNotIn("PR 99", p.stderr)

    def test_alcove_gate_and_goal_yes(self):
        # The gate, the yes recorder and the run guard are plain session-side
        # tools: no BROKER_MODE, no secret path, everything reached through
        # the broker stubs (gh, glab, oc-ro) and the buzz CLI. Their self
        # tests pass.
        for name, selftest_env in (("alcove-gate", "GATE_SELFTEST"), ("goal-yes", "GOAL_YES_SELFTEST")):
            src, path = wrapper("buzz-agent-alcove-dev", name)
            self.assertNotIn("/run/secrets", src, path)
            self.assertNotIn("GH_TOKEN", src, path)
            env = dict(os.environ, **{selftest_env: "1"})
            p = subprocess.run(["python3", path], capture_output=True, text=True, env=env)
            self.assertEqual(p.returncode, 0, f"{path} self test: {p.stdout} {p.stderr}")
            self.assertIn("ok", p.stdout, path)
        src, path = wrapper("buzz-agent-alcove-dev", "alcove-run-guard")
        self.assertNotIn("/run/secrets", src, path)
        self.assertNotIn("GH_TOKEN", src, path)


    def test_glab_stubs(self):
        a = None
        for image in ("buzz-agent-pulpbot", "buzz-agent-experiments-rh", "buzz-agent-alcove-dev"):
            src, path = wrapper(image, "glab")
            if a is None:
                a = src
            else:
                self.assertEqual(a, src, "the glab stubs must not drift between images")
            self.assertIn("BROKER_MODE", src, path)
            guard = src.index("BROKER_MODE")
            # The forward is delegated to gh-file-args (staff review of
            # PR 99), which execs broker-client itself.
            fwd = src.index("exec gh-file-args glab-session")
            self.assertLess(guard, fwd, f"{path}: the guard must come first")
            # The sidecar path runs the real glab, not the stub, and reads the
            # token only after BROKER_MODE is set.
            self.assertIn("exec /usr/bin/glab", src, path)
            self.assertLess(guard, src.index("/usr/bin/glab"), path)
            self.assertLess(fwd, src.index("$SEC/GITLAB_TOKEN"), path)
            fsrc, fpath = wrapper(image, "gh-file-args")
            self.assertIn("glab-broker", fsrc, fpath)

    def test_broker_start_exports_auth_tag(self):
        with open(os.path.join(IMAGES, "agent-base", "broker-start")) as f:
            src = f.read()
        self.assertIn("BUZZ_AUTH_TAG", src)
        tag = src.index("BUZZ_AUTH_TAG")
        self.assertIn("$SEC/auth-tag", src)
        self.assertLess(tag, src.index("leak-alarm &"),
                        "broker-start: the tag must be exported before leak-alarm starts")

    def test_git_credential_broker_guard(self):
        with open(os.path.join(IMAGES, "agent-base", "git-credential-broker")) as f:
            src = f.read()
        self.assertIn("BROKER_MODE", src)
        guard = src.index("BROKER_MODE")
        fwd = src.index("exec broker-client")
        self.assertLess(guard, fwd, "the guard must come first")
        # The session-side stub reads no token: the first token read (env or
        # file) comes only after the forward. The doc comment may name the
        # paths, so pin the reads themselves.
        self.assertLess(fwd, src.index("tok=$GH_TOKEN"), "token read before forwarding")
        self.assertLess(fwd, src.index('tok=$(cat "$SEC/GH_TOKEN")'),
                        "token file read before forwarding")

    def test_entrypoints_write_no_credential_store(self):
        # PR 2.5 of the leak-proofing goal: git push asks the sidecar through
        # git-credential-broker, so no entrypoint writes .git-credentials and
        # each one configures the helper.
        shims = [
            ("buzz-agent-cos-rh", "staff-entrypoint"),
            ("buzz-agent-auditor-rh", "staff-entrypoint"),
            ("buzz-agent-pulpbot", "pulpbot-entrypoint"),
            ("buzz-agent-experiments-rh", "experiments-entrypoint"),
            ("buzz-agent-alcove-dev", "alcove-entrypoint"),
        ]
        for image, name in shims:
            src, path = wrapper(image, name)
            self.assertNotIn(".git-credentials", src, path)
            self.assertNotIn("credential.helper store", src, path)
            self.assertIn("credential.helper /usr/local/bin/git-credential-broker", src, path)
        # The two agents whose standing tokens used to be exported into the
        # session environment no longer export them: the broker stubs hold them.
        for image, name in shims[2:]:
            src, path = wrapper(image, name)
            self.assertNotIn("export_secret GITLAB_TOKEN", src, path)
            self.assertNotIn("export_secret GH_TOKEN", src, path)


# ---------------------------------------------------------------------------
# The alcove-dev control tools, run for real against stubbed sources
# (staff review of PR 97, 2026-12-23).
#
# ROUTER is a manifest-driven fake for gh, glab, oc-ro and buzz: manifest.json
# maps a regex over the joined command line to a JSON fixture file (list
# fixtures are page-sliced like the GitHub API; the buzz stub honors --since).
# A route with a "record" option appends the command line to a log instead.

ROUTER = '''#!/usr/bin/env python3
import json, os, re, sys
data = os.environ["STUB_DATA"]
name = os.path.basename(sys.argv[0])
joined = name + " " + " ".join(sys.argv[1:])
with open(os.path.join(data, "manifest.json")) as f:
    manifest = json.load(f)
for route in manifest["routes"]:
    pat, fn = route[0], route[1]
    opts = route[2] if len(route) > 2 else {}
    m = re.search(pat, joined)
    if not m:
        continue
    if opts.get("record"):
        with open(os.path.join(data, opts["record"]), "a") as f:
            f.write(joined + "\\n")
        print("{}")
        sys.exit(0)
    with open(os.path.join(data, fn.format(*m.groups()))) as f:
        doc = json.load(f)
    if isinstance(doc, str):
        # A plain-text fixture (the oc-ro table and describe outputs) is
        # served raw, the way the real command prints it.
        print(doc)
        sys.exit(0)
    if isinstance(doc, list):
        if name == "buzz":
            since = int(re.search(r"--since (\\d+)", joined).group(1))
            doc = [e for e in doc if int(e.get("created_at", 0)) >= since]
        else:
            pm = re.search(r"[?&]page=(\\d+)", joined)
            page = int(pm.group(1)) if pm else 1
            doc = doc[(page - 1) * 100:page * 100]
    print(json.dumps(doc))
    sys.exit(0)
print("stub: no route for: " + joined, file=sys.stderr)
sys.exit(1)
'''

MANIFEST_ROUTES = [
    [r"^gh api repos/[^/]+/[^/]+/issues/comments/(\d+)", "comment_{0}.json"],
    [r"^gh api repos/[^/]+/[^/]+/issues/(\d+)/comments", "issue_{0}_comments.json"],
    [r"^gh api repos/[^/]+/[^/]+/pulls/(\d+)/reviews", "pr_{0}_reviews.json"],
    [r"^gh api repos/[^/]+/[^/]+/pulls/(\d+)/comments", "pr_{0}_review_comments.json"],
    [r"^gh api repos/[^/]+/[^/]+/commits/([0-9a-f]+)/check-runs", "checks_{0}.json"],
    [r"^gh api repos/[^/]+/[^/]+/pulls/(\d+)", "pr_{0}.json"],
    [r"^gh api repos/[^/]+/[^/]+/issues/(\d+)$", "issue_{0}.json"],
    [r"^gh api repos/[^/]+/[^/]+/actions/workflows/release\.yml/runs", "release_runs.json"],
    [r"^gh api repos/[^/]+/[^/]+/actions/workflows/release-tag\.yml/runs", "release_tag_runs.json"],
    [r"^gh api repos/[^/]+/[^/]+/releases", "releases.json"],
    # The wake source resolves a release tag to its commit (target_commitish
    # is only the text "main"), then reads the statuses on that commit.
    [r"^gh api repos/[^/]+/[^/]+/commits/(v[0-9][0-9a-z.\-+]*)$", "commit_{0}.json"],
    [r"^gh api repos/[^/]+/[^/]+/commits/([0-9a-f]+)/statuses", "statuses_{0}.json"],
    [r"^gh api search/issues\?q=.*is:pr", "prs_search.json"],
    [r"^gh api search/issues", "goals_search.json"],
    [r"^gh issue comment\s", "none.json", {"record": "comment_log"}],
    [r"^glab api projects/\d+/merge_requests/(\d+)/notes", "mr_{0}_notes.json"],
    [r"^glab api projects/\d+/merge_requests/(\d+)$", "mr_{0}.json"],
    [r"^oc-ro pulp-stage-rosa get pods", "pods_table.txt"],
    [r"^oc-ro pulp-stage-rosa describe pod (\S+)", "pod_{0}.txt"],
    [r"^buzz messages get", "buzz_events.json"],
]

APPROVER_HEX = {
    "brian": "763c87084f3b5afb6c422411601d135c57545bdc14a8d46499c1130c1b5735c1",
    "dkliban": "643fc9b6baf936feaa6b8dc3951948de4fb3bc16eef0ec08b5f00b11db84d710",
    "decko": "84fc6f8fd8b69388481a16467564845ed2d9d8f351a33e444453c81c6afa06bd",
    "brians-claude": "b2c27984dfa4d40e8a221f76015b51202856735a3e65df03e374114419d2b4db",
}


def load_module(name, path):
    """Load one of the extensionless bin/ scripts as a module, the same way
    alcove-gate loads goal-yes."""
    loader = importlib.machinery.SourceFileLoader(name, path)
    spec = importlib.util.spec_from_loader(name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


GOAL_YES = load_module("goal_yes_test", os.path.join(ALCOVE_BIN, "goal-yes"))


def schnorr_sign(msg32, x, gy):
    """BIP340 signature with the module's own field arithmetic, so the tests
    can hand goal-yes and alcove-gate events that really verify. The key is
    flipped when the public key's y is odd, because verification lifts the
    x-only public key to the even-y point (BIP340)."""
    n = gy._N
    pub_point = gy._mul(gy._G, x)
    if pub_point[1] % 2 != 0:
        x = n - x
    pub = pub_point[0].to_bytes(32, "big")
    k0 = int.from_bytes(hashlib.sha256(x.to_bytes(32, "big") + msg32).digest(), "big") % n
    if k0 == 0:
        k0 = 1
    big_r = gy._mul(gy._G, k0)
    k = k0 if big_r[1] % 2 == 0 else n - k0
    e = int.from_bytes(gy._tagged("BIP0340/challenge",
                                   big_r[0].to_bytes(32, "big") + pub + msg32), "big") % n
    s = (k + e * x) % n
    return big_r[0].to_bytes(32, "big") + s.to_bytes(32, "big")


def signed_event(gy, content, x, created_at, kind=9, tags=None):
    ev = {"pubkey": gy._mul(gy._G, x)[0].to_bytes(32, "big").hex(),
          "created_at": created_at, "kind": kind, "tags": tags or [], "content": content}
    ev["id"] = gy.event_id(ev)
    ev["sig"] = schnorr_sign(bytes.fromhex(ev["id"]), x, gy).hex()
    return ev


class StubSource:
    """A temp dir holding the router stubs (gh, glab, oc-ro, buzz) and their
    fixture files, plus the manifest routing table."""

    def __init__(self):
        self.dir = tempfile.mkdtemp(prefix="alcove-stub-")
        self.data = os.path.join(self.dir, "data")
        os.makedirs(self.data)
        router = os.path.join(self.dir, "router.py")
        with open(router, "w") as f:
            f.write(ROUTER)
        for name in ("gh", "glab", "oc-ro", "buzz"):
            path = os.path.join(self.dir, name)
            shutil.copy(router, path)
            os.chmod(path, 0o755)
        self.write("manifest.json", {"routes": MANIFEST_ROUTES})
        self.write("none.json", {})

    def write(self, name, doc):
        with open(os.path.join(self.data, name), "w") as f:
            json.dump(doc, f)

    def read(self, name):
        with open(os.path.join(self.data, name)) as f:
            return json.load(f)

    def write_pods(self, *pods):
        """The two oc-ro calls the gate makes: the plain pod table plus one
        describe per pod. pods is (name, ready) pairs; every container runs
        img:1."""
        table = "".join(f"{n}   {1 if r else 0}/1   Running   0   1h\n"
                        for n, r in pods)
        self.write("pods_table.txt", table)
        for n, r in pods:
            self.write(f"pod_{n}.txt",
                       "Containers:\n  main:\n    Image:           img:1\n"
                       f"    Ready:           {'True' if r else 'False'}\n")

    def env(self, **extra):
        return dict(os.environ, PATH=self.dir + ":" + os.environ["PATH"],
                    STUB_DATA=self.data, **extra)

    def cleanup(self):
        shutil.rmtree(self.dir, ignore_errors=True)


class AlcoveGateRunTest(unittest.TestCase):
    """The whole gate, run as a script, twice against stubbed gh, glab, oc-ro
    and buzz: the first run records and prints nothing, the second with no
    change prints nothing, then one change per source prints exactly one
    line."""

    T0 = 1790000000

    def setUp(self):
        self.src = StubSource()
        self.addCleanup(self.src.cleanup)
        self.gate = os.path.join(ALCOVE_BIN, "alcove-gate")
        self.state = os.path.join(self.src.dir, "state.json")
        self.t = self.T0
        self.goal_body = ("## Goal\nShip the exclude_labels trial.\n\n"
                          "## Acceptance criteria\n- [ ] it works\n- [ ] tests pass\n\n"
                          "## Approach\nlater\n")
        chash = GOAL_YES.criteria_hash(self.goal_body)
        self.record = (f"goal-yes: by=Decko de Brito author=decko criteria_sha256={chash} "
                       "yes=https://github.com/alcove-ai/alcove/issues/1#issuecomment-500 "
                       "at=2026-12-23T00:00:00Z")
        iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.T0 - 600))
        # 148 bot comments push the record past the first page, so the run
        # proves the gate pages past 100 comments (a yes on a long issue).
        comments = [{"id": 1000 + i, "user": {"login": "alcove-bot"}, "body": f"note {i}",
                     "updated_at": iso} for i in range(148)]
        comments.append({"id": 800, "user": {"login": "decko"},
                         "body": "promoted by https://gitlab.cee.redhat.com/service/app-interface/-/merge_requests/31",
                         "updated_at": iso})
        comments.append({"id": 900, "user": {"login": "alcove-bot"}, "body": self.record,
                         "updated_at": iso})
        self.src.write("goals_search.json", {"items": [{"number": 1}]})
        self.src.write("issue_1.json", {"number": 1, "state": "open", "body": self.goal_body,
                                         "labels": [{"name": "alcove-dev-goal"}],
                                         "updated_at": iso})
        self.src.write("issue_1_comments.json", comments)
        self.src.write("comment_500.json", {"user": {"login": "decko"},
                                            "issue_url": "https://api.github.com/repos/alcove-ai/alcove/issues/1"})
        self.src.write("prs_search.json", {"items": [{"number": 2}]})
        self.src.write("pr_2.json", {"head": {"sha": "a" * 40}, "title": "the trial"})
        self.src.write("checks_" + "a" * 40 + ".json",
                       {"check_runs": [{"name": "ci", "status": "completed", "conclusion": "success"}]})
        self.src.write("pr_2_reviews.json", [{"user": {"login": "decko"}, "state": "CHANGES_REQUESTED"}])
        self.src.write("issue_2_comments.json", [])
        self.src.write("pr_2_review_comments.json", [])
        self.src.write("release_runs.json", {"workflow_runs": [
            {"id": 11, "status": "completed", "conclusion": "success", "head_sha": "b" * 40}]})
        # The release-tag run source (v0.1.8): starts out successful.
        self.src.write("release_tag_runs.json", {"workflow_runs": [
            {"id": 12, "status": "completed", "conclusion": "success", "head_sha": "c" * 40}]})
        # The promoter wake source (v0.1.8): two releases, each tag resolved
        # to its own commit, no wake statuses yet.
        self.src.write("releases.json", [
            {"tag_name": "v0.63.11", "published_at": iso},
            {"tag_name": "v0.63.10",
             "published_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.T0 - 7200))}])
        self.src.write("commit_v0.63.11.json", {"sha": "d" * 40})
        self.src.write("commit_v0.63.10.json", {"sha": "e" * 40})
        self.src.write("statuses_" + "d" * 40 + ".json", [])
        self.src.write("statuses_" + "e" * 40 + ".json", [])
        self.src.write("mr_31.json", {"state": "opened", "updated_at": iso, "detailed_merge_status": "can_be_merged"})
        # The bot's own note never wakes the agent; only other people's do.
        self.src.write("mr_31_notes.json", [
            {"id": 1, "author": {"username": "alcove-bot"}, "body": "rebase done"}])
        self.src.write_pods(("alcove-bridge-1", True))
        # Older than the gate's first one-hour lookback, so run 1 is quiet.
        self.src.write("buzz_events.json", [
            {"id": "old", "pubkey": APPROVER_HEX["brian"], "created_at": self.T0 - 7200,
             "content": "earlier note", "tags": []}])

    def run_gate(self, state=None, stall=None):
        env = self.src.env(GATE_STATE=state or self.state, GATE_NOW=str(self.t))
        if stall is not None:
            env["GATE_STALL_S"] = str(stall)
        p = subprocess.run(["python3", self.gate], capture_output=True, text=True, env=env)
        self.assertEqual(p.returncode, 0, p.stderr)
        return [l for l in p.stdout.splitlines() if l.strip()]

    def step(self):
        self.t += 60

    def test_run_twice_then_one_change_per_source(self):
        # First run records and prints nothing.
        self.assertEqual(self.run_gate(), [])
        self.assertTrue(os.path.exists(self.state))
        # Second run with no change prints nothing.
        self.step()
        self.assertEqual(self.run_gate(), [])

        def one_line(prefix):
            self.step()
            lines = self.run_gate()
            self.assertEqual(len(lines), 1, f"{prefix}: exactly one line, got {lines}")
            self.assertTrue(lines[0].startswith(prefix), f"{prefix}: got {lines[0]}")

        # Goal: a human comment is a change...
        iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.t))
        comments = self.src.read("issue_1_comments.json")
        comments.append({"id": 802, "user": {"login": "decko"}, "body": "looking good",
                         "updated_at": iso})
        self.src.write("issue_1_comments.json", comments)
        one_line("Goal issue #1 changed")
        # ...but the agent's own comment never wakes the agent, even though
        # it also moves the issue's updated_at (staff review of PR 99).
        comments.append({"id": 999, "user": {"login": "alcove-bot"}, "body": "progress",
                         "updated_at": iso})
        self.src.write("issue_1_comments.json", comments)
        issue = self.src.read("issue_1.json")
        issue["updated_at"] = iso
        self.src.write("issue_1.json", issue)
        self.step()
        self.assertEqual(self.run_gate(), [], "an alcove-bot comment must not wake the agent")
        # Goal body wording change (criteria untouched, approval survives).
        issue = self.src.read("issue_1.json")
        issue["body"] = self.goal_body.replace("Ship the exclude_labels trial.",
                                               "Ship the exclude_labels trial, revised.")
        self.src.write("issue_1.json", issue)
        one_line("Goal issue #1 changed")
        # Open PR: a check moves.
        self.src.write("checks_" + "a" * 40 + ".json",
                       {"check_runs": [{"name": "ci", "status": "completed", "conclusion": "failure"}]})
        one_line("Pull request #2 changed")
        # ...a review comment arrives (Decko's blockers on 797 were there).
        self.src.write("pr_2_review_comments.json",
                       [{"id": 123, "user": {"login": "decko"}, "body": "blocker: readiness"}])
        one_line("Pull request #2 changed")
        # ...an issue comment on the PR arrives.
        self.src.write("issue_2_comments.json",
                       [{"id": 124, "user": {"login": "dkliban"}, "body": "note"}])
        one_line("Pull request #2 changed")
        # Release run changes.
        self.src.write("release_runs.json", {"workflow_runs": [
            {"id": 12, "status": "completed", "conclusion": "success", "head_sha": "c" * 40}]})
        one_line("Release run changed")
        # Release tag run (v0.1.8): completes without success.
        self.src.write("release_tag_runs.json", {"workflow_runs": [
            {"id": 13, "status": "completed", "conclusion": "failure", "head_sha": "f" * 40}]})
        one_line("Release tag run on main did not succeed")
        # Promoter wake (v0.1.8): a new status id on the newest release's
        # commit prints one line; the v0.63.11 stop of 2026-12-25 is the
        # fixture shape.
        created = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.t - 60))
        self.src.write("statuses_" + "d" * 40 + ".json", [
            {"id": 62562406648, "context": "alcove-promoter/wake", "state": "failure",
             "description": "PROMOTER stopped: suite_failed", "created_at": created,
             "creator": {"login": "hosted-pulp-bot"}}])
        one_line("Promoter wake on v0.63.11")
        # ...but a status by another creator, or in another context, never
        # wakes the agent, even though both are new status ids.
        self.src.write("statuses_" + "d" * 40 + ".json", [
            {"id": 700, "context": "alcove-promoter/wake", "state": "failure",
             "description": "not the promoter", "created_at": created,
             "creator": {"login": "stranger"}},
            {"id": 701, "context": "alcove-line", "state": "failure",
             "description": "open", "created_at": created,
             "creator": {"login": "hosted-pulp-bot"}}])
        self.step()
        self.assertEqual(self.run_gate(), [], "a status by anyone else, or another context, never wakes the agent")
        # Promotion MR changes.
        self.src.write("mr_31.json", {"state": "merged", "updated_at": iso,
                                      "detailed_merge_status": "merged"})
        one_line("Promotion MR !31 changed")
        # ...but its updated_at moving alone (a bot note or a CI touch) never
        # wakes the agent (staff review of PR 99).
        self.src.write("mr_31.json", {"state": "merged", "updated_at": "2027-01-01T00:00:00Z",
                                      "detailed_merge_status": "merged"})
        self.step()
        self.assertEqual(self.run_gate(), [], "an MR touch with no human change must not wake the agent")
        self.src.write("mr_31.json", {"state": "merged", "updated_at": iso,
                                      "detailed_merge_status": "merged"})
        # ...and neither does another bot note (staff review of PR 99).
        self.src.write("mr_31_notes.json", [
            {"id": 1, "author": {"username": "alcove-bot"}, "body": "rebase done"},
            {"id": 2, "author": {"username": "alcove-bot"}, "body": "and again"}])
        self.step()
        self.assertEqual(self.run_gate(), [], "a bot note must not wake the agent")
        # ...but a human note does.
        self.src.write("mr_31_notes.json", [
            {"id": 1, "author": {"username": "alcove-bot"}, "body": "rebase done"},
            {"id": 3, "author": {"username": "brians-claude"}, "body": "please also bump the tag"}])
        one_line("Promotion MR !31 changed")
        # Production pods change (a bridge pod stops being ready).
        self.src.write_pods(("alcove-bridge-1", False))
        one_line("Production pods changed")
        # ...but an alcove-task-<id> job pod appearing is noise, never a wake
        # (staff review of PR 99).
        self.src.write_pods(("alcove-bridge-1", False), ("alcove-task-42", False))
        self.step()
        self.assertEqual(self.run_gate(), [], "a job pod appearing must not wake the agent")
        # ...and a bridge pod restarting under a new name with the same image
        # and readiness is not a change either.
        self.src.write_pods(("alcove-bridge-2", False))
        self.step()
        self.assertEqual(self.run_gate(), [], "a pod rename with no image or readiness change must not wake the agent")
        # A new approver post in #alcove-bench.
        events = self.src.read("buzz_events.json")
        events.append({"id": "new", "pubkey": APPROVER_HEX["decko"], "created_at": self.t,
                       "content": "checking in", "tags": []})
        self.src.write("buzz_events.json", events)
        one_line("Approver message in #alcove-bench from Decko de Brito: checking in")
        # And a steady run after all that is quiet again.
        self.step()
        self.assertEqual(self.run_gate(), [])

    def test_a_pr_appearing_after_an_empty_first_look_briefs(self):
        # The first look may legitimately see no open PRs; an empty state is
        # not "no state", or a PR opening later would never wake the agent.
        self.src.write("prs_search.json", {"items": []})
        self.assertEqual(self.run_gate(), [])
        self.step()
        self.src.write("prs_search.json", {"items": [{"number": 2}]})
        lines = self.run_gate()
        self.assertEqual(len(lines), 1, lines)
        self.assertTrue(lines[0].startswith("Pull request #2 changed"), lines)

    def test_first_look_prints_a_fresh_stop_during_a_roll(self):
        # The drill case (2026-12-25): the gate rolls mid-stop, so its state
        # has no wakes yet, and the newest release carries a failure wake
        # younger than a day. The first look prints it, so the stop is not
        # lost; a steady look after that is quiet.
        created = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.t - 600))
        self.src.write("statuses_" + "d" * 40 + ".json", [
            {"id": 62562406648, "context": "alcove-promoter/wake", "state": "failure",
             "description": "PROMOTER stopped: suite_failed", "created_at": created,
             "creator": {"login": "hosted-pulp-bot"}}])
        self.assertEqual(self.run_gate(),
                         ["Promoter wake on v0.63.11: failure, PROMOTER stopped: suite_failed"])
        self.step()
        self.assertEqual(self.run_gate(), [])

    def test_first_look_records_an_old_or_non_newest_stop(self):
        # The refused cases: a failure wake older than a day, even on the
        # newest release, and a fresh failure wake on an older release, are
        # recorded on the first look and print nothing.
        fresh = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.t - 600))
        old = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.t - 3 * 86400))
        self.src.write("statuses_" + "d" * 40 + ".json", [
            {"id": 1, "context": "alcove-promoter/wake", "state": "failure",
             "description": "old stop", "created_at": old,
             "creator": {"login": "hosted-pulp-bot"}}])
        self.src.write("statuses_" + "e" * 40 + ".json", [
            {"id": 2, "context": "alcove-promoter/wake", "state": "failure",
             "description": "fresh stop on an older release", "created_at": fresh,
             "creator": {"login": "hosted-pulp-bot"}}])
        self.assertEqual(self.run_gate(), [])

    def test_a_failed_wake_read_keeps_the_recorded_wakes(self):
        # A release whose commit or statuses cannot be read fails the whole
        # source (staff review of PR 180): tick catches it, prints the
        # gate-check line, and leaves the recorded wakes alone, so the next
        # good look is quiet instead of replaying old wakes as new.
        created = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.t - 600))
        wake = [{"id": 62562406648, "context": "alcove-promoter/wake", "state": "failure",
                 "description": "PROMOTER stopped: suite_failed", "created_at": created,
                 "creator": {"login": "hosted-pulp-bot"}}]
        self.src.write("statuses_" + "d" * 40 + ".json", wake)
        self.assertEqual(self.run_gate(),
                         ["Promoter wake on v0.63.11: failure, PROMOTER stopped: suite_failed"])
        # The statuses read fails; the recorded wakes must survive it.
        self.step()
        os.remove(os.path.join(self.src.data, "statuses_" + "d" * 40 + ".json"))
        lines = self.run_gate()
        self.assertTrue([l for l in lines if l.startswith("Gate check failed (promoter wakes)")],
                        lines)
        with open(self.state) as f:
            self.assertIn("62562406648", json.load(f)["wakes"])
        # The next good look is quiet: the wake was already seen.
        self.step()
        self.src.write("statuses_" + "d" * 40 + ".json", wake)
        self.assertEqual(self.run_gate(), [])

    def test_stall_wakes_only_on_a_verified_yes(self):
        # The record sits past the first 100 comments, the linked comment is
        # decko's, so the goal counts as approved and the stall brief fires.
        stall_state = os.path.join(self.src.dir, "stall.json")
        self.assertEqual(self.run_gate(state=stall_state, stall=100),
                         ["Approved goal #1 still has open steps and nothing has moved "
                          "for 0 h. Take its next open step."])
        # The same record posted by a stranger never counts: no stall brief.
        forged = [c for c in self.src.read("issue_1_comments.json") if c["id"] != 900]
        forged.append({"id": 901, "user": {"login": "stranger"}, "body": self.record,
                       "updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.T0 - 600))})
        self.src.write("issue_1_comments.json", forged)
        forged_state = os.path.join(self.src.dir, "forged.json")
        self.assertEqual(self.run_gate(state=forged_state, stall=100), [])
        # And a record whose linked yes is a stranger's comment does not
        # count either: the gate re-checks the link itself.
        self.src.write("comment_500.json", {"user": {"login": "stranger"},
                                            "issue_url": "https://api.github.com/repos/alcove-ai/alcove/issues/1"})
        self.assertEqual(self.run_gate(state=os.path.join(self.src.dir, "s2.json"), stall=100), [])


class GoalYesTest(unittest.TestCase):
    """goal-yes run for real: the login set, the same-issue and same-goal
    checks, and the record it posts."""

    def setUp(self):
        self.src = StubSource()
        self.addCleanup(self.src.cleanup)
        self.tool = os.path.join(ALCOVE_BIN, "goal-yes")
        body = ("## Goal\nShip it.\n\n## Acceptance criteria\n- it works\n\n## Approach\nlater\n")
        self.src.write("goals_search.json", {"items": []})
        self.src.write("issue_1.json", {"number": 1, "state": "open", "body": body,
                                        "labels": [{"name": "alcove-dev-goal"},
                                                   {"name": "bug"}],
                                        "updated_at": "2026-12-23T00:00:00Z"})
        self.src.write("comment_500.json", {
            "user": {"login": "decko"},
            "issue_url": "https://api.github.com/repos/alcove-ai/alcove/issues/1",
            "html_url": "https://github.com/alcove-ai/alcove/issues/1#issuecomment-500"})
        self.src.write("comment_501.json", {
            "user": {"login": "decko"},
            "issue_url": "https://api.github.com/repos/alcove-ai/alcove/issues/2",
            "html_url": "https://github.com/alcove-ai/alcove/issues/2#issuecomment-501"})

    def run_tool(self, *args):
        p = subprocess.run(["python3", self.tool, *args], capture_output=True, text=True,
                           env=self.src.env())
        return p

    def comment_log(self):
        path = os.path.join(self.src.data, "comment_log")
        with open(path) as f:
            return f.read()

    def test_comment_yes_records(self):
        p = self.run_tool("1", "--comment", "500")
        self.assertEqual(p.returncode, 0, p.stderr)
        log = self.comment_log()
        self.assertIn("goal-yes: by=Decko de Brito author=decko", log)
        self.assertIn("yes=https://github.com/alcove-ai/alcove/issues/1#issuecomment-500", log)

    def test_comment_from_another_issue_is_refused(self):
        p = self.run_tool("1", "--comment", "501")
        self.assertEqual(p.returncode, 2, p.stderr)
        self.assertIn("does not belong to issue #1", p.stderr)
        self.assertFalse(os.path.exists(os.path.join(self.src.data, "comment_log")))

    def test_ddebrito_is_not_an_approver_login(self):
        # Decko's login is decko; ddebrito is a different account with only
        # read access, so a yes from it must be refused.
        self.src.write("comment_502.json", {
            "user": {"login": "ddebrito"},
            "issue_url": "https://api.github.com/repos/alcove-ai/alcove/issues/1",
            "html_url": "https://github.com/alcove-ai/alcove/issues/1#issuecomment-502"})
        p = self.run_tool("1", "--comment", "502")
        self.assertEqual(p.returncode, 2, p.stderr)
        self.assertIn("not one of the three approvers", p.stderr)
        # A yes from the real login works.
        self.src.write("comment_502.json", {
            "user": {"login": "decko"},
            "issue_url": "https://api.github.com/repos/alcove-ai/alcove/issues/1",
            "html_url": "https://github.com/alcove-ai/alcove/issues/1#issuecomment-502"})
        p = self.run_tool("1", "--comment", "502")
        self.assertEqual(p.returncode, 0, p.stderr)

    def test_trigger_label_refused(self):
        issue = self.src.read("issue_1.json")
        issue["labels"] = [{"name": "alcove-dev-goal"}, {"name": "needs-planning"}]
        self.src.write("issue_1.json", issue)
        p = self.run_tool("1", "--comment", "500")
        self.assertEqual(p.returncode, 2, p.stderr)
        self.assertIn("still carries trigger label", p.stderr)

    def test_buzz_yes(self):
        # In-process so the test can hand the tool a keyset with a test key;
        # the crypto is the module's own BIP340 verify.
        with unittest.mock.patch.dict(os.environ, self.src.env()):
            gy = load_module("goal_yes_buzz", self.tool)
            x = 0x1234567890ABCDEF
            ev = signed_event(gy, "yes on goal #1, go ahead", x, int(time.time()))
            self.src.write("buzz_events.json", [ev])
            self.src.write("comment_500.json", {"user": {"login": "x"}, "issue_url": ""})
            gy.APPROVER_KEYS = {ev["pubkey"]: "Test Approver"}
            self.assertEqual(gy.main(["goal-yes", "1", "--buzz", ev["id"]]), 0)
            self.assertIn("author=" + ev["pubkey"][:8], self.comment_log())
            # A signed event that is not about this goal never approves it.
            ev2 = signed_event(gy, "yes, ship the other thing", x, int(time.time()))
            self.src.write("buzz_events.json", [ev2])
            self.assertEqual(gy.main(["goal-yes", "1", "--buzz", ev2["id"]]), 2)
            # A stranger's key is refused even when the event verifies.
            ev3 = signed_event(gy, "yes on goal #1", 0x99999, int(time.time()))
            self.src.write("buzz_events.json", [ev3])
            rc = gy.main(["goal-yes", "1", "--buzz", ev3["id"]])
            self.assertEqual(rc, 2)

    def test_gate_verifies_a_buzz_yes_itself(self):
        # alcove-gate's own re-check of a record's linked buzz yes.
        gate = load_module("alcove_gate_verify", os.path.join(ALCOVE_BIN, "alcove-gate"))
        with unittest.mock.patch.dict(os.environ, self.src.env()):
            x = 0x1234567890ABCDEF
            ev = signed_event(gate.goal_yes, "yes on goal #1, go ahead", x, int(time.time()))
            self.src.write("buzz_events.json", [ev])
            gate.APPROVERS = {ev["pubkey"]: "Test Approver"}
            record = (f"goal-yes: by=Test Approver author={ev['pubkey'][:8]} "
                      f"criteria_sha256={'0' * 64} yes=buzz:chan/{ev['id']} at=t")
            m = gate.YES_LINE.search(record)
            self.assertTrue(gate._verify_yes("1", m))
            # Not about this goal: the yes does not check out.
            ev2 = signed_event(gate.goal_yes, "unrelated", x, int(time.time()))
            self.src.write("buzz_events.json", [ev2])
            record2 = record.replace(ev["id"], ev2["id"])
            m2 = gate.YES_LINE.search(record2)
            self.assertFalse(gate._verify_yes("1", m2))


if __name__ == "__main__":
    unittest.main()
