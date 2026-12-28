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
import contextlib
import importlib.machinery
import importlib.util
import hashlib
import io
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


def write_pass_through_gh_file_args(path):
    """A real stand-in for gh-file-args on the test PATH.

    The stub sources whatever `gh-file-args broker "$@"` prints, so an
    echo would be run as a command ("...: command not found") instead of
    rewriting the argv. This one prints exactly what the real helper
    prints when nothing was captured from stdin: tmp= and set -- with
    every argument shell-quoted, so "$@" reaches the guard unchanged
    (cos-rh review of PR 190, 2026-12-26).
    """
    with open(path, "w") as f:
        f.write(
            "#!/usr/bin/env python3\n"
            "import shlex, sys\n"
            "args = sys.argv[1:]\n"
            "if args and args[0] in ('broker', 'session', 'glab-broker', 'glab-session'):\n"
            "    args = args[1:]\n"
            "print('tmp=')\n"
            "print('set -- ' + ' '.join(shlex.quote(a) for a in args))\n")
    os.chmod(path, 0o755)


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

    def test_cos_rh_vault_agent_secrets(self):
        # staff 26757913 (Brian's Claude, events 2ad6b3ab and 3c9bdd5c,
        # 2026-12-27): the AppRole wrapper for the agent Secrets in Vault.
        # Python, so the forward is execvp, and no secret path may be read
        # before it. The auditor's Secret is refused by the wrapper itself
        # under its Vault name auditor-rh (Vault names carry no agent-
        # prefix, so an agent- name is refused too), creating a secret needs
        # an explicit --create, and every write is pinned to the version it
        # read with a check-and-set option and says it is not live yet.
        src, path = wrapper("buzz-agent-cos-rh", "vault-agent-secrets")
        self.assertIn("BROKER_MODE", src, path)
        guard = src.index("BROKER_MODE")
        fwd = src.index('os.execvp("broker-client"')
        self.assertLess(guard, fwd, f"{path}: the guard must come first")
        secret = src.find("/run/secrets")
        if secret != -1:
            self.assertLess(fwd, secret, f"{path}: touches a secret path before forwarding")
        self.assertIn('"auditor-rh"', src, path)
        self.assertIn('"agent-"', src, path)
        self.assertIn('"--create"', src, path)
        self.assertIn('"cas"', src, path)
        self.assertIn("not live yet", src, path)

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
        call = src.index('gh-body-guard "$@"')
        # The queue branch above loads the token on its own, so the load
        # this invariant names is the one on the body guard's own path,
        # the nearest before the call.
        self.assertLess(src.rindex("SEC/GH_TOKEN", 0, call), call,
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
        # Only files: repeated local test runs leave a __pycache__ directory
        # behind in bin/, which is not part of the image.
        names = sorted(n for n in os.listdir(os.path.join(image, "bin"))
                       if not n.startswith("__"))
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
            # The wipe shapes reach the body guard through the stdin
            # route it still allows: inline --body is refused outright
            # by gh-file-args now (staff ccc4ce14, 2026-12-28).
            for body in ("", "y" * 299):
                p = subprocess.run(
                    [stub, "issue", "edit", "2", "-R", "alcove-ai/alcove-goals",
                     "--body-file", "-"],
                    capture_output=True, text=True, env=env, input=body)
                self.assertEqual(p.returncode, 2, f"{body!r}: must refuse")
                self.assertIn("c79337cc", p.stderr, f"{body!r}: the refusal names the decision")
            # The inline shape never reaches the guard: the refusal is
            # the posting one, naming the stdin form and its decision.
            for extra in (["--body", ""], ["--body", "y" * 299]):
                p = subprocess.run(
                    [stub, "issue", "edit", "2", "-R", "alcove-ai/alcove-goals",
                     *extra],
                    capture_output=True, text=True, env=env, input="")
                self.assertEqual(p.returncode, 2, f"{extra}: must refuse")
                self.assertIn("ccc4ce14", p.stderr, f"{extra}: the refusal names the decision")
            # --body-shrink-intended passes the allowlist, so the guard
            # sees it (this run stops at the body guard's own fetch fake:
            # the stub would exec the real gh next, which CI has no
            # credentials for). The flag still reaches gh-file-args's
            # broker allowlist on both routes.
            p = subprocess.run(
                ["python3", os.path.join(ALCOVE_BIN, "gh-file-args"), "broker",
                 "issue", "edit", "2", "-R", "alcove-ai/alcove-goals",
                 "--body-shrink-intended", "--body-file", "-"],
                capture_output=True, text=True, input="y")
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

    def test_gh_queue_and_unqueue_build_the_mutations(self):
        # Brian's Claude, bench 2026-12-26: the merge queue is the only
        # way into main now, and no raw GraphQL is opened for it. The
        # stub's own two fixed commands build the request: queue resolves
        # the pull request's node id in alcove-ai/alcove and sends
        # enqueuePullRequest with pullRequestId and expectedHeadOid;
        # unqueue sends dequeuePullRequest with the id. The fake gh
        # refuses what GitHub refuses: a head that is not the pull
        # request's head fails the mutation, exactly as GitHub's
        # expectedHeadOid check does. The fake answers with the real
        # node id of pull request 827, PR_kwDOR0K-ic8AAAABaOLTyg: the
        # hyphen is in the part that names the repository, so it is in
        # every real id, and a check that refused it would refuse every
        # real pull request (Brian's Claude, bench 2026-12-26).
        stub = os.path.join(ALCOVE_BIN, "gh")
        head = "a" * 40
        other_head = "9" * 40
        enqueue_query = ("mutation($pr: ID!, $head: GitObjectID!) "
                         "{ enqueuePullRequest(input:{pullRequestId:$pr, "
                         "expectedHeadOid:$head}) { clientMutationId } }")
        dequeue_query = ("mutation($pr: ID!) "
                         "{ dequeuePullRequest(input:{id:$pr}) "
                         "{ clientMutationId } }")
        node_id = "PR_kwDOR0K-ic8AAAABaOLTyg"
        with tempfile.TemporaryDirectory() as d:
            # The hard area rule (goal 4, section 4) runs in this branch
            # before the mutation, so the passing case needs a fixture gh
            # for gh-area-guard too: a legacy goal (a record with no
            # order hash) whose pull request changes a docs file. The
            # refusals below never reach the guard.
            guard_fixture = os.path.join(d, "area-fixture.json")
            goal_body = "## Goal\nx\n\n## Acceptance criteria\n- works\n"
            chash = hashlib.sha256(b"- works").hexdigest()
            with open(guard_fixture, "w") as f:
                json.dump({
                    "repos/alcove-ai/alcove/pulls/827": {
                        "head": {"sha": "a" * 40},
                        "changed_files": 1,
                        "body": "Goal: https://github.com/alcove-ai/alcove-goals/issues/3\n"},
                    "repos/alcove-ai/alcove-goals/issues/3": {"body": goal_body},
                    "repos/alcove-ai/alcove-goals/issues/3/comments": [
                        {"user": {"login": "alcove-bot"},
                         "body": f"goal-yes: by=X author=bmbouter "
                                 f"criteria_sha256={chash} yes=buzz:x "
                                 f"at=2026-12-27T00:00:00Z"}],
                    "repos/alcove-ai/alcove/pulls/827/files": [{"filename": "docs/x.md"}],
                    "repos/alcove-ai/alcove/pulls/827/reviews": [],
                }, f)
            guard_fake = os.path.join(d, "area-gh")
            with open(guard_fake, "w") as f:
                f.write("#!/usr/bin/env python3\n"
                        "import json, os, sys\n"
                        "args = sys.argv[1:]\n"
                        "if len(args) < 2 or args[0] != 'api':\n"
                        "    print('unexpected call', file=sys.stderr); sys.exit(1)\n"
                        "base = args[1].split('?')[0]\n"
                        "fix = json.load(open(os.environ['GH_AREA_GUARD_FIXTURE']))\n"
                        "if base in fix:\n"
                        "    data = fix[base]\n"
                        "    if isinstance(data, list):\n"
                        "        import urllib.parse\n"
                        "        q = urllib.parse.urlsplit(args[1]).query\n"
                        "        params = dict(urllib.parse.parse_qsl(q))\n"
                        "        pp = int(params.get('per_page', 30))\n"
                        "        pg = int(params.get('page', 1))\n"
                        "        data = data[(pg - 1) * pp: pg * pp]\n"
                        "    print(json.dumps(data)); sys.exit(0)\n"
                        "print(f'unexpected api path {base}', file=sys.stderr); sys.exit(1)\n")
            os.chmod(guard_fake, 0o755)
            log = os.path.join(d, "calls.log")
            fake = os.path.join(d, "gh")
            with open(fake, "w") as f:
                # The fake records every call, answers the node-id read,
                # and enqueues only the exact request the stub must
                # build, refusing everything else the way GitHub would.
                f.write(
                    "#!/bin/sh\n"
                    f"printf '%s\\n' \"$*\" >> {log}\n"
                    "if [ \"$1\" = api ] && [ \"$2\" = repos/alcove-ai/alcove/pulls/827 ]; then\n"
                    f"  echo {node_id}\n"
                    "  exit 0\n"
                    "fi\n"
                    "if [ \"$1\" = api ] && [ \"$2\" = graphql ]; then\n"
                    "  query= pr= sha=\n"
                    "  for a in \"$@\"; do\n"
                    "    case \"$a\" in\n"
                    "      query=*) query=${a#query=} ;;\n"
                    "      pr=*) pr=${a#pr=} ;;\n"
                    "      head=*) sha=${a#head=} ;;\n"
                    "    esac\n"
                    "  done\n"
                    f"  if [ \"$query\" = '{enqueue_query}' ] && [ \"$pr\" = '{node_id}' ] && [ \"$sha\" = '{head}' ]; then\n"
                    "    printf '{{\"data\":{{}}}}\\n'\n"
                    "    exit 0\n"
                    "  fi\n"
                    f"  if [ \"$query\" = '{dequeue_query}' ] && [ \"$pr\" = '{node_id}' ] && [ -z \"$sha\" ]; then\n"
                    "    printf '{{\"data\":{{}}}}\\n'\n"
                    "    exit 0\n"
                    "  fi\n"
                    "  echo 'GitHub: the expected head does not match' >&2\n"
                    "  exit 1\n"
                    "fi\n"
                    "echo 'GitHub: unexpected call' >&2\n"
                    "exit 1\n")
            os.chmod(fake, 0o755)
            env = dict(os.environ, BROKER_MODE="1", GH_TOKEN="x",
                       GH_QUEUE_GH=fake, GH_AREA_GUARD_GH=guard_fake,
                       GH_AREA_GUARD_FIXTURE=guard_fixture,
                       PATH=ALCOVE_BIN + ":" + os.environ["PATH"])
            broker = lambda *argv: subprocess.run(
                [stub, *argv], capture_output=True, text=True, env=env,
                input="")

            # Both commands build exactly the expected request.
            p = broker("queue", "827", head)
            self.assertEqual(p.returncode, 0, p.stderr)
            calls = open(log).read().splitlines()
            self.assertEqual(
                calls[0],
                "api repos/alcove-ai/alcove/pulls/827 --jq .node_id",
                "the node id is read from alcove-ai/alcove only")
            self.assertEqual(
                calls[1],
                f"api graphql -f query={enqueue_query} "
                f"-f pr={node_id} -f head={head}",
                "pr and head go as text, never typed by -F")
            open(log, "w").close()
            p = broker("unqueue", "827")
            self.assertEqual(p.returncode, 0, p.stderr)
            calls = open(log).read().splitlines()
            self.assertEqual(
                calls[0],
                "api repos/alcove-ai/alcove/pulls/827 --jq .node_id")
            self.assertEqual(
                calls[1],
                f"api graphql -f query={dequeue_query} "
                f"-f pr={node_id}")

            # The session side forwards a good queue and a good unqueue
            # unchanged: the guards pass and gh-file-args session
            # receives the argv exactly as the caller typed it
            # (Brian's Claude, bench 2026-12-26: only refusals were
            # tested there before).
            session_log = os.path.join(d, "session.log")
            session_fake = os.path.join(d, "gh-file-args-session")
            with open(session_fake, "w") as f:
                f.write("#!/bin/sh\n"
                        f"printf '%s\\n' \"$*\" >> {session_log}\n")
            os.chmod(session_fake, 0o755)
            session_dir = os.path.join(d, "session-bin")
            os.makedirs(session_dir, exist_ok=True)
            os.symlink(session_fake, os.path.join(session_dir, "gh-file-args"))
            env_session = dict(os.environ,
                               PATH=session_dir + ":" + os.environ["PATH"])
            for argv in (["queue", "827", head], ["unqueue", "827"]):
                p = subprocess.run([stub, *argv], capture_output=True,
                                   text=True, env=env_session, input="")
                self.assertEqual(p.returncode, 0, p.stderr)
                forwarded = open(session_log).read().splitlines()[-1].split(" ")
                self.assertEqual(forwarded, ["session", *argv],
                                 f"{argv}: forwarded unchanged")

            # A full 40-hex sha that is not the pull request's head is
            # refused by gh-area-guard before the mutation: the guard
            # reads the head itself (the line-fix rule needs it), so the
            # wrapper's own refusal names the moved head, and GitHub's
            # expectedHeadOid stays the backstop behind it.
            p = broker("queue", "827", other_head)
            self.assertEqual(p.returncode, 2, p.stderr)
            self.assertIn("head moved", p.stderr)

            # Refused by the guard, in both paths: a short sha, a full
            # sha in upper case, a missing sha, a non-number pull
            # request, another repository, a flag (jump has no command of
            # its own) and extra arguments.
            for argv in (
                ["queue", "827", "90b1bc9f"],
                ["queue", "827", "9" * 39],
                ["queue", "827", head.upper()],
                ["queue", "827"],
                ["queue"],
                ["queue", "827a", head],
                ["unqueue", "827", "extra"],
                ["unqueue"],
                ["queue", "827", head, "-R", "pulp/hosted-agents"],
                ["queue", "-R", "alcove-ai/alcove", "827", head],
                ["unqueue", "-R", "alcove-ai/alcove", "827"],
                ["queue", "827", head, "--jump"],
                ["queue", "827", head, "extra"],
                ["unqueue", "827", "827"],
            ):
                for broker_mode in ("", "1"):
                    # In session mode a fake gh-file-args stands in front
                    # of broker-client: nothing in this loop may reach
                    # the forward. The broker-mode PATH carries the same
                    # shim, so a refusal is always a guard's.
                    fake_file_args = os.path.join(d, "gh-file-args")
                    if not os.path.exists(fake_file_args):
                        write_pass_through_gh_file_args(fake_file_args)
                    if broker_mode:
                        envb = dict(env,
                                    PATH=d + ":" + os.environ["PATH"])
                    else:
                        envb = dict(os.environ,
                                    PATH=d + ":" + os.environ["PATH"])
                    envb["BROKER_MODE"] = broker_mode
                    p = subprocess.run([stub, *argv], capture_output=True,
                                       text=True, env=envb, input="")
                    self.assertEqual(
                        p.returncode, 2,
                        f"{argv} broker={broker_mode}: must refuse, "
                        f"got {p.returncode} {p.stderr}")
                    self.assertIn("bench 2026-12-26", p.stderr)

            # A raw mutation never passes either, by the existing guard:
            # the queue commands are the only route to these two. In
            # broker mode the call reaches gh-file-args broker before
            # gh_issue_write_guard (bin/gh), so a real stand-in sits on
            # PATH: it prints the pass-through snippet the stub sources
            # (tmp= and set -- with the argv shell-quoted), the same
            # shape the real helper prints when nothing was captured.
            # The refusal is then the guard's own, with nothing else on
            # stderr.
            for argv in (
                ["graphql", "-f",
                 "query=mutation { enqueuePullRequest(input:{}) "
                 "{ clientMutationId } }"],
                ["api", "graphql", "-f",
                 "query=mutation { dequeuePullRequest(input:{}) "
                 "{ clientMutationId } }"],
            ):
                fake_file_args = os.path.join(d, "gh-file-args")
                if not os.path.exists(fake_file_args):
                    write_pass_through_gh_file_args(fake_file_args)
                for broker_mode in ("", "1"):
                    envb = dict(env,
                                PATH=d + ":" + os.environ["PATH"])
                    envb["BROKER_MODE"] = broker_mode
                    p = subprocess.run([stub, *argv], capture_output=True,
                                       text=True, env=envb, input="")
                    self.assertEqual(p.returncode, 2,
                                     f"{argv}: must refuse, got {p.stderr}")
                    self.assertIn("d7c9de7f", p.stderr)
                    self.assertNotIn("command not found", p.stderr,
                                      f"{argv} broker={broker_mode}: the "
                                      "shim must not be the refusal")

    def test_gh_queue_area_guard(self):
        # The hard area rule at the queue (goal 4, section 4), through the
        # broker-side branch with fixture data: every wrong shape refuses
        # with its reason and never reaches the mutation, the pass cases
        # queue, and the only bypass is the standing reviewer's line-fix
        # approval naming the stopped release on the head being queued.
        stub = os.path.join(ALCOVE_BIN, "gh")
        head = "a" * 40
        node_id = "PR_kwDOR0K-ic8AAAABaOLTyg"
        spec = importlib.util.spec_from_file_location(
            "goal_yes", os.path.join(ALCOVE_BIN, "goal-yes"),
            loader=importlib.machinery.SourceFileLoader(
                "goal_yes", os.path.join(ALCOVE_BIN, "goal-yes")))
        gy = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(gy)

        # The wiring: the guard runs in the broker queue branch, before
        # the mutation, and only for queue.
        src, _ = wrapper("buzz-agent-alcove-dev", "gh")
        guard_call = src.index('gh-area-guard "$pr" "$3"')
        self.assertLess(guard_call, src.index("enqueuePullRequest"),
                        "the area guard must run before the mutation")
        self.assertIn('if [ "$1" = "queue" ]; then', src,
                      "only queue runs the area guard")

        def goal_body(comes_after="none", areas="bridge"):
            return ("## Goal\nx\n\n## Acceptance criteria\n- works\n\n"
                    f"## Order\ncomes-after: {comes_after}\nareas: {areas}\n")

        def record_for(body, order=True):
            ch, oh = gy.criteria_hash(body), gy.order_hash(body)
            line = (f"goal-yes: by=X author=bmbouter criteria_sha256={ch}"
                    + (f" order_sha256={oh} areas=bridge" if order else "")
                    + " yes=buzz:x at=2026-12-27T00:00:00Z")
            return {"user": {"login": "alcove-bot"}, "body": line}

        def build_fixture(files, pr_body=None, goal_n=3, body=None, rec=None,
                          issues=None, comments=None, statuses=(), reviews=(),
                          changed_files=None, reviews_all=None, comments_all=None):
            body = goal_body() if body is None else body
            issues = {str(goal_n): {"body": body, "state": "open",
                                    "state_reason": None}} if issues is None else issues
            comments = {str(goal_n): [record_for(body)]} if comments is None else comments
            pr_body = ("Goal: https://github.com/alcove-ai/alcove-goals/"
                       f"issues/{goal_n}\n") if pr_body is None else pr_body
            file_entries = [f if isinstance(f, dict) else {"filename": f}
                            for f in files]
            if changed_files is None:
                changed_files = len(file_entries)
            if comments_all is not None:
                comments = {str(goal_n): comments_all + comments[str(goal_n)]}
            if reviews_all is not None:
                reviews = reviews_all + list(reviews)
            fix = {f"repos/alcove-ai/alcove/pulls/827": {"head": {"sha": head},
                                                         "changed_files": changed_files,
                                                         "body": pr_body},
                   "repos/alcove-ai/alcove/pulls/827/files": file_entries,
                   "repos/alcove-ai/alcove/pulls/827/reviews": list(reviews),
                   "repos/alcove-ai/alcove/commits/main/statuses": list(statuses)}
            for n, info in issues.items():
                fix[f"repos/alcove-ai/alcove-goals/issues/{n}"] = info
            for n, cs in comments.items():
                fix[f"repos/alcove-ai/alcove-goals/issues/{n}/comments"] = cs
            return fix

        with tempfile.TemporaryDirectory() as d:
            log = os.path.join(d, "calls.log")
            fake = os.path.join(d, "gh")
            with open(fake, "w") as f:
                f.write("#!/bin/sh\n"
                        f"printf '%s\n' \"$*\" >> {log}\n"
                        "if [ \"$1\" = api ] && [ \"$2\" = repos/alcove-ai/alcove/pulls/827 ]; then\n"
                        f"  echo {node_id}\n"
                        "  exit 0\n"
                        "fi\n"
                        "if [ \"$1\" = api ] && [ \"$2\" = graphql ]; then\n"
                        "  printf '{\"data\":{}}\n'\n"
                        "  exit 0\n"
                        "fi\n"
                        "echo 'GitHub: unexpected call' >&2\n"
                        "exit 1\n")
            os.chmod(fake, 0o755)
            guard_fake = os.path.join(d, "area-gh")
            with open(guard_fake, "w") as f:
                f.write("#!/usr/bin/env python3\n"
                        "import json, os, sys\n"
                        "args = sys.argv[1:]\n"
                        "if len(args) < 2 or args[0] != 'api':\n"
                        "    print('unexpected call', file=sys.stderr); sys.exit(1)\n"
                        "base = args[1].split('?')[0]\n"
                        "fix = json.load(open(os.environ['GH_AREA_GUARD_FIXTURE']))\n"
                        "if base in fix:\n"
                        "    data = fix[base]\n"
                        "    if isinstance(data, list):\n"
                        "        import urllib.parse\n"
                        "        q = urllib.parse.urlsplit(args[1]).query\n"
                        "        params = dict(urllib.parse.parse_qsl(q))\n"
                        "        pp = int(params.get('per_page', 30))\n"
                        "        pg = int(params.get('page', 1))\n"
                        "        data = data[(pg - 1) * pp: pg * pp]\n"
                        "    print(json.dumps(data)); sys.exit(0)\n"
                        "print(f'unexpected api path {base}', file=sys.stderr); sys.exit(1)\n")
            os.chmod(guard_fake, 0o755)

            def queue_with(fix, *argv):
                gf = os.path.join(d, "fix.json")
                with open(gf, "w") as f:
                    json.dump(fix, f)
                envb = dict(os.environ, BROKER_MODE="1", GH_TOKEN="x",
                            GH_QUEUE_GH=fake, GH_AREA_GUARD_GH=guard_fake,
                            GH_AREA_GUARD_FIXTURE=gf,
                            PATH=ALCOVE_BIN + ":" + os.environ["PATH"])
                open(log, "w").close()
                p = subprocess.run([stub, *argv], capture_output=True,
                                   text=True, env=envb, input="")
                reached = [l for l in open(log).read().splitlines()
                           if "graphql" in l]
                return p, reached

            stopped = [{"context": "alcove-line", "state": "failure",
                        "description": "stopped at v0.63.17 on 2021315 "
                                       "since 2026-12-26T21:38:17Z"}]
            lf = [{"user": {"login": "hosted-pulp-bot"}, "state": "APPROVED",
                   "body": "line-fix: v0.63.17", "commit_id": head,
                   "submitted_at": "2026-12-27T01:00:00Z"}]
            lf_old = [dict(lf[0], submitted_at="2026-12-26T20:00:00Z")]

            # Refused, each with its reason, and the mutation never runs.
            cases = [
                ("names no goal ticket",
                 build_fixture(["docs/x.md"], pr_body="no goal link here"),
                 ["queue", "827", head], "names no goal ticket"),
                ("no valid yes",
                 build_fixture(["docs/x.md"], comments={"3": []}),
                 ["queue", "827", head], "no valid goal-yes record"),
                ("file outside the goal's areas",
                 build_fixture(["internal/bridge/api.go", "web/js/app.js"]),
                 ["queue", "827", head], "web/js/app.js belongs to area web"),
                ("file no area covers",
                 build_fixture(["starter-agents/agent.yaml"]),
                 ["queue", "827", head],
                 "no area covers starter-agents/agent.yaml"),
                ("rename out of another area",
                 build_fixture([{"filename": "internal/bridge/x.go",
                                 "previous_filename": "web/x.go"}]),
                 ["queue", "827", head], "web/x.go belongs to area web"),
                ("mapped file outside the goal's areas",
                 build_fixture(["Makefile", "scripts/k3s-setup.sh"]),
                 ["queue", "827", head], "Makefile belongs to area ci"),
                ("changed-file count does not match",
                 build_fixture(["internal/bridge/api.go"], changed_files=2),
                 ["queue", "827", head], "the file list is unknown"),
                ("more than 1000 comments",
                 build_fixture(["internal/bridge/api.go"],
                                comments_all=[{"body": "filler"}] * 1001),
                 ["queue", "827", head],
                 "more than 1000 comments"),
                ("more than 1000 reviews",
                 build_fixture(["internal/bridge/api.go"],
                                reviews_all=[{"body": "filler"}] * 1001),
                 ["queue", "827", head],
                 "more than 1000 reviews"),
                ("predecessor still open",
                 build_fixture(["internal/bridge/api.go"],
                                body=goal_body(comes_after="#5"),
                                issues={"3": {"body": goal_body(comes_after="#5"),
                                              "state": "open", "state_reason": None},
                                        "5": {"body": "", "state": "open",
                                              "state_reason": None}},
                                comments={"3": [record_for(goal_body(comes_after="#5"))],
                                          "5": []}),
                 ["queue", "827", head], "order rule"),
                ("predecessor closed not planned",
                 build_fixture(["internal/bridge/api.go"],
                                body=goal_body(comes_after="#5"),
                                issues={"3": {"body": goal_body(comes_after="#5"),
                                              "state": "open", "state_reason": None},
                                        "5": {"body": "", "state": "closed",
                                              "state_reason": "not_planned"}},
                                comments={"3": [record_for(goal_body(comes_after="#5"))],
                                          "5": []}),
                 ["queue", "827", head], "#5 is closed (not_planned)"),
                ("line-fix naming the wrong tag",
                 build_fixture(["web/js/app.js"], statuses=stopped,
                               reviews=[dict(lf[0], body="line-fix: v0.63.18")]),
                 ["queue", "827", head], "area rule"),
                ("line-fix older than the stop",
                 build_fixture(["web/js/app.js"], statuses=stopped, reviews=lf_old),
                 ["queue", "827", head], "area rule"),
                ("line-fix while the line is open",
                 build_fixture(["web/js/app.js"],
                               statuses=[{"context": "alcove-line",
                                          "state": "success",
                                          "description": "open"}], reviews=lf),
                 ["queue", "827", head], "area rule"),
                ("line-fix by another login",
                 build_fixture(["web/js/app.js"], statuses=stopped,
                               reviews=[dict(lf[0],
                                             **{"user": {"login": "bmbouter"}})]),
                 ["queue", "827", head], "area rule"),
            ]
            for name, fix, argv, reason in cases:
                p, reached = queue_with(fix, *argv)
                self.assertEqual(p.returncode, 2, f"{name}: {p.stderr}")
                self.assertIn(reason, p.stderr, name)
                self.assertEqual(reached, [], f"{name}: no mutation may run")

            # Passes, and the mutation runs: the goal's own area, the
            # common set, a completed predecessor, and the reviewer's
            # line-fix on the current head.
            for name, fix in (
                ("own area", build_fixture(["internal/bridge/api.go"])),
                ("common set", build_fixture(["docs/x.md", "x_test.go", "go.mod"])),
                ("rename inside the goal's area",
                 build_fixture([{"filename": "internal/bridge/y.go",
                                 "previous_filename": "internal/bridge/x.go"}])),
                ("predecessor completed",
                 build_fixture(["internal/bridge/api.go"],
                                body=goal_body(comes_after="#5"),
                                issues={"3": {"body": goal_body(comes_after="#5"),
                                              "state": "open", "state_reason": None},
                                        "5": {"body": "", "state": "closed",
                                              "state_reason": "completed"}},
                                comments={"3": [record_for(goal_body(comes_after="#5"))],
                                          "5": []})),
                ("line-fix passes areas and order",
                 build_fixture(["internal/bridge/api.go", "web/js/app.js"],
                                body=goal_body(comes_after="#5"),
                                issues={"3": {"body": goal_body(comes_after="#5"),
                                              "state": "open", "state_reason": None},
                                        "5": {"body": "", "state": "open",
                                              "state_reason": None}},
                                comments={"3": [record_for(goal_body(comes_after="#5"))],
                                          "5": []},
                                statuses=stopped, reviews=lf)),
            ):
                p, reached = queue_with(fix, "queue", "827", head)
                self.assertEqual(p.returncode, 0, f"{name}: {p.stderr}")
                self.assertEqual(len(reached), 1, f"{name}: one mutation")

            # unqueue never meets the area rule: a fixture whose queue
            # call refuses still dequeues.
            p, reached = queue_with(build_fixture(["Makefile"]),
                                    "unqueue", "827")
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertEqual(len(reached), 1, "unqueue sends its one mutation")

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
                (["teams", "remove-member", "t", "u"], 2),
                (["teams", "use", "t"], 2),
                (["users", "list"], 0),
                (["users", "inspect", "bob"], 0),
                (["users", "create", "bob"], 0),
                (["users", "delete", "bob", "--confirm"], 0),
                (["users", "reset-password", "bob"], 0),
                (["users", "set-admin", "bob", "true"], 0),
                (["users", "something-new"], 2),
                (["users", "create", "bob", "--password-out", "/home/agent/pw"], 0),
                (["users", "create", "bob", "--token-out", "/home/agent/sub/tok",
                  "--password-out", "/home/agent/pw"], 0),
                (["users", "create", "bob", "--password-out", "/secrets/pw"], 2),
                (["users", "create", "bob", "--password-out", "-"], 2),
                (["users", "create", "bob", "--password-out=-"], 2),
                (["users", "create", "bob", "--password-out", "secrets/pw"], 2),
                (["users", "create", "bob", "--password-out", "/home/agent/../pw"], 2),
                (["users", "reset-password", "bob", "--token-out", "-"], 2),
                (["users", "create", "bob", "--token-out", "/home/agent/t",
                  "--password-out", "/state/rh/pw"], 2),
                (["users", "create", "bob", "--password-out", "/home/agent/a",
                  "--password-out", "-"], 2),
                (["users", "create", "bob", "--token-out=/home/agent/t",
                  "--password-out=/state/rh/pw"], 2),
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
                    elif any("--password-out" in a or "--token-out" in a for a in args):
                        self.assertIn("2026-12-27", p.stderr, f"{args}: the refusal names the review decision")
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

    def test_glab_mr_body_example_passes_session_and_broker_stubs(self):
        # Review of PR 315: with --description/--message refused, glab mr
        # create can no longer carry a body, so the refusal's own example
        # (glab api ... --input - with the JSON on stdin) must pass the
        # session stub and the broker stub end to end.
        stub = os.path.join(IMAGES, "buzz-agent-pulpbot", "bin", "glab")
        example = ["api", "projects/service%2Fapp-interface/merge_requests",
                   "--method", "POST", "--input", "-"]
        body = '{"title": "MR title", "description": "MR body"}'
        with tempfile.TemporaryDirectory() as d:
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
            # Session stub: the JSON on the caller's stdin is forwarded
            # untouched with --input - and reaches the broker.
            p = subprocess.run([stub, *example], capture_output=True, text=True,
                               env=env, input=body)
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            self.assertIn("forwarded", p.stdout)
            self.assertEqual(open(argv_file).read().splitlines(), ["glab"] + example)
            self.assertEqual(open(stdin_file).read(), body)
            # Broker stub: the broker side of the same stub is the
            # gh-file-args glab-broker run the stub sources, so exercise
            # that directly (the exec of the real /usr/bin/glab is the one
            # step a test host cannot stand in for). The example must pass
            # the allowlist, and its stdin JSON must be captured to the
            # temp file --input then points at.
            helper = os.path.join(os.path.dirname(stub), "gh-file-args")
            p = subprocess.run(["python3", helper, "glab-broker", *example],
                               capture_output=True, text=True, input=body)
            self.assertEqual(p.returncode, 0, p.stderr)
            lines = p.stdout.splitlines()
            self.assertTrue(lines[0].startswith("tmp="), p.stdout)
            tmp = lines[0][len("tmp="):]
            self.assertNotEqual(tmp, "", "stdin must be captured")
            self.assertEqual(open(tmp).read(), body)
            sent = lines[1].split()[2:]  # after "set --"
            self.assertEqual(sent[sent.index("--input") + 1], tmp)
            self.assertEqual(sent[:sent.index("--input")], example[:example.index("--input")])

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
        for name, selftest_env in (("alcove-gate", "GATE_SELFTEST"), ("goal-yes", "GOAL_YES_SELFTEST"),
                                 ("gh-area-guard", "GH_AREA_GUARD_SELFTEST")):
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
#
# The fake alcove behaves like the real CLI (Brian's Claude, 2026-12-28): it
# prints a table unless --output json is among its arguments, and the
# environment never reaches it, because the broker stub forwards argv and
# stdin only. A caller that asks for JSON by setting ALCOVE_OUTPUT gets the
# table back and its json.loads fails, which is the bug that got past both
# of us in #283.

ROUTER = '''#!/usr/bin/env python3
import json, os, re, sys
data = os.environ["STUB_DATA"]
name = os.path.basename(sys.argv[0])
args = sys.argv[1:]
if name == "alcove":
    # Parse a global --output flag wherever it sits in the line, the way
    # the real CLI does, and strip it before route matching.
    out_json = False
    stripped = []
    i = 0
    while i < len(args):
        if args[i] == "--output" and i + 1 < len(args) and args[i + 1] == "json":
            out_json = True
            i += 2
            continue
        if args[i] == "--output=json":
            out_json = True
            i += 1
            continue
        stripped.append(args[i])
        i += 1
    if not out_json:
        # Table output, the real CLI's default: not JSON, so a caller
        # counting on the environment for JSON mode fails to parse it.
        print("NAME   STATUS")
        print("no --output json: table output")
        sys.exit(0)
    args = stripped
joined = name + " " + " ".join(args)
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
            # The body rides on stdin now (--body-file -, staff
            # ccc4ce14, 2026-12-28), so the record captures it too.
            try:
                bi = args.index("--body-file")
            except ValueError:
                bi = None
            if bi is not None and bi + 1 < len(args) and args[bi + 1] == "-":
                f.write(sys.stdin.read())
        print("{}")
        sys.exit(0)
    try:
        with open(os.path.join(data, fn.format(*m.groups()))) as f:
            doc = json.load(f)
    except FileNotFoundError:
        # A route that matches with no fixture behind it plays the real
        # API's 404: goal-yes tells 'not an issue' from 'lookup failed' on
        # exactly this stderr shape.
        if name == "gh":
            print("gh: Not Found (HTTP 404)", file=sys.stderr)
            sys.exit(1)
        raise
    if isinstance(doc, str):
        # A plain-text fixture (the oc-ro table and describe outputs) is
        # served raw, the way the real command prints it.
        print(doc)
        sys.exit(0)
    if isinstance(doc, list):
        if name == "buzz":
            # The real CLI caps one fetch at the newest 200 events no
            # matter what --limit asks for, which is why a yes from
            # earlier in the window needs --before paging (2026-12-27).
            sm = re.search(r"--since (\\d+)", joined)
            since = int(sm.group(1)) if sm else 0
            bm = re.search(r"--before (\\d+)", joined)
            before = int(bm.group(1)) if bm else None
            lm = re.search(r"--limit (\\d+)", joined)
            limit = min(int(lm.group(1)) if lm else 200, 200)
            doc = [e for e in doc if int(e.get("created_at", 0)) >= since
                   and (before is None or int(e.get("created_at", 0)) < before)]
            doc = sorted(doc, key=lambda e: int(e.get("created_at", 0)),
                         reverse=True)[:limit]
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
    [r"^gh api repos/[^/]+/[^/]+/releases/latest$", "release_latest.json"],
    [r"^gh api repos/[^/]+/[^/]+/releases", "releases.json"],
    # The production schedule check reads through the alcove wrapper
    # (Brian's Claude, 2026-12-27): the fixed team ids in the gate's code,
    # then each team's schedules and recent sessions.
    [r"^alcove teams list", "alcove_teams.json"],
    [r"^alcove --team (\S+) schedules list", "alcove_schedules_{0}.json"],
    [r"^alcove --team (\S+) list --since", "alcove_sessions_{0}.json"],
    # The leftover check reads one schedule's completed runs with no
    # time limit (review, 2026-12-28): `alcove list` without --since
    # returns only the newest 50 sessions, because the CLI follows pages
    # only with --since, so the gate asks for the agent filter and the
    # completed status. The route matches only that exact call, so the
    # stub test fails if the gate ever drops the two filters; a schedule
    # that worked for months and broke is bad, not a leftover.
    [r"^alcove --team (\S+) list --agent (\S+) --status completed$",
     "alcove_sessions_all_{0}.json"],
    # The wake source resolves a release tag to its commit (target_commitish
    # is only the text "main"), then reads the statuses on that commit.
    [r"^gh api repos/[^/]+/[^/]+/commits/(v[0-9][0-9a-z.\-+]*)$", "commit_{0}.json"],
    [r"^gh api repos/[^/]+/[^/]+/commits/([0-9a-f]+)/statuses", "statuses_{0}.json"],
    [r"^gh api search/issues\?q=.*is:pr", "prs_search.json"],
    # The open-goals list (goal 4, section 1): the issues endpoint, not the
    # search index, with pull requests served in the list and filtered out
    # by the callers.
    [r"^gh api repos/[^/]+/[^/]+/issues\?state=open", "goals_open.json"],
    [r"^gh issue comment\s", "none.json", {"record": "comment_log"}],
    [r"^glab api projects/\d+/merge_requests/(\d+)/notes", "mr_{0}_notes.json"],
    [r"^glab api projects/\d+/merge_requests/(\d+)$", "mr_{0}.json"],
    [r"^oc-ro pulp-stage-rosa get pods", "pods_table.txt"],
    [r"^oc-ro pulp-stage-rosa describe pod (\S+)", "pod_{0}.txt"],
    [r"^buzz messages get", "buzz_events.json"],
]

# The schedule check's watched teams, the same fixed ids the gate holds in
# code (Brian's Claude, 2026-12-28): the stub fixtures are named by them,
# because the gate never enumerates `teams list`.
SCHEDULE_TEAMS = (
    ("Hosted Pulp", "e04ed342-b74a-4246-a90a-e03a02913a9e"),
    ("Alcove Development", "d41f3249-f057-4812-9eea-8b675f4b9d77"),
)
HP_ID = SCHEDULE_TEAMS[0][1]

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
        for name in ("gh", "glab", "oc-ro", "buzz", "alcove"):
            path = os.path.join(self.dir, name)
            shutil.copy(router, path)
            os.chmod(path, 0o755)
        self.write("manifest.json", {"routes": MANIFEST_ROUTES})
        self.write("none.json", {})
        # The gate's schedule check reads the fixed team ids in its code
        # (Brian's Claude, 2026-12-28), never `teams list`, so the watched
        # teams get their own default fixtures and the check stays quiet
        # until a test overwrites them. alcove_teams.json stays for the
        # JSON-mode route test below; the gate never asks for it.
        self.write("alcove_teams.json", {"teams": []})
        for _, team_id in SCHEDULE_TEAMS:
            self.write(f"alcove_schedules_{team_id}.json", {"schedules": []})
            self.write(f"alcove_sessions_{team_id}.json", {"sessions": []})
            # The leftover check's no-limit read: no completed run ever. A
            # test wanting a once-good schedule overwrites this.
            self.write(f"alcove_sessions_all_{team_id}.json", {"sessions": []})
        self.write("release_latest.json",
                   {"tag_name": "v0.63.11", "published_at": "2026-12-01T00:00:00Z"})

    def write(self, name, doc):
        with open(os.path.join(self.data, name), "w") as f:
            json.dump(doc, f)

    def read(self, name):
        with open(os.path.join(self.data, name)) as f:
            return json.load(f)

    def exists(self, name):
        return os.path.exists(os.path.join(self.data, name))

    def write_pods(self, *pods, age="1h"):
        """The two oc-ro calls the gate makes: the plain pod table plus one
        describe per pod. pods is (name, ready) pairs; every container runs
        img:1. age is the table's AGE column: the bridge pod's age is the
        production deploy time the schedule check splits new failures
        against."""
        table = "".join(f"{n}   {1 if r else 0}/1   Running   0   {age}\n"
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
        self.src.write("goals_open.json", [{"number": 1}])
        self.src.write("issue_1.json", {"number": 1, "state": "open", "body": self.goal_body,
                                         "labels": [{"name": "alcove-dev-goal"}],
                                         "updated_at": iso})
        self.src.write("issue_1_comments.json", comments)
        self.src.write("comment_500.json", {"user": {"login": "decko"},
                                            "issue_url": "https://api.github.com/repos/alcove-ai/alcove/issues/1"})
        self.src.write("prs_search.json", {"items": [{"number": 2}]})
        self.src.write("pr_2.json", {"head": {"sha": "a" * 40, "ref": "feature/the-trial"},
                                     "title": "the trial"})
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
        env = self.src.env(GATE_STATE=state or self.state, GATE_NOW=str(self.t),
                           # Task starts are opt in (GATE_GOAL_TASKS, staff
                           # review of PR 233): unset here, so no subprocess
                           # run ever starts a task.
                           )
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

    def test_alcove_stub_json_needs_the_flag_not_the_environment(self):
        """The #283 bug (Brian's Claude, 2026-12-28): the gate used to ask
        for JSON by setting ALCOVE_OUTPUT in the environment, but the
        broker stub forwards argv and stdin only, so the env var never
        reached the CLI and every call came back as a table. The fake
        alcove behaves like the real one: JSON only with --output json in
        the arguments, a table otherwise, environment ignored."""
        self.src.write("alcove_teams.json", {"teams": [{"name": "team-a"}]})

        def call(*args, **envextra):
            p = subprocess.run(["python3", os.path.join(self.src.dir, "alcove"), *args],
                               capture_output=True, text=True,
                               env=self.src.env(**envextra))
            self.assertEqual(p.returncode, 0, p.stderr)
            return p.stdout

        # --output json in the arguments: JSON, parseable.
        out = call("--output", "json", "teams", "list")
        doc = json.loads(out)
        self.assertEqual(doc["teams"][0]["name"], "team-a")

        # The environment alone is not JSON mode: the same call with
        # ALCOVE_OUTPUT=json and no flag gets the table back and cannot
        # be parsed, which is exactly how the bug looked in production.
        out = call("teams", "list", ALCOVE_OUTPUT="json")
        self.assertIn("table output", out)
        with self.assertRaises(json.JSONDecodeError):
            json.loads(out)

    def test_schedule_health_wakes_once_per_transition(self):
        """The production schedule check (Brian's Claude, 2026-12-27): the
        first look reports what is bad right now, a schedule going bad
        prints one line, the same bad state prints nothing, recovery prints
        one line, a once-good schedule that fails again is bad (not a
        leftover), and a never-good schedule is named once as a leftover.
        The fixtures are named by the fixed team ids the gate watches
        (2026-12-28), not by `teams list`: the nightly schedule lives on
        Hosted Pulp."""
        # Quiet the goal-stall source; this test moves hours at a time and
        # only the schedule source is under test. The bridge pod is 30 days
        # old, so the production deploy time is far in the past and a new
        # failure is marked new.
        big_stall = 24 * 3600
        self.src.write_pods(("alcove-bridge-1", True), age="30d")

        def sessions_from(statuses, name="nightly"):
            t0 = self.t - 26 * 3600
            fires = [t0 - (t0 % 300)]
            while fires[-1] + 300 < self.t:
                fires.append(fires[-1] + 300)
            return {"sessions": [
                {"task_name": name,
                 "started_at": time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                             time.gmtime(f + 60)),
                 "status": statuses} for f in fires]}

        def look(expect_quiet):
            self.t += 7200
            self.src.write(f"alcove_sessions_{HP_ID}.json", sessions_from("completed"))
            return self.run_gate(stall=big_stall)

        self.src.write(f"alcove_schedules_{HP_ID}.json", {"schedules": [
            {"name": "nightly", "cron": "*/5 * * * *", "enabled": True,
             "timeout": 600}], "count": 1})
        self.src.write(f"alcove_sessions_{HP_ID}.json", sessions_from("completed"))

        # First look: everything is good, so it records and prints nothing.
        self.assertEqual(self.run_gate(stall=big_stall), [])
        # An hour later, unchanged health prints nothing.
        self.assertEqual(look(None), [])

        # A slot that goes missing while others are good is an outage, and
        # it is marked new when it starts after the production deploy (the
        # bridge pod's own start time, not the GitHub release).
        broken = sessions_from("completed")
        t_cut = self.t - 3600
        broken["sessions"] = [s for s in broken["sessions"]
                              if s["started_at"] < time.strftime(
                                  "%Y-%m-%dT%H:%M:%SZ", time.gmtime(t_cut))]
        self.t += 7200
        self.src.write(f"alcove_sessions_{HP_ID}.json", broken)
        lines = self.run_gate(stall=big_stall)
        self.assertEqual(len(lines), 1, lines)
        self.assertTrue(lines[0].startswith("Production schedule nightly went bad"), lines[0])
        self.assertIn("new since the production deploy", lines[0])

        # The same bad state prints nothing.
        self.t += 7200
        self.src.write(f"alcove_sessions_{HP_ID}.json", broken)
        self.assertEqual(self.run_gate(stall=big_stall), [])

        # Recovery prints once.
        self.t += 7200
        self.src.write(f"alcove_sessions_{HP_ID}.json", sessions_from("completed"))
        lines = self.run_gate(stall=big_stall)
        self.assertEqual(len(lines), 1, lines)
        self.assertTrue(lines[0].startswith("Production schedule nightly recovered"), lines[0])

        # Every entry failing after a good run is bad again, never a
        # leftover: leftover means no good run ever, in any entry.
        self.t += 7200
        self.src.write(f"alcove_sessions_{HP_ID}.json", sessions_from("error"))
        lines = self.run_gate(stall=big_stall)
        self.assertEqual(len(lines), 1, lines)
        self.assertTrue(lines[0].startswith("Production schedule nightly went bad"), lines[0])
        self.assertNotIn("leftover", lines[0], lines[0])
        # The same bad state prints nothing.
        self.t += 7200
        self.src.write(f"alcove_sessions_{HP_ID}.json", sessions_from("error"))
        self.assertEqual(self.run_gate(stall=big_stall), [])

        # A schedule that has never had a good run is a leftover, named
        # once.
        self.src.write(f"alcove_schedules_{HP_ID}.json", {"schedules": [
            {"name": "nightly", "cron": "*/5 * * * *", "enabled": True,
             "timeout": 600},
            {"name": "never-worked", "cron": "*/5 * * * *", "enabled": True,
             "timeout": 600}], "count": 2})
        self.src.write(f"alcove_sessions_{HP_ID}.json",
                       sessions_from("error", "never-worked"))
        self.t += 7200
        lines = self.run_gate(stall=big_stall)
        self.assertEqual(len(lines), 1, lines)
        self.assertTrue(lines[0].startswith(
            "Production schedule never-worked became an always-failing leftover"), lines[0])
        # The same leftover state prints nothing.
        self.t += 7200
        self.src.write(f"alcove_sessions_{HP_ID}.json",
                       sessions_from("error", "never-worked"))
        self.assertEqual(self.run_gate(stall=big_stall), [])

        # A schedule whose last good run is older than the 26 h window is
        # bad, not a leftover (review, 2026-12-28): the leftover check
        # reads the same team's sessions with no time limit, and a
        # completed run from a month ago says it once worked.
        self.src.write(f"alcove_schedules_{HP_ID}.json", {"schedules": [
            {"name": "nightly", "cron": "*/5 * * * *", "enabled": True,
             "timeout": 600},
            {"name": "never-worked", "cron": "*/5 * * * *", "enabled": True,
             "timeout": 600},
            {"name": "used-to-work", "cron": "*/5 * * * *", "enabled": True,
             "timeout": 600}], "count": 3})
        self.src.write(f"alcove_sessions_all_{HP_ID}.json", {"sessions": [
            {"task_name": "used-to-work",
             "started_at": time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                         time.gmtime(self.t - 30 * 86400)),
             "status": "completed"}]})
        self.src.write(f"alcove_sessions_{HP_ID}.json",
                       sessions_from("error", "used-to-work"))
        self.t += 7200
        lines = self.run_gate(stall=big_stall)
        self.assertEqual(len(lines), 1, lines)
        self.assertTrue(lines[0].startswith(
            "Production schedule used-to-work went bad"), lines[0])
        self.assertNotIn("leftover", lines[0], lines[0])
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

    def test_goal_change_starts_a_task(self):
        """The task lease (goal 4, section 2): a change on an approved goal
        starts the task that works it — a task file with the cut-resume
        shape, a claim taken before the spawn so two ticks cannot start two
        tasks, and the thread root kept across a takeover. In process, with
        the worktree helper and the spawn stubbed: the tick integration is
        the point, not git or buzz-acp."""
        with unittest.mock.patch.dict(os.environ, self.src.env(GATE_STATE=self.state,
                                                              GATE_NOW=str(self.T0),
                                                              GATE_GOAL_TASKS="1")):
            gate = load_module("alcove_gate_task", os.path.join(ALCOVE_BIN, "alcove-gate"))
            spawned = []
            gate.ensure_goal_worktree = lambda n, g: f"/tmp/wt-goal-{n}"
            gate._spawn_goal_task = lambda acp, tf, td, wd: spawned.append(tf) or os.getpid()
            # First look records only; nothing starts.
            self.assertEqual(gate.tick(self.T0), 0)
            self.assertEqual(spawned, [])
            # A change on the approved goal starts one task.
            self.t += 60
            iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.t))
            comments = self.src.read("issue_1_comments.json")
            comments.append({"id": 803, "user": {"login": "decko"}, "body": "go",
                             "updated_at": iso})
            self.src.write("issue_1_comments.json", comments)
            with unittest.mock.patch.dict(os.environ, {"GATE_NOW": str(self.t)}):
                self.assertEqual(gate.tick(self.t), 0)
            self.assertEqual(len(spawned), 1, "one task file spawned")
            task = json.load(open(spawned[0]))
            self.assertEqual(task["version"], 1)
            self.assertTrue(task["taskId"].startswith("goal-1-"))
            self.assertIn("goal #1", task["prompt"])
            claim = json.load(open(os.path.join(os.path.dirname(self.state),
                                                "CLAIMS", "goal-1.json")))
            self.assertEqual(claim["holder"]["task_id"], task["taskId"])
            self.assertEqual(claim["thread"], None, "a first task opens the thread")
            self.assertEqual(claim["worktree"], "/tmp/wt-goal-1")
            # The holder is live, so another change starts nothing: the
            # running task keeps the goal, and the change stays pending.
            self.t += 60
            comments.append({"id": 804, "user": {"login": "decko"}, "body": "and again",
                             "updated_at": iso})
            self.src.write("issue_1_comments.json", comments)
            with unittest.mock.patch.dict(os.environ, {"GATE_NOW": str(self.t)}):
                self.assertEqual(gate.tick(self.t), 0)
            self.assertEqual(len(spawned), 1, "a live holder keeps the goal")
            # The running task records its thread and ends: the claim keeps
            # the thread (give-back clears only the holder), and the pending
            # change starts the next task in the same thread.
            self.assertTrue(gate.set_claim_thread("1", task["taskId"], "root-1"))
            self.assertIsNone(gate.give_lease("1", task["taskId"]))
            claim = json.load(open(os.path.join(os.path.dirname(self.state),
                                                "CLAIMS", "goal-1.json")))
            self.assertIsNone(claim["holder"], "give-back clears the holder")
            self.assertEqual(claim["thread"], "root-1", "give-back keeps the thread")
            self.assertEqual(claim["worktree"], "/tmp/wt-goal-1",
                             "give-back keeps the worktree")
            self.t += 60
            with unittest.mock.patch.dict(os.environ, {"GATE_NOW": str(self.t)}):
                self.assertEqual(gate.tick(self.t), 0)
            self.assertEqual(len(spawned), 2, "the pending wake starts the next task")
            task2 = json.load(open(spawned[1]))
            self.assertIn("root-1", task2["prompt"],
                          "the next task points at the same thread")

    def test_pending_wakes_survive_the_cap_a_live_holder_and_a_failed_spawn(self):
        """A wake is not lost (staff review of PR 233): a goal that waits for
        the cap, for a live holder or for a failed spawn keeps its pending
        mark, and each pass tries the pending goals until a task has
        started. The cap is 1 here (its new default), held by a live claim
        on another goal."""
        with unittest.mock.patch.dict(os.environ, self.src.env(GATE_STATE=self.state,
                                                              GATE_NOW=str(self.T0),
                                                              GATE_GOAL_TASKS="1",
                                                              GATE_GOAL_TASK_CAP="1")):
            gate = load_module("alcove_gate_pending", os.path.join(ALCOVE_BIN, "alcove-gate"))
            spawned = []
            gate.ensure_goal_worktree = lambda n, g: f"/tmp/wt-goal-{n}"
            gate._spawn_goal_task = lambda acp, tf, td, wd: spawned.append(tf) or os.getpid()
            self.assertEqual(gate.tick(self.T0), 0)  # first look records only
            # Another goal's live task fills the cap.
            gate.take_lease("9", "goal-9-0", thread="root-9", worktree="/tmp/wt-goal-9",
                            pid=os.getpid(), now=self.T0)
            self.t += 60
            iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.t))
            comments = self.src.read("issue_1_comments.json")
            comments.append({"id": 806, "user": {"login": "decko"}, "body": "go",
                             "updated_at": iso})
            self.src.write("issue_1_comments.json", comments)
            with unittest.mock.patch.dict(os.environ, {"GATE_NOW": str(self.t)}):
                self.assertEqual(gate.tick(self.t), 0)
            self.assertEqual(spawned, [], "the cap is full: nothing starts")
            # The cap frees: the very next pass starts the waiting goal.
            gate.give_lease("9", "goal-9-0")
            self.t += 60
            with unittest.mock.patch.dict(os.environ, {"GATE_NOW": str(self.t)}):
                self.assertEqual(gate.tick(self.t), 0)
            self.assertEqual(len(spawned), 1, "a freed cap starts the pending goal")
            task = json.load(open(spawned[0]))
            # A change while the holder lives stays pending; the spawn then
            # fails once, and the wake is retried on the next pass.
            self.t += 60
            comments.append({"id": 807, "user": {"login": "decko"}, "body": "again",
                             "updated_at": iso})
            self.src.write("issue_1_comments.json", comments)
            gate.give_lease("1", task["taskId"])
            real_spawn = gate._spawn_goal_task
            def failing(acp, tf, td, wd):
                raise RuntimeError("boom")
            gate._spawn_goal_task = failing
            with unittest.mock.patch.dict(os.environ, {"GATE_NOW": str(self.t)}):
                self.assertEqual(gate.tick(self.t), 0)
            self.assertEqual(len(spawned), 1, "the failed spawn starts nothing")
            gate._spawn_goal_task = real_spawn
            self.t += 60
            with unittest.mock.patch.dict(os.environ, {"GATE_NOW": str(self.t)}):
                self.assertEqual(gate.tick(self.t), 0)
            self.assertEqual(len(spawned), 2, "the failed spawn is retried next pass")

    def test_pr_change_wakes_its_goal(self):
        """A pull request whose branch names a goal (goal/<n>-...) is that
        goal's own work: a CI result, a review or a queue merge on it sets
        the goal's pending mark, even though the goal's issue did not move
        (staff review of PR 233)."""
        self.src.write("pr_2.json", {"head": {"sha": "a" * 40, "ref": "goal/1-the-trial"},
                                     "title": "the trial"})
        with unittest.mock.patch.dict(os.environ, self.src.env(GATE_STATE=self.state,
                                                              GATE_NOW=str(self.T0),
                                                              GATE_GOAL_TASKS="1")):
            gate = load_module("alcove_gate_prlink", os.path.join(ALCOVE_BIN, "alcove-gate"))
            spawned = []
            gate.ensure_goal_worktree = lambda n, g: f"/tmp/wt-goal-{n}"
            gate._spawn_goal_task = lambda acp, tf, td, wd: spawned.append(tf) or os.getpid()
            self.assertEqual(gate.tick(self.T0), 0)  # first look records only
            self.t += 60
            self.src.write("checks_" + "a" * 40 + ".json",
                           {"check_runs": [{"name": "ci", "status": "completed",
                                            "conclusion": "failure"}]})
            with unittest.mock.patch.dict(os.environ, {"GATE_NOW": str(self.t)}):
                self.assertEqual(gate.tick(self.t), 0)
            # The PR source is read after the goals, so the mark set by a PR
            # change is tried on the next pass.
            self.t += 60
            with unittest.mock.patch.dict(os.environ, {"GATE_NOW": str(self.t)}):
                self.assertEqual(gate.tick(self.t), 0)
            self.assertEqual(len(spawned), 1, "the goal's PR change starts its task")
            task = json.load(open(spawned[0]))
            self.assertTrue(task["taskId"].startswith("goal-1-"))

    def test_a_merged_pull_request_wakes_its_goal(self):
        """The first gap of the staff review of PR 233: a merged pull
        request is no longer in open_prs, so its branch name has to come
        from the last look. The merge is the event that matters most."""
        self.src.write("pr_2.json", {"head": {"sha": "a" * 40, "ref": "goal/1-the-trial"},
                                     "title": "the trial"})
        with unittest.mock.patch.dict(os.environ, self.src.env(GATE_STATE=self.state,
                                                              GATE_NOW=str(self.T0),
                                                              GATE_GOAL_TASKS="1")):
            gate = load_module("alcove_gate_merge", os.path.join(ALCOVE_BIN, "alcove-gate"))
            spawned = []
            gate.ensure_goal_worktree = lambda n, g: f"/tmp/wt-goal-{n}"
            gate._spawn_goal_task = lambda acp, tf, td, wd: spawned.append(tf) or os.getpid()
            self.assertEqual(gate.tick(self.T0), 0)  # first look records only
            # The pull request merges: gone from the open list.
            self.t += 60
            self.src.write("prs_search.json", {"items": []})
            with unittest.mock.patch.dict(os.environ, {"GATE_NOW": str(self.t)}):
                self.assertEqual(gate.tick(self.t), 0)
            with open(self.state) as f:
                self.assertTrue(json.load(f)["goal_pending"].get("1"),
                                "the merge sets the mark")
            # The mark is tried on the next pass, as for any PR change.
            self.t += 60
            with unittest.mock.patch.dict(os.environ, {"GATE_NOW": str(self.t)}):
                self.assertEqual(gate.tick(self.t), 0)
            self.assertEqual(len(spawned), 1, "the merge starts the goal's task")
            self.assertTrue(json.load(open(spawned[0]))["taskId"].startswith("goal-1-"))

    def test_a_just_pushed_head_with_no_check_runs_wakes_nothing(self):
        """The next pull request after PR 233, point 1: right after a push
        GitHub has no check runs yet, and all() over that empty list is
        True, so the old code called the fresh head finished and woke the
        goal on the agent's own push. The entry must stay blank until the
        runs appear; only the finished runs wake."""
        self.src.write("pr_2.json", {"head": {"sha": "a" * 40, "ref": "goal/1-the-trial"},
                                     "title": "the trial",
                                     "updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                                                 time.gmtime(self.T0 - 30))})
        with unittest.mock.patch.dict(os.environ, self.src.env(GATE_STATE=self.state,
                                                              GATE_NOW=str(self.T0),
                                                              GATE_GOAL_TASKS="1")):
            gate = load_module("alcove_gate_pushblank", os.path.join(ALCOVE_BIN, "alcove-gate"))
            spawned = []
            gate.ensure_goal_worktree = lambda n, g: f"/tmp/wt-goal-{n}"
            gate._spawn_goal_task = lambda acp, tf, td, wd: spawned.append(tf) or os.getpid()
            self.assertEqual(gate.tick(self.T0), 0)  # first look records only
            self.t += 60
            with unittest.mock.patch.dict(os.environ, {"GATE_NOW": str(self.t)}):
                self.assertEqual(gate.tick(self.t), 0)  # settled, no mark
            with open(self.state) as f:
                self.assertFalse(json.load(f).get("goal_pending"),
                                 "a settled pull request marks no goal")
            # The agent pushes a new head; GitHub has no check runs for it
            # yet, and the pull request is 30 seconds old.
            self.t += 60
            self.src.write("pr_2.json", {"head": {"sha": "b" * 40, "ref": "goal/1-the-trial"},
                                         "title": "the trial",
                                         "updated_at": time.strftime(
                                             "%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.t - 30))})
            self.src.write("checks_" + "b" * 40 + ".json", {"check_runs": []})
            with unittest.mock.patch.dict(os.environ, {"GATE_NOW": str(self.t)}):
                self.assertEqual(gate.tick(self.t), 0)
            with open(self.state) as f:
                self.assertFalse(json.load(f).get("goal_pending"),
                                 "a fresh head with no check runs yet wakes no goal")
            # The runs appear and finish: that wakes.
            self.t += 60
            self.src.write("checks_" + "b" * 40 + ".json",
                           {"check_runs": [{"name": "ci", "status": "completed",
                                            "conclusion": "success"}]})
            with unittest.mock.patch.dict(os.environ, {"GATE_NOW": str(self.t)}):
                self.assertEqual(gate.tick(self.t), 0)
            self.t += 60
            with unittest.mock.patch.dict(os.environ, {"GATE_NOW": str(self.t)}):
                self.assertEqual(gate.tick(self.t), 0)
            self.assertEqual(len(spawned), 1, "the finished checks start the task")

    def test_a_quiet_head_with_no_checks_at_all_settles_and_wakes(self):
        """The other side of the same rule: a head that has been quiet
        past CHECK_QUIET_S with no check runs at all is finished, so its
        blank settles into a snapshot and that settling wakes the goal,
        even though the fingerprint never moved."""
        self.src.write("pr_2.json", {"head": {"sha": "a" * 40, "ref": "goal/1-the-trial"},
                                     "title": "the trial",
                                     "updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                                                 time.gmtime(self.T0 - 30))})
        self.src.write("checks_" + "a" * 40 + ".json", {"check_runs": []})
        with unittest.mock.patch.dict(os.environ, self.src.env(GATE_STATE=self.state,
                                                              GATE_NOW=str(self.T0),
                                                              GATE_GOAL_TASKS="1")):
            gate = load_module("alcove_gate_quiet", os.path.join(ALCOVE_BIN, "alcove-gate"))
            spawned = []
            gate.ensure_goal_worktree = lambda n, g: f"/tmp/wt-goal-{n}"
            gate._spawn_goal_task = lambda acp, tf, td, wd: spawned.append(tf) or os.getpid()
            self.assertEqual(gate.tick(self.T0), 0)  # first look records only
            # Twenty minutes pass with no activity: the blank settles.
            self.t += 20 * 60
            self.src.write("pr_2.json", {"head": {"sha": "a" * 40, "ref": "goal/1-the-trial"},
                                         "title": "the trial",
                                         "updated_at": time.strftime(
                                             "%Y-%m-%dT%H:%M:%SZ",
                                             time.gmtime(self.t - 16 * 60))})
            with unittest.mock.patch.dict(os.environ, {"GATE_NOW": str(self.t)}):
                self.assertEqual(gate.tick(self.t), 0)
            with open(self.state) as f:
                self.assertTrue(json.load(f).get("goal_pending", {}).get("1"),
                                "the quiet head settling sets the mark")
            self.t += 60
            with unittest.mock.patch.dict(os.environ, {"GATE_NOW": str(self.t)}):
                self.assertEqual(gate.tick(self.t), 0)
            self.assertEqual(len(spawned), 1, "the settled snapshot starts the task")

    def test_a_settled_no_check_head_stays_settled_after_an_own_comment(self):
        """Brian's Claude review of PR 239: a pull request without any
        checks must not loop. The blank settles into a snapshot and wakes
        once; the agent's own comment moves updated_at, and the snapshot
        must not fall back to a blank that settles again 15 minutes later,
        one wake per round on the agent's own comment. Replayed: settle,
        wake, own comment, 20 minutes later no second wake and no new
        changed line. A new head or the first check run starts it over."""
        quiet = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.T0 - 30))
        self.src.write("pr_2.json", {"head": {"sha": "a" * 40, "ref": "goal/1-the-trial"},
                                     "title": "the trial", "updated_at": quiet})
        self.src.write("checks_" + "a" * 40 + ".json", {"check_runs": []})
        with unittest.mock.patch.dict(os.environ, self.src.env(GATE_STATE=self.state,
                                                              GATE_NOW=str(self.T0),
                                                              GATE_GOAL_TASKS="1")):
            gate = load_module("alcove_gate_settled", os.path.join(ALCOVE_BIN, "alcove-gate"))
            spawned = []
            gate.ensure_goal_worktree = lambda n, g: f"/tmp/wt-goal-{n}"
            gate._spawn_goal_task = lambda acp, tf, td, wd: spawned.append(tf) or os.getpid()
            self.assertEqual(gate.tick(self.T0), 0)  # first look records only
            # Twenty minutes pass: the blank settles into a snapshot and
            # the mark goes.
            self.t += 20 * 60
            with unittest.mock.patch.dict(os.environ, {"GATE_NOW": str(self.t)}):
                self.assertEqual(gate.tick(self.t), 0)
            with open(self.state) as f:
                self.assertTrue(json.load(f)["goal_pending"].get("1"),
                                "the settling wake sets the mark")
            # The mark starts the task: the one real wake of this replay.
            self.t += 60
            with unittest.mock.patch.dict(os.environ, {"GATE_NOW": str(self.t)}):
                self.assertEqual(gate.tick(self.t), 0)
            self.assertEqual(len(spawned), 1, "the settled snapshot starts the task")
            # The agent comments on the pull request. Its own comment is
            # left out of the comment list, but updated_at moves to now.
            self.t += 60
            fresh = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.t - 30))
            self.src.write("pr_2.json", {"head": {"sha": "a" * 40, "ref": "goal/1-the-trial"},
                                         "title": "the trial", "updated_at": fresh})
            self.src.write("issue_2_comments.json",
                           [{"id": 130, "user": {"login": "alcove-bot"}, "body": "posted"}])
            out = io.StringIO()
            with unittest.mock.patch.dict(os.environ, {"GATE_NOW": str(self.t)}), \
                    contextlib.redirect_stdout(out):
                self.assertEqual(gate.tick(self.t), 0)
            self.assertEqual(out.getvalue(), "",
                             "the own comment prints no changed line and wakes nothing")
            # Twenty minutes later the snapshot never fell back to a blank,
            # so there is nothing to settle again: no second wake.
            self.t += 20 * 60
            out = io.StringIO()
            with unittest.mock.patch.dict(os.environ, {"GATE_NOW": str(self.t)}), \
                    contextlib.redirect_stdout(out):
                self.assertEqual(gate.tick(self.t), 0)
            self.assertEqual(out.getvalue(), "", "no second wake 20 minutes later")
            with open(self.state) as f:
                self.assertFalse(json.load(f).get("goal_pending", {}).get("1"),
                                 "the settled head sets no mark again")
            self.assertEqual(len(spawned), 1, "one task, no second start")

    def test_a_merge_and_a_review_in_one_pass_wake_both_goals(self):
        """The next pull request after PR 233, point 2: the came-or-went
        list and the changed list are taken together, so a merge in the
        same pass as another pull request's review loses no wake. The old
        either-or saved the state after the merge and never looked at the
        review."""
        self.src.write("pr_2.json", {"head": {"sha": "a" * 40, "ref": "goal/1-the-trial"},
                                     "title": "the trial"})
        self.src.write("pr_3.json", {"head": {"sha": "c" * 40, "ref": "goal/2-the-other"},
                                     "title": "the other"})
        self.src.write("checks_" + "c" * 40 + ".json",
                       {"check_runs": [{"name": "ci", "status": "completed",
                                        "conclusion": "success"}]})
        self.src.write("pr_3_reviews.json", [])
        self.src.write("issue_3_comments.json", [])
        self.src.write("pr_3_review_comments.json", [])
        self.src.write("prs_search.json", {"items": [{"number": 2}, {"number": 3}]})
        with unittest.mock.patch.dict(os.environ, self.src.env(GATE_STATE=self.state,
                                                              GATE_NOW=str(self.T0),
                                                              GATE_GOAL_TASKS="1")):
            gate = load_module("alcove_gate_union", os.path.join(ALCOVE_BIN, "alcove-gate"))
            spawned = []
            gate.ensure_goal_worktree = lambda n, g: f"/tmp/wt-goal-{n}"
            gate._spawn_goal_task = lambda acp, tf, td, wd: spawned.append(tf) or os.getpid()
            self.assertEqual(gate.tick(self.T0), 0)  # first look records only
            self.t += 60
            with unittest.mock.patch.dict(os.environ, {"GATE_NOW": str(self.t)}):
                self.assertEqual(gate.tick(self.t), 0)  # settled, no marks
            with open(self.state) as f:
                self.assertFalse(json.load(f).get("goal_pending"),
                                 "two settled pull requests mark no goal")
            # In one pass, #2 merges (gone from the open list) and #3 gets
            # a review by someone else.
            self.t += 60
            self.src.write("prs_search.json", {"items": [{"number": 3}]})
            self.src.write("pr_3_reviews.json", [{"user": {"login": "decko"},
                                                  "state": "COMMENTED"}])
            with unittest.mock.patch.dict(os.environ, {"GATE_NOW": str(self.t)}):
                self.assertEqual(gate.tick(self.t), 0)
            with open(self.state) as f:
                pending = json.load(f).get("goal_pending", {})
            self.assertTrue(pending.get("1"), "the merge sets its goal's mark")
            self.assertTrue(pending.get("2"), "the review in the same pass sets its own")

    def test_a_new_yes_wakes_its_goal(self):
        """The second gap of the staff review of PR 233: the yes record is
        a comment by the agent's own account, so the fingerprint cannot see
        it arrive. The mark goes on the walk from no valid record to a
        valid one, and on a goal first seen already approved after the
        first look; the very first look records only, as before."""
        # A goal with no record yet.
        comments = [c for c in self.src.read("issue_1_comments.json") if c["id"] != 900]
        self.src.write("issue_1_comments.json", comments)
        with unittest.mock.patch.dict(os.environ, self.src.env(GATE_STATE=self.state,
                                                              GATE_NOW=str(self.T0),
                                                              GATE_GOAL_TASKS="1")):
            gate = load_module("alcove_gate_yes", os.path.join(ALCOVE_BIN, "alcove-gate"))
            spawned = []
            gate.ensure_goal_worktree = lambda n, g: f"/tmp/wt-goal-{n}"
            gate._spawn_goal_task = lambda acp, tf, td, wd: spawned.append(tf) or os.getpid()
            self.assertEqual(gate.tick(self.T0), 0)  # records, no mark
            with open(self.state) as f:
                self.assertFalse(json.load(f)["goal_pending"].get("1"))
            # The record lands: the agent's own comment, so the goal's
            # fingerprint does not move, and the mark it sets starts the
            # task on this very pass.
            self.t += 60
            comments.append({"id": 900, "user": {"login": "alcove-bot"}, "body": self.record,
                             "updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.t))})
            self.src.write("issue_1_comments.json", comments)
            with unittest.mock.patch.dict(os.environ, {"GATE_NOW": str(self.t)}):
                self.assertEqual(gate.tick(self.t), 0)
            self.assertEqual(len(spawned), 1, "a first yes starts the goal's task")

    def test_a_goal_first_seen_already_approved_wakes(self):
        """The other half of the second gap: a goal that appears on the
        open list after the first look already approved is marked at once,
        while a goal approved on the very first look is only recorded."""
        # The first look sees no goals at all.
        self.src.write("goals_open.json", [])
        fresh_state = os.path.join(self.src.dir, "first-seen.json")
        with unittest.mock.patch.dict(os.environ, self.src.env(GATE_STATE=fresh_state,
                                                              GATE_NOW=str(self.T0),
                                                              GATE_GOAL_TASKS="1")):
            gate = load_module("alcove_gate_seen", os.path.join(ALCOVE_BIN, "alcove-gate"))
            spawned = []
            gate.ensure_goal_worktree = lambda n, g: f"/tmp/wt-goal-{n}"
            gate._spawn_goal_task = lambda acp, tf, td, wd: spawned.append(tf) or os.getpid()
            self.assertEqual(gate.tick(self.T0), 0)
            self.assertEqual(spawned, [])
            # The approved goal appears: first seen after the first look,
            # so the yes counts even though nothing changes afterwards, and
            # the mark starts the task on this very pass.
            self.t += 60
            self.src.write("goals_open.json", [{"number": 1}])
            with unittest.mock.patch.dict(os.environ, {"GATE_NOW": str(self.t)}):
                self.assertEqual(gate.tick(self.t), 0)
            self.assertEqual(len(spawned), 1,
                             "a goal first seen already approved starts its task")
            # The very first look with the same goal only records: a fresh
            # state that meets an approved goal sets no mark.
            first_state = os.path.join(self.src.dir, "first-look.json")
            with unittest.mock.patch.dict(os.environ, {"GATE_STATE": first_state,
                                                       "GATE_NOW": str(self.T0)}):
                gate2 = load_module("alcove_gate_firstlook", os.path.join(ALCOVE_BIN, "alcove-gate"))
                gate2.ensure_goal_worktree = lambda n, g: f"/tmp/wt-goal-{n}"
                gate2._spawn_goal_task = lambda acp, tf, td, wd: spawned.append(tf) or os.getpid()
                self.assertEqual(gate2.tick(self.T0), 0)
            with open(first_state) as f:
                self.assertFalse(json.load(f).get("goal_pending"),
                                  "the very first look records only")

    def test_the_stall_line_wakes_its_goal(self):
        """The third gap of the staff review of PR 233: a task that ends
        with open steps and nothing external to wait for leaves the goal
        lying, so the stall line sets the mark too."""
        with unittest.mock.patch.dict(os.environ, self.src.env(GATE_STATE=self.state,
                                                              GATE_NOW=str(self.T0),
                                                              GATE_GOAL_TASKS="1",
                                                              GATE_STALL_S="100")):
            gate = load_module("alcove_gate_stallwake", os.path.join(ALCOVE_BIN, "alcove-gate"))
            spawned = []
            gate.ensure_goal_worktree = lambda n, g: f"/tmp/wt-goal-{n}"
            gate._spawn_goal_task = lambda acp, tf, td, wd: spawned.append(tf) or os.getpid()
            # The goal has open steps and last moved 600 s ago, past the
            # 100 s stall: the stall line prints (the brief is covered by
            # test_stall_wakes_only_on_a_verified_yes), sets the mark, and
            # the mark starts the task on this very pass.
            self.assertEqual(gate.tick(self.T0), 0)
            self.assertEqual(len(spawned), 1, "the stalled goal's next step is taken")

    def test_check_churn_wakes_only_when_the_checks_finish(self):
        """The fourth gap of the staff review of PR 233: a push and the
        check churn it starts are the agent's own doing. A push with the
        checks still running sets no mark; the last check finishing sets
        one. The brief still prints every change, as before."""
        self.src.write("pr_2.json", {"head": {"sha": "a" * 40, "ref": "goal/1-the-trial"},
                                     "title": "the trial"})
        with unittest.mock.patch.dict(os.environ, self.src.env(GATE_STATE=self.state,
                                                              GATE_NOW=str(self.T0),
                                                              GATE_GOAL_TASKS="1")):
            gate = load_module("alcove_gate_churn", os.path.join(ALCOVE_BIN, "alcove-gate"))
            spawned = []
            gate.ensure_goal_worktree = lambda n, g: f"/tmp/wt-goal-{n}"
            gate._spawn_goal_task = lambda acp, tf, td, wd: spawned.append(tf) or os.getpid()
            self.assertEqual(gate.tick(self.T0), 0)  # first look records only
            # A push: a new head with the checks only queued.
            self.t += 60
            self.src.write("pr_2.json", {"head": {"sha": "b" * 40, "ref": "goal/1-the-trial"},
                                         "title": "the trial"})
            self.src.write("checks_" + "b" * 40 + ".json",
                           {"check_runs": [{"name": "ci", "status": "queued",
                                            "conclusion": None}]})
            with unittest.mock.patch.dict(os.environ, {"GATE_NOW": str(self.t)}):
                self.assertEqual(gate.tick(self.t), 0)
            with open(self.state) as f:
                self.assertFalse(json.load(f)["goal_pending"].get("1"),
                                 "a push in CI sets no mark")
            # The checks run, still no mark.
            self.t += 60
            self.src.write("checks_" + "b" * 40 + ".json",
                           {"check_runs": [{"name": "ci", "status": "in_progress",
                                            "conclusion": None}]})
            with unittest.mock.patch.dict(os.environ, {"GATE_NOW": str(self.t)}):
                self.assertEqual(gate.tick(self.t), 0)
            with open(self.state) as f:
                self.assertFalse(json.load(f)["goal_pending"].get("1"),
                                 "checks in progress set no mark")
            # The last check finishes: now the mark goes.
            self.t += 60
            self.src.write("checks_" + "b" * 40 + ".json",
                           {"check_runs": [{"name": "ci", "status": "completed",
                                            "conclusion": "success"}]})
            with unittest.mock.patch.dict(os.environ, {"GATE_NOW": str(self.t)}):
                self.assertEqual(gate.tick(self.t), 0)
            with open(self.state) as f:
                self.assertTrue(json.load(f)["goal_pending"].get("1"),
                                "the last check finishing sets the mark")
            self.t += 60
            with unittest.mock.patch.dict(os.environ, {"GATE_NOW": str(self.t)}):
                self.assertEqual(gate.tick(self.t), 0)
            self.assertEqual(len(spawned), 1, "the finished checks start the goal's task")

    def test_a_goal_off_the_open_list_keeps_its_claim_until_the_issue_is_closed(self):
        """A claim is dropped only for a closed goal (staff review of PR
        233): a goal that leaves the open list for a moment while its task
        works keeps its holder; only the closed state drops the claim."""
        with unittest.mock.patch.dict(os.environ, self.src.env(GATE_STATE=self.state,
                                                              GATE_NOW=str(self.T0),
                                                              GATE_GOAL_TASKS="1")):
            gate = load_module("alcove_gate_drop", os.path.join(ALCOVE_BIN, "alcove-gate"))
            spawned = []
            gate.ensure_goal_worktree = lambda n, g: f"/tmp/wt-goal-{n}"
            gate._spawn_goal_task = lambda acp, tf, td, wd: spawned.append(tf) or os.getpid()
            self.assertEqual(gate.tick(self.T0), 0)
            self.t += 60
            iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.t))
            comments = self.src.read("issue_1_comments.json")
            comments.append({"id": 808, "user": {"login": "decko"}, "body": "go",
                             "updated_at": iso})
            self.src.write("issue_1_comments.json", comments)
            with unittest.mock.patch.dict(os.environ, {"GATE_NOW": str(self.t)}):
                self.assertEqual(gate.tick(self.t), 0)
            self.assertEqual(len(spawned), 1)
            claim_path = os.path.join(os.path.dirname(self.state), "CLAIMS", "goal-1.json")
            self.assertTrue(os.path.exists(claim_path))
            # The goal leaves the open list, but its issue is still open:
            # the holder stays exactly as it was.
            self.src.write("goals_open.json", [])
            self.t += 60
            with unittest.mock.patch.dict(os.environ, {"GATE_NOW": str(self.t)}):
                self.assertEqual(gate.tick(self.t), 0)
            self.assertTrue(os.path.exists(claim_path),
                            "a momentary loss keeps the claim")
            # Back on the list, then closed: now the claim goes.
            self.src.write("goals_open.json", [{"number": 1}])
            self.t += 60
            with unittest.mock.patch.dict(os.environ, {"GATE_NOW": str(self.t)}):
                self.assertEqual(gate.tick(self.t), 0)
            self.src.write("goals_open.json", [])
            issue = self.src.read("issue_1.json")
            issue["state"] = "closed"
            self.src.write("issue_1.json", issue)
            self.t += 60
            with unittest.mock.patch.dict(os.environ, {"GATE_NOW": str(self.t)}):
                self.assertEqual(gate.tick(self.t), 0)
            self.assertFalse(os.path.exists(claim_path), "a closed goal drops its claim")

    def test_stub_state_without_a_test_launcher_starts_nothing(self):
        """The goal-1 stub incident (bench 9ffe027a, 2026-12-27): a stub run
        of the gate started a real wake, which went looking for a claim that
        only existed in the stub. A test must never be able to start a real
        session: the state folder here is the stub source's, not the real
        one, and no launcher is injected, so a ready goal starts nothing,
        writes no claim, no task file, and posts nothing. GATE_GOAL_TASKS is
        on here, so it is the stub-state refusal that stops the start."""
        state = os.path.join(self.src.dir, "stub-state", "state.json")
        os.makedirs(os.path.dirname(state), exist_ok=True)
        with unittest.mock.patch.dict(os.environ, self.src.env(GATE_STATE=state,
                                                              GATE_NOW=str(self.T0),
                                                              GATE_GOAL_TASKS="1")):
            gate = load_module("alcove_gate_stub", os.path.join(ALCOVE_BIN, "alcove-gate"))
            gate.ensure_goal_worktree = lambda n, g: f"/tmp/wt-goal-{n}"
            self.assertEqual(gate.tick(self.T0), 0)  # first look records only
            self.t += 60
            iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.t))
            comments = self.src.read("issue_1_comments.json")
            comments.append({"id": 805, "user": {"login": "decko"}, "body": "go",
                             "updated_at": iso})
            self.src.write("issue_1_comments.json", comments)
            with unittest.mock.patch.dict(os.environ, {"GATE_NOW": str(self.t)}):
                self.assertEqual(gate.tick(self.t), 0)
            self.assertFalse(os.path.exists(os.path.join(os.path.dirname(state),
                                                         "CLAIMS")),
                             "no claim was ever written")
            self.assertFalse(os.path.exists(os.path.join(os.path.dirname(state),
                                                         "goal-tasks")),
                             "no task file was ever written")

    def test_without_the_opt_in_no_tick_starts_anything(self):
        """Task starts are opt in (staff review of PR 233): with
        GATE_GOAL_TASKS unset nothing starts, not even in process with a
        launcher injected, so a stub or a test can never start a real
        session by accident."""
        with unittest.mock.patch.dict(os.environ, self.src.env(GATE_STATE=self.state,
                                                              GATE_NOW=str(self.T0))):
            gate = load_module("alcove_gate_noopt", os.path.join(ALCOVE_BIN, "alcove-gate"))
            spawned = []
            gate.ensure_goal_worktree = lambda n, g: f"/tmp/wt-goal-{n}"
            gate._spawn_goal_task = lambda acp, tf, td, wd: spawned.append(tf) or os.getpid()
            self.assertEqual(gate.tick(self.T0), 0)
            self.t += 60
            iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.t))
            comments = self.src.read("issue_1_comments.json")
            comments.append({"id": 809, "user": {"login": "decko"}, "body": "go",
                             "updated_at": iso})
            self.src.write("issue_1_comments.json", comments)
            with unittest.mock.patch.dict(os.environ, {"GATE_NOW": str(self.t)}):
                self.assertEqual(gate.tick(self.t), 0)
            self.assertEqual(spawned, [], "no opt-in, no start")
            self.assertEqual(gate.GOAL_TASK_CAP, 1, "the cap defaults to 1")


class GoalOrderTest(unittest.TestCase):
    """The goal-yes order rule (goal 4, section 1), run for real against
    stubbed gh. Every refusal case asserts the tool's own reason on stderr:
    take one refusal out of the tool and its test fails here, either on the
    exit code or on the missing reason. The cases are the A1 list from the
    goal 4 ticket: a missing comes-after line; a missing areas line; an
    area word not on the list; a comes-after naming an issue that does not
    exist, or a pull request, or a second line of either kind; a circle of
    two; two open goals sharing an area with no order; plus a goal naming
    itself, a failed predecessor lookup that is never 'not an issue', the
    legal orders that must record, and before-the-rule records never
    constraining a new goal."""

    def setUp(self):
        self.src = StubSource()
        self.addCleanup(self.src.cleanup)
        self.tool = os.path.join(ALCOVE_BIN, "goal-yes")

    def body(self, comes_after="none", areas="bridge"):
        order = f"comes-after: {comes_after}\nareas: {areas}\n"
        return ("## Goal\nShip it.\n\n## Acceptance criteria\n- it works\n\n"
                "## Order\n\n" + order + "\n## Approach\nlater\n")

    def write_goal(self, n, body, state="open", record=None, labels=None):
        """A goal fixture: the issue, its comments (an optional goal-yes
        record among them) and its place in the open-issues list. state
        'closed' leaves the list, the way a closed issue does."""
        iso = "2026-12-23T00:00:00Z"
        self.src.write(f"issue_{n}.json", {"number": n, "state": state, "body": body,
                                           "labels": labels or [{"name": "alcove-dev-goal"}],
                                           "updated_at": iso})
        comments = []
        if record:
            comments.append({"id": 900 + n, "user": {"login": "alcove-bot"},
                             "body": record, "updated_at": iso})
        self.src.write(f"issue_{n}_comments.json", comments)
        goals = self.src.read("goals_open.json") if self.src.exists("goals_open.json") \
            else []
        if state == "open" and n not in [i["number"] for i in goals]:
            goals.append({"number": n})
        self.src.write("goals_open.json", goals)
        self.src.write(f"comment_{500 + n}.json", {
            "user": {"login": "decko"},
            "issue_url": f"https://api.github.com/repos/alcove-ai/alcove/issues/{n}",
            "html_url": f"https://github.com/alcove-ai/alcove/issues/{n}#issuecomment-{500 + n}"})

    def record(self, body, who="Decko de Brito", author="decko",
               ref="https://github.com/alcove-ai/alcove/issues/2#issuecomment-902",
               with_order=True):
        chash = GOAL_YES.criteria_hash(body)
        if with_order:
            oh = GOAL_YES.order_hash(body)
            areas = ",".join(GOAL_YES.parse_order(GOAL_YES.order_section(body))["areas"])
            order_part = f" order_sha256={oh} areas={areas}"
        else:
            order_part = ""
        return (f"goal-yes: by={who} author={author} criteria_sha256={chash}"
                f"{order_part} yes={ref} at=2026-12-23T00:00:00Z")

    def run_tool(self, *args):
        return subprocess.run(["python3", self.tool, *args], capture_output=True, text=True,
                              env=self.src.env())

    def refuse(self, *args, reason):
        p = self.run_tool(*args)
        self.assertEqual(p.returncode, 2, f"must refuse, got {p.returncode}: {p.stdout} {p.stderr}")
        self.assertIn(reason, p.stderr)
        self.assertFalse(os.path.exists(os.path.join(self.src.data, "comment_log")),
                          "a refused yes posts no record")

    def records(self, *args, contains=()):
        p = self.run_tool(*args)
        self.assertEqual(p.returncode, 0, p.stderr)
        with open(os.path.join(self.src.data, "comment_log")) as f:
            log = f.read()
        for c in contains:
            self.assertIn(c, log)
        return log

    def test_missing_comes_after_line(self):
        self.write_goal(1, self.body().replace("comes-after: none\n", ""))
        self.refuse("1", "--comment", "501", reason="no comes-after line")

    def test_missing_areas_line(self):
        self.write_goal(1, self.body().replace("areas: bridge\n", ""))
        self.refuse("1", "--comment", "501", reason="no areas line")

    def test_no_order_section(self):
        self.write_goal(1, self.body().replace(
            "## Order\n\ncomes-after: none\nareas: bridge\n\n", ""))
        self.refuse("1", "--comment", "501", reason="has no '## Order' section")

    def test_order_example_in_a_fence_does_not_count(self):
        body = ("## Goal\nShip it.\n\n## Acceptance criteria\n- it works\n\n"
                "```\n## Order\ncomes-after: none\nareas: bridge\n```\n\n"
                "## Approach\nlater\n")
        self.write_goal(1, body)
        self.refuse("1", "--comment", "501", reason="has no '## Order' section")

    def test_unknown_area_word(self):
        self.write_goal(1, self.body(areas="bridge, nope"))
        self.refuse("1", "--comment", "501", reason="unknown area nope")
        # The refusal prints the whole fixed list, so the fix is one edit.
        self.refuse("1", "--comment", "501",
                    reason="the fixed list is: " + ", ".join(GOAL_YES.AREAS))

    def test_comes_after_naming_itself(self):
        self.write_goal(1, self.body(comes_after="#1"))
        self.refuse("1", "--comment", "501", reason="names itself in comes-after")

    def test_comes_after_not_an_issue_here(self):
        # #77 exists on the public code repo, but not in the goals repo; the
        # fixture for it is deliberately missing so the read fails.
        self.write_goal(1, self.body(comes_after="#77"))
        self.refuse("1", "--comment", "501", reason="comes-after #77 is not an issue")

    def test_circle_of_two(self):
        self.write_goal(1, self.body(comes_after="#2"))
        self.write_goal(2, self.body(comes_after="#1"))
        self.refuse("1", "--comment", "501", reason="form a circle")

    def test_shared_area_with_no_order_is_refused(self):
        goal2 = self.body(comes_after="none", areas="bridge")
        self.write_goal(2, goal2, record=self.record(goal2))
        self.write_goal(1, self.body(comes_after="none", areas="bridge, ci"))
        self.refuse("1", "--comment", "501", reason="shares area bridge with issue #1")
        self.assertIn("neither names the other", self.run_tool("1", "--comment", "501").stderr)

    def test_shared_area_with_a_chain_records(self):
        goal2 = self.body(comes_after="none", areas="bridge")
        self.write_goal(2, goal2, record=self.record(goal2))
        self.write_goal(1, self.body(comes_after="#2", areas="bridge"))
        log = self.records("1", "--comment", "501",
                           contains=["order_sha256=", "areas=bridge", "author=decko"])
        self.assertIn("criteria_sha256=", log)

    def test_disjoint_areas_record(self):
        goal2 = self.body(comes_after="none", areas="gate")
        self.write_goal(2, goal2, record=self.record(goal2))
        self.write_goal(1, self.body(comes_after="none", areas="bridge"))
        self.records("1", "--comment", "501", contains=["areas=bridge"])

    def test_pre_rule_goal_never_constrains(self):
        # A record with no order hash is a before-the-rule goal: it names no
        # areas and never holds a new goal for order, exactly as today.
        goal2 = self.body(comes_after="none", areas="bridge")
        self.write_goal(2, goal2, record=self.record(goal2, with_order=False))
        self.write_goal(1, self.body(comes_after="none", areas="bridge"))
        self.records("1", "--comment", "501", contains=["areas=bridge"])

    def test_comes_after_a_closed_goal_means_no_wait(self):
        self.write_goal(9, self.body(), state="closed")
        self.write_goal(1, self.body(comes_after="#9", areas="bridge"))
        self.records("1", "--comment", "501", contains=["order_sha256="])

    def test_order_lines_edit_after_the_yes_un_approves(self):
        # goal 2's record was posted against its body; the Order lines then
        # changed, so the record no longer matches and goal 2 does not count
        # as approved: goal 1 sharing its area records without an order.
        goal2 = self.body(comes_after="none", areas="bridge")
        self.write_goal(2, goal2, record=self.record(goal2))
        edited = self.body(comes_after="none", areas="gate")
        self.src.write("issue_2.json", {"number": 2, "state": "open", "body": edited,
                                         "labels": [{"name": "alcove-dev-goal"}],
                                         "updated_at": "2026-12-23T00:00:00Z"})
        self.write_goal(1, self.body(comes_after="none", areas="bridge"))
        self.records("1", "--comment", "501", contains=["areas=bridge"])

    def test_duplicate_comes_after_line_is_refused(self):
        # A second comes-after line must not be silently ignored.
        body = self.body().replace("comes-after: none\n",
                                   "comes-after: none\ncomes-after: #2\n")
        self.write_goal(1, body)
        self.refuse("1", "--comment", "501", reason="2 comes-after lines")

    def test_duplicate_areas_line_is_refused(self):
        body = self.body().replace("areas: bridge\n", "areas: bridge\nareas: ci\n")
        self.write_goal(1, body)
        self.refuse("1", "--comment", "501", reason="2 areas lines")

    def test_comes_after_a_pull_request_is_refused(self):
        # The issues endpoint returns pull requests too, so #5 with a
        # pull_request key would otherwise pass for an issue.
        self.src.write("issue_5.json", {"number": 5, "state": "open", "body": "",
                                        "labels": [], "updated_at": "2026-12-23T00:00:00Z",
                                        "pull_request": {"url": "https://api.github.com/repos/alcove-ai/alcove-goals/pulls/5"}})
        self.write_goal(1, self.body(comes_after="#5"))
        self.refuse("1", "--comment", "501", reason="comes-after #5 is a pull request")

    def test_a_pull_request_in_the_open_list_is_not_a_goal(self):
        # A PR in the open-issues list is skipped: were it fetched as a goal,
        # the missing issue_9 fixture would fail the whole run instead of
        # recording.
        self.src.write("goals_open.json", [{"number": 9, "pull_request": {"url": "x"}}])
        self.write_goal(1, self.body(comes_after="none", areas="bridge"))
        self.records("1", "--comment", "501", contains=["areas=bridge"])

    def test_a_failed_predecessor_lookup_is_not_not_an_issue(self):
        # issue_6 exists as a fixture but is not valid JSON, so the read
        # fails without a 404: the refusal must say the lookup failed, not
        # that the issue does not exist. Unknown is never clean.
        with open(os.path.join(self.src.data, "issue_6.json"), "w") as f:
            f.write("{not json")
        self.write_goal(1, self.body(comes_after="#6"))
        p = self.run_tool("1", "--comment", "501")
        self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
        self.assertIn("the lookup of comes-after #6 failed", p.stderr)
        self.assertNotIn("is not an issue", p.stderr)
        self.assertFalse(os.path.exists(os.path.join(self.src.data, "comment_log")))


class GoalOrderGateTest(unittest.TestCase):
    """The order hold in the whole gate (goal 4, section 1, the A2 cases):
    an approved goal that names a predecessor in comes-after stays quiet
    while the predecessor is open and approved; a completed close of the
    predecessor frees it and its stall wake returns; a not-planned close and
    an open unapproved predecessor print the decision line once, and the
    successor stays waiting."""

    T0 = 1790000000

    def setUp(self):
        self.src = StubSource()
        self.addCleanup(self.src.cleanup)
        self.gate = os.path.join(ALCOVE_BIN, "alcove-gate")
        self.state = os.path.join(self.src.dir, "state.json")
        self.t = self.T0
        self.iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.T0 - 600))
        self.src.write("goals_open.json", [])
        self.src.write("prs_search.json", {"items": []})
        self.src.write("release_runs.json", {"workflow_runs": []})
        self.src.write("release_tag_runs.json", {"workflow_runs": []})
        self.src.write("releases.json", [])
        self.src.write_pods(("alcove-bridge-1", True))
        self.src.write("buzz_events.json", [])

    def body(self, comes_after):
        order = f"comes-after: {comes_after}\nareas: bridge\n"
        return ("## Goal\nShip it.\n\n## Acceptance criteria\n- [ ] it works\n\n"
                "## Order\n\n" + order + "\n## Approach\nlater\n")

    def write_goal(self, n, body, record=True):
        self.src.write(f"issue_{n}.json", {"number": n, "state": "open", "body": body,
                                           "labels": [], "updated_at": self.iso})
        comments = []
        if record:
            chash = GOAL_YES.criteria_hash(body)
            oh = GOAL_YES.order_hash(body)
            areas = ",".join(GOAL_YES.parse_order(GOAL_YES.order_section(body))["areas"])
            comments.append({"id": 900 + n, "user": {"login": "alcove-bot"},
                             "updated_at": self.iso,
                             "body": (f"goal-yes: by=Decko de Brito author=decko criteria_sha256={chash} "
                                      f"order_sha256={oh} areas={areas} "
                                      f"yes=https://github.com/alcove-ai/alcove/issues/{n}"
                                      f"#issuecomment-{500 + n} at=2026-12-23T00:00:00Z")})
        self.src.write(f"issue_{n}_comments.json", comments)
        self.src.write(f"comment_{500 + n}.json", {
            "user": {"login": "decko"},
            "issue_url": f"https://api.github.com/repos/alcove-ai/alcove/issues/{n}"})
        goals = self.src.read("goals_open.json")
        goals.append({"number": n})
        self.src.write("goals_open.json", goals)

    def close_goal(self, n, reason):
        goals = [i for i in self.src.read("goals_open.json") if i["number"] != n]
        self.src.write("goals_open.json", goals)
        issue = self.src.read(f"issue_{n}.json")
        issue["state"] = "closed"
        issue["state_reason"] = reason
        self.src.write(f"issue_{n}.json", issue)

    def run_gate(self, stall=100):
        env = self.src.env(GATE_STATE=self.state, GATE_NOW=str(self.t), GATE_STALL_S=str(stall))
        p = subprocess.run(["python3", self.gate], capture_output=True, text=True, env=env)
        self.assertEqual(p.returncode, 0, p.stderr)
        return [l for l in p.stdout.splitlines() if l.strip()]

    def waiting_lines(self, lines):
        return [l for l in lines if "Approved goal #1" in l]

    def test_waiting_goal_stays_quiet_until_the_predecessor_completes(self):
        self.write_goal(2, self.body("none"))
        self.write_goal(1, self.body("#2"))
        # The predecessor's own stall wake is fine on the first look; the
        # waiting goal must print nothing of its own.
        lines = self.run_gate()
        self.assertEqual(self.waiting_lines(lines), [], lines)
        self.t += 60
        self.assertEqual(self.run_gate(), [], "a waiting goal stays quiet, even stalled")
        # The predecessor closes as completed: the successor is freed and
        # its stall wake returns.
        self.t += 60
        self.close_goal(2, "completed")
        lines = self.run_gate()
        self.assertTrue(any(l.startswith("Goal issue #2 is gone") for l in lines), lines)
        self.assertEqual(self.waiting_lines(lines),
                         ["Approved goal #1 still has open steps and nothing has moved "
                          "for 0 h. Take its next open step."], lines)
        self.t += 60
        self.assertEqual(self.run_gate(), [])

    def test_predecessor_close_starts_the_successors_task(self):
        """A goal freed from its order hold gets its pending mark: its own
        issue did not change when the predecessor closed as completed, so
        the release itself is the wake (staff review of PR 233)."""
        self.write_goal(2, self.body("none"))
        self.write_goal(1, self.body("#2"))
        # The stall window is out of reach (the predecessor goal is not
        # held, so with the third gap of the staff review of PR 233 its
        # stall line would start its task and drown out the hold test).
        with unittest.mock.patch.dict(os.environ, self.src.env(
                GATE_STATE=self.state, GATE_NOW=str(self.t), GATE_STALL_S="700",
                GATE_GOAL_TASKS="1")):
            gate = load_module("alcove_gate_order_task", self.gate)
            spawned = []
            gate.ensure_goal_worktree = lambda n, g: f"/tmp/wt-goal-{n}"
            gate._spawn_goal_task = lambda acp, tf, td, wd: spawned.append(tf) or os.getpid()
            self.assertEqual(gate.tick(self.t), 0)  # first look records only
            self.t += 60
            with unittest.mock.patch.dict(os.environ, {"GATE_NOW": str(self.t)}):
                self.assertEqual(gate.tick(self.t), 0)
            self.assertEqual(spawned, [], "the hold keeps the successor quiet")
            # The predecessor closes as completed: the successor's task
            # starts without any change to the successor's own issue.
            self.close_goal(2, "completed")
            with unittest.mock.patch.dict(os.environ, {"GATE_NOW": str(self.t)}):
                self.assertEqual(gate.tick(self.t), 0)
            self.assertEqual(len(spawned), 1, "the freed goal starts its task")
            task = json.load(open(spawned[0]))
            self.assertTrue(task["taskId"].startswith("goal-1-"),
                            "the successor's task, not the predecessor's")

    def test_not_planned_close_prints_the_decision_line_once(self):
        self.write_goal(2, self.body("none"))
        self.write_goal(1, self.body("#2"))
        self.run_gate()
        self.t += 60
        self.close_goal(2, "not_planned")
        lines = self.run_gate()
        self.assertTrue(any(l.startswith("Goal issue #2 is gone") for l in lines), lines)
        self.assertEqual(self.waiting_lines(lines),
                         ["Approved goal #1 waits on goal #2, which closed as not planned "
                          "or has no approved record; it needs a decision: an approver "
                          "approves the predecessor, or the comes-after line of issue #1 "
                          "is amended. Until then the goal stays waiting."], lines)
        self.t += 60
        self.assertEqual(self.run_gate(), [], "the decision line prints once")

    def test_open_unapproved_predecessor_prints_the_decision_line_once(self):
        self.write_goal(2, self.body("none"), record=False)
        self.write_goal(1, self.body("#2"))
        lines = self.run_gate()
        self.assertEqual(self.waiting_lines(lines),
                         ["Approved goal #1 waits on goal #2, which closed as not planned "
                          "or has no approved record; it needs a decision: an approver "
                          "approves the predecessor, or the comes-after line of issue #1 "
                          "is amended. Until then the goal stays waiting."], lines)
        self.t += 60
        self.assertEqual(self.run_gate(), [], "the decision line prints once")

    def test_a_pre_rule_goal_is_never_held(self):
        # A record with no order hash (approved before the rule) never holds:
        # the stall wake fires even though another open approved goal exists.
        self.write_goal(2, self.body("none"))
        body = self.body("#2")
        self.write_goal(1, body, record=False)
        comments = self.src.read("issue_1_comments.json")
        chash = GOAL_YES.criteria_hash(body)
        comments.append({"id": 990, "user": {"login": "alcove-bot"}, "updated_at": self.iso,
                         "body": (f"goal-yes: by=Decko de Brito author=decko criteria_sha256={chash} "
                                  f"yes=https://github.com/alcove-ai/alcove/issues/1"
                                  f"#issuecomment-501 at=2026-12-23T00:00:00Z")})
        self.src.write("issue_1_comments.json", comments)
        lines = self.run_gate()
        self.assertTrue(any("Approved goal #1 still has open steps" in l for l in lines), lines)


class GoalWorktreeTest(unittest.TestCase):
    """ensure_goal_worktree against a real git repo in a temp folder (staff
    review of PR 233): in a worktree .git is a file, so the old isdir check
    was always false and every second start deleted the goal's worktree
    with its uncommitted work. Git itself is asked now: an existing
    worktree is reused as it stands, nothing is ever deleted, and a folder
    that is not a worktree stops the start with its contents untouched."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="goal-wt-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        # A real origin with one commit, and REPOS/alcove as its clone.
        origin = os.path.join(self.tmp, "origin")
        os.makedirs(origin)
        self.git(origin, "init", "-b", "main", "-q")
        self.git(origin, "commit", "--allow-empty", "-m", "seed", "-q")
        workdir = os.path.join(self.tmp, "work")
        self.repo = os.path.join(workdir, "REPOS", "alcove")
        os.makedirs(self.repo)
        self.git(self.repo, "clone", "-q", origin, self.repo)
        self.workdir = workdir

    def git(self, cwd, *args):
        p = subprocess.run(["git", "-C", cwd, "-c", "user.email=t@example.com",
                            "-c", "user.name=t", *args],
                           capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr)
        return p.stdout

    def worktree(self, n):
        with unittest.mock.patch.dict(os.environ, {"AGENT_WORKDIR": self.workdir}):
            gate = load_module(f"alcove_gate_wt{n}", os.path.join(ALCOVE_BIN, "alcove-gate"))
            return gate.ensure_goal_worktree(n, {"title": "Ship The Trial"})

    def test_second_start_keeps_uncommitted_work(self):
        wt = self.worktree(1)
        self.assertTrue(os.path.isfile(os.path.join(wt, ".git")), "a worktree's .git is a file")
        stray = os.path.join(wt, "UNCOMMITTED.txt")
        with open(stray, "w") as f:
            f.write("work in progress")
        self.assertEqual(self.worktree(1), wt, "the second start reuses the worktree")
        self.assertTrue(os.path.exists(stray), "uncommitted work survives the second start")
        self.assertIn(f"worktree {wt}", self.git(self.repo, "worktree", "list", "--porcelain"))

    def test_branch_without_a_worktree_is_reused(self):
        wt = self.worktree(2)
        self.git(self.repo, "worktree", "remove", wt)
        self.assertFalse(os.path.exists(wt))
        # Only the branch exists now: the worktree comes back on it, cut
        # from fresh main only when the branch did not exist.
        self.git(self.repo, "worktree", "prune")
        wt2 = self.worktree(2)
        self.assertEqual(wt2, wt)
        branches = self.git(self.repo, "branch", "--list", "goal/2-ship-the-trial")
        self.assertEqual(len(branches.strip().splitlines()), 1,
                         "the branch is reused, not recreated")

    def test_a_folder_that_is_not_a_worktree_stops_the_start(self):
        wt = os.path.join(self.workdir, "REPOS", "wt-goal-3")
        os.makedirs(wt)
        with open(os.path.join(wt, "precious.txt"), "w") as f:
            f.write("do not touch")
        with self.assertRaises(RuntimeError) as cm:
            self.worktree(3)
        self.assertIn("not a git worktree", str(cm.exception))
        self.assertTrue(os.path.exists(os.path.join(wt, "precious.txt")),
                        "nothing was touched")

class GoalYesTest(unittest.TestCase):
    """goal-yes run for real: the login set, the same-issue and same-goal
    checks, and the record it posts."""

    def setUp(self):
        self.src = StubSource()
        self.addCleanup(self.src.cleanup)
        self.tool = os.path.join(ALCOVE_BIN, "goal-yes")
        body = ("## Goal\nShip it.\n\n## Acceptance criteria\n- it works\n\n"
                "## Order\n\ncomes-after: none\nareas: bridge\n\n## Approach\nlater\n")
        self.src.write("goals_open.json", [])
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

    def test_buzz_yes_pages_back_past_the_newest_200(self):
        # Brian's 2026-12-25 yes on goal 4 fell past the relay's newest-200
        # page on 2026-12-27, so the record was refused. goal-yes now pages
        # back with --before until it finds the event or the 14-day window
        # ends; the stub caps one fetch at 200 events the way the real CLI
        # does, so reaching the yes at all takes more than one page.
        with unittest.mock.patch.dict(os.environ, self.src.env()):
            gy = load_module("goal_yes_paged", self.tool)
            x = 0x1234567890ABCDEF
            now = int(time.time())
            noise = [{"id": f"noise{i}", "created_at": now - i * 10,
                      "pubkey": "ab" * 32, "kind": 9, "tags": [], "content": f"note {i}"}
                     for i in range(450)]
            ev = signed_event(gy, "yes on goal #1, go ahead", x, now - 5000)
            self.src.write("buzz_events.json", noise + [ev])
            self.src.write("comment_500.json", {"user": {"login": "x"}, "issue_url": ""})
            gy.APPROVER_KEYS = {ev["pubkey"]: "Test Approver"}
            self.assertEqual(gy.main(["goal-yes", "1", "--buzz", ev["id"]]), 0)
            self.assertIn("author=" + ev["pubkey"][:8], self.comment_log())
            # A still-older yes outside the 14-day window is never reached
            # and never records, whatever the paging.
            ev_old = signed_event(gy, "yes on goal #1, go ahead", x,
                                  now - gy.LOOKBACK_S - 3600)
            self.src.write("buzz_events.json", noise + [ev_old])
            rc = gy.main(["goal-yes", "1", "--buzz", ev_old["id"]])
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


class GoalConfirmTest(unittest.TestCase):
    """cos-rh's confirmation of a change to the Order lines (Brian's third
    decision on the goal 4 plan, 2026-12-27): accepted only in the Buzz
    path, only as the one order-yes line carrying the goal number and the
    Order section's full hash, only on top of an approver's earlier record
    with the same criteria hash, never for a first yes and never for new
    acceptance criteria. Run in process so the tests can hand the tools
    test keys; the crypto is the module's own BIP340 verify. Take the
    approver-record requirement or the order-yes line check out of goal-yes
    and the refusal tests here fail on the exit code; take the confirmation
    rule or the base verification out of the gate and the
    test_an_approver_record_that_does_not_verify... test fails."""

    def setUp(self):
        self.src = StubSource()
        self.addCleanup(self.src.cleanup)
        self.tool = os.path.join(ALCOVE_BIN, "goal-yes")

    def body(self, areas):
        return ("## Goal\nShip it.\n\n## Acceptance criteria\n- it works\n\n"
                f"## Order\n\ncomes-after: none\nareas: {areas}\n\n## Approach\nlater\n")

    def order_yes_for(self, body):
        """The line cos-rh sends: goal number and the full hash of the Order
        section, nothing else (staff review of PR 224, 2026-12-27)."""
        return GOAL_YES.order_yes_line("1", GOAL_YES.order_hash(body))

    def approver_record(self, body):
        chash = GOAL_YES.criteria_hash(body)
        oh = GOAL_YES.order_hash(body)
        areas = ",".join(GOAL_YES.parse_order(GOAL_YES.order_section(body))["areas"])
        return (f"goal-yes: by=Decko de Brito author=decko criteria_sha256={chash} "
                f"order_sha256={oh} areas={areas} "
                f"yes=https://github.com/alcove-ai/alcove/issues/1#issuecomment-500 "
                f"at=2026-12-23T00:00:00Z")

    def write_goal(self, body, record=None):
        self.src.write("goals_open.json", [{"number": 1}])
        self.src.write("issue_1.json", {"number": 1, "state": "open", "body": body,
                                        "labels": [{"name": "alcove-dev-goal"}],
                                        "updated_at": "2026-12-23T00:00:00Z"})
        comments = ([{"id": 900, "user": {"login": "alcove-bot"},
                      "body": record, "updated_at": "2026-12-23T00:00:00Z"}]
                    if record else [])
        self.src.write("issue_1_comments.json", comments)

    def confirm(self, x=0xC05E, content=None):
        """Load the tool in process with a test confirmer key, sign a bench
        event with it and have it ready in the buzz fixture. Returns
        (tool, event)."""
        gy = load_module("goal_yes_confirm", self.tool)
        ev = signed_event(gy, content, x, int(time.time()))
        self.src.write("buzz_events.json", [ev])
        gy.CONFIRMER_KEYS = {ev["pubkey"]: "cos-rh"}
        return gy, ev

    def comment_log(self):
        with open(os.path.join(self.src.data, "comment_log")) as f:
            return f.read()

    def refused(self, gy, ev, stderr_part=None):
        with contextlib.redirect_stderr(io.StringIO()) as err:
            rc = gy.main(["goal-yes", "1", "--buzz", ev["id"]])
        self.assertEqual(rc, 2, err.getvalue())
        if stderr_part:
            self.assertIn(stderr_part, err.getvalue())
        self.assertFalse(os.path.exists(os.path.join(self.src.data, "comment_log")),
                         "a refused confirmation posts no record")

    def test_confirmation_after_an_order_lines_edit_records(self):
        # Decko said yes with areas: bridge; the Order lines were then
        # edited to areas: bridge, ci (same criteria), which un-approves the
        # goal; cos-rh's order-yes line records the new order hash on top of
        # Decko's earlier record.
        new_body = self.body("bridge, ci")
        self.write_goal(new_body, record=self.approver_record(self.body("bridge")))
        with unittest.mock.patch.dict(os.environ, self.src.env()):
            gy, ev = self.confirm(content=self.order_yes_for(new_body))
            self.assertEqual(gy.main(["goal-yes", "1", "--buzz", ev["id"]]), 0)
            log = self.comment_log()
            self.assertIn("by=cos-rh author=" + ev["pubkey"][:8], log)
            self.assertIn("order_sha256=" + gy.order_hash(new_body), log)
            self.assertIn("areas=bridge,ci", log)
            self.assertIn("criteria_sha256=" + gy.criteria_hash(new_body), log)

    def test_a_first_yes_from_cos_rh_is_refused(self):
        # No approver's record at all: the confirmation is a first yes and
        # must be refused with nothing recorded.
        self.write_goal(self.body("bridge"))
        with unittest.mock.patch.dict(os.environ, self.src.env()):
            gy, ev = self.confirm(content=self.order_yes_for(self.body("bridge")))
            self.refused(gy, ev, "no approver's earlier record")
        # The same event from an approver's key records, so the refusal is
        # the confirmation rule, not the fixtures.
        self.write_goal(self.body("bridge"))
        with unittest.mock.patch.dict(os.environ, self.src.env()):
            gy, ev = self.confirm(content="yes on goal #1")
            gy.APPROVER_KEYS = {ev["pubkey"]: "Test Approver"}
            gy.CONFIRMER_KEYS = {}
            self.assertEqual(gy.main(["goal-yes", "1", "--buzz", ev["id"]]), 0)

    def test_cos_rh_cannot_confirm_new_criteria(self):
        # An approver's record exists, but the acceptance criteria were
        # edited after it: the order-yes line is refused, because a criteria
        # change still needs Brian, Dennis or Decko.
        edited = self.body("bridge").replace("- it works", "- it works better")
        self.write_goal(edited, record=self.approver_record(self.body("bridge")))
        with unittest.mock.patch.dict(os.environ, self.src.env()):
            gy, ev = self.confirm(content=self.order_yes_for(edited))
            self.refused(gy, ev, "still needs Brian, Dennis or Decko")

    def test_an_ordinary_message_from_cos_rh_is_refused(self):
        # cos-rh writes about goals all day (staff review of PR 224): a
        # message from its key that merely names the goal is not a
        # confirmation. It must be exactly the order-yes line.
        self.write_goal(self.body("bridge"), record=self.approver_record(self.body("bridge")))
        with unittest.mock.patch.dict(os.environ, self.src.env()):
            gy, ev = self.confirm(content="yes on goal #1, the Order lines change is confirmed")
            self.refused(gy, ev, "order-yes: #1")

    def test_an_order_yes_with_an_older_order_hash_is_refused(self):
        # The confirmation line carries the hash of an older Order text
        # (areas: bridge), while the body stands at areas: bridge, ci: the
        # confirmation must name what it confirms, so it is refused.
        new_body = self.body("bridge, ci")
        self.write_goal(new_body, record=self.approver_record(self.body("bridge")))
        with unittest.mock.patch.dict(os.environ, self.src.env()):
            gy, ev = self.confirm(content=self.order_yes_for(self.body("bridge")))
            # The refusal names the line cos-rh must send: the goal number
            # and the hash of the Order section as it now stands.
            self.refused(gy, ev, self.order_yes_for(new_body))

    def test_order_print_mode(self):
        # Read only: cos-rh takes the confirmation line from the ticket
        # itself. Nothing is written.
        self.write_goal(self.body("bridge, ci"))
        with unittest.mock.patch.dict(os.environ, self.src.env()):
            gy = load_module("goal_yes_order_mode", self.tool)
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(gy.main(["goal-yes", "--order", "1"]), 0)
            self.assertIn("goal: #1", out.getvalue())
            self.assertIn("comes-after: none", out.getvalue())
            self.assertIn("areas: bridge,ci", out.getvalue())
            self.assertIn("order_sha256: " + gy.order_hash(self.body("bridge, ci")),
                          out.getvalue())
            self.assertFalse(os.path.exists(os.path.join(self.src.data, "comment_log")))
        # An issue with no Order section prints its own refusal.
        self.write_goal("## Goal\nx\n\n## Acceptance criteria\n- it works\n")
        with unittest.mock.patch.dict(os.environ, self.src.env()):
            gy = load_module("goal_yes_order_mode2", self.tool)
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                self.assertEqual(gy.main(["goal-yes", "--order", "1"]), 2)
            self.assertIn("no '## Order' section", err.getvalue())

    def _gate_with_confirmation(self, good_approver_link):
        """The gate with test keys loaded, over a goal whose Order lines were
        edited after the approver's record: returns (gate, issue, comments,
        approver key8, confirmer key8). The approver record always claims the
        test approver's key8 and is always matched as the base; only its
        link differs — a verifying event, or one signed by a stranger."""
        gate = load_module("alcove_gate_confirm", os.path.join(ALCOVE_BIN, "alcove-gate"))
        x_a, x_c = 0x1234567890ABCDEF, 0xC05E
        ev_a = signed_event(gate.goal_yes, "yes on goal #1, go ahead", x_a, int(time.time()))
        ev_bad = signed_event(gate.goal_yes, "yes on goal #1, go ahead", 0x99999, int(time.time()))
        ev_c = signed_event(gate.goal_yes, self.order_yes_for(self.body("bridge, ci")),
                            x_c, int(time.time()))
        self.src.write("buzz_events.json",
                       [ev_c, ev_a if good_approver_link else ev_bad])
        gate.APPROVERS = {ev_a["pubkey"]: "Test Approver"}
        gate.APPROVER_AUTHORS = {ev_a["pubkey"][:8]}
        gate.goal_yes.CONFIRMER_KEYS = {ev_c["pubkey"]: "cos-rh"}
        gate.CONFIRMER_AUTHORS = {ev_c["pubkey"][:8]}
        new_body = self.body("bridge, ci")
        ch = GOAL_YES.criteria_hash(new_body)
        approver_rec = (f"goal-yes: by=Test Approver author={ev_a['pubkey'][:8]} "
                        f"criteria_sha256={ch} "
                        f"order_sha256={GOAL_YES.order_hash(self.body('bridge'))} areas=bridge "
                        f"yes=buzz:chan/{ev_a['id'] if good_approver_link else ev_bad['id']} at=t")
        confirm_rec = (f"goal-yes: by=cos-rh author={ev_c['pubkey'][:8]} "
                       f"criteria_sha256={ch} "
                       f"order_sha256={GOAL_YES.order_hash(new_body)} areas=bridge,ci "
                       f"yes=buzz:chan/{ev_c['id']} at=t")
        comments = [{"user": {"login": "alcove-bot"}, "body": approver_rec},
                    {"user": {"login": "alcove-bot"}, "body": confirm_rec}]
        return gate, {"number": 1, "body": new_body}, comments, ev_a, ev_c

    def test_gate_accepts_only_the_order_yes_line_from_cos_rh(self):
        # The gate's own re-check of a confirmation's linked buzz event: an
        # ordinary message from cos-rh that names the goal does not verify
        # one, and neither does the right line with the wrong hash.
        with unittest.mock.patch.dict(os.environ, self.src.env()):
            gate = load_module("alcove_gate_confirm2", os.path.join(ALCOVE_BIN, "alcove-gate"))
            x = 0xC05E
            ev = signed_event(gate.goal_yes, "confirming the Order lines change on goal #1",
                              x, int(time.time()))
            self.src.write("buzz_events.json", [ev])
            gate.goal_yes.CONFIRMER_KEYS = {ev["pubkey"]: "cos-rh"}
            gate.CONFIRMER_AUTHORS = {ev["pubkey"][:8]}
            oh = "1" * 64
            record = (f"goal-yes: by=cos-rh author={ev['pubkey'][:8]} "
                      f"criteria_sha256={'0' * 64} order_sha256={oh} areas=bridge "
                      f"yes=buzz:chan/{ev['id']} at=t")
            # An ordinary message naming the goal: not a confirmation.
            self.assertFalse(gate._verify_yes("1", gate.YES_LINE.search(record)))
            # The order-yes line with the record's own order hash verifies.
            good = signed_event(gate.goal_yes, gate.goal_yes.order_yes_line("1", oh),
                                x, int(time.time()))
            self.src.write("buzz_events.json", [good])
            self.assertTrue(gate._verify_yes("1", gate.YES_LINE.search(
                record.replace(ev["id"], good["id"]))))
            # The line with an older Order text's hash does not.
            older = signed_event(gate.goal_yes, gate.goal_yes.order_yes_line("1", "2" * 64),
                                 x, int(time.time()))
            self.src.write("buzz_events.json", [older])
            self.assertFalse(gate._verify_yes("1", gate.YES_LINE.search(
                record.replace(ev["id"], older["id"]))))
            # A stranger's key never verifies, even on the exact line.
            stranger = signed_event(gate.goal_yes, gate.goal_yes.order_yes_line("1", oh),
                                    0x99999, int(time.time()))
            self.src.write("buzz_events.json", [stranger])
            self.assertFalse(gate._verify_yes("1", gate.YES_LINE.search(
                record.replace(ev["id"], stranger["id"]).replace(
                    ev["pubkey"][:8], stranger["pubkey"][:8]))))

    def test_a_cached_confirmation_does_not_cover_a_different_order_hash(self):
        # The cache in verify_yes is keyed on issue, author, link and order
        # hash (staff review of PR 224, 2026-12-27): cos-rh confirms Order
        # text A and the gate verifies and caches the link; the Order lines
        # then change to B and a new record points at the same event with
        # B's hash. The cached yes for A must not stand in for B, so the
        # same link is checked again and refused against B.
        with unittest.mock.patch.dict(os.environ, self.src.env()):
            gate = load_module("alcove_gate_cache", os.path.join(ALCOVE_BIN, "alcove-gate"))
            x_c = 0xC05E
            body_a, body_b = self.body("bridge"), self.body("bridge, ci")
            ev_c = signed_event(gate.goal_yes, self.order_yes_for(body_a),
                                x_c, int(time.time()))
            self.src.write("buzz_events.json", [ev_c])
            gate.goal_yes.CONFIRMER_KEYS = {ev_c["pubkey"]: "cos-rh"}
            gate.CONFIRMER_AUTHORS = {ev_c["pubkey"][:8]}
            ch = GOAL_YES.criteria_hash(body_a)  # criteria unchanged between A and B
            record_a = (f"goal-yes: by=cos-rh author={ev_c['pubkey'][:8]} "
                        f"criteria_sha256={ch} "
                        f"order_sha256={GOAL_YES.order_hash(body_a)} areas=bridge "
                        f"yes=buzz:chan/{ev_c['id']} at=t")
            state = {}
            self.assertTrue(gate.verify_yes("1", gate.YES_LINE.search(record_a), state))
            # Same issue, author, link and state; only the order hash is B's.
            record_b = record_a.replace(GOAL_YES.order_hash(body_a),
                                        GOAL_YES.order_hash(body_b))
            self.assertFalse(gate.verify_yes("1", gate.YES_LINE.search(record_b), state),
                             "a cached verification of Order text A approved B")

    def test_an_approver_record_that_does_not_verify_carries_no_confirmation(self):
        # The approver record below a confirmation is believed for its
        # author field, and alcove-bot writes those comments, so that field
        # alone proves nothing (staff review of PR 224): the gate verifies
        # the approver record's link too, and holds the goal when it fails.
        with unittest.mock.patch.dict(os.environ, self.src.env()):
            gate, issue, comments, ev_a, ev_c = self._gate_with_confirmation(False)
            self.assertIsNone(gate.approved(issue, comments, {}))
            # With the approver's event verifying, the same confirmation
            # carries: the fixtures, not the rule, are what failed above.
            gate2, issue2, comments2, ev_a2, ev_c2 = self._gate_with_confirmation(True)
            rec = gate2.approved(issue2, comments2, {})
            self.assertIsNotNone(rec)
            self.assertEqual(rec.group("author"), ev_c2["pubkey"][:8])


class ReachSelftestRowTest(unittest.TestCase):
    # The alcove row's failure line must carry the exit code and say plainly
    # when the CLI produced nothing. On 2026-12-27 the CLI hung on a dead
    # router address and the row's outer timeout killed it before its own
    # error printed, so the table read "alcove list failed: " with nothing
    # after it (Brian's Claude, bench 115eee39). Without the exit code in the
    # row an empty failure never says anything again.
    def test_alcove_row_failure_prints_exit_code_and_empty_output(self):
        sec = tempfile.mkdtemp(prefix="selftest-sec-")
        self.addCleanup(shutil.rmtree, sec, ignore_errors=True)
        for name in ("ALCOVE_URL", "ALCOVE_USER", "ALCOVE_TOKEN"):
            with open(os.path.join(sec, name), "w") as f:
                f.write("x\n")

        stubs = tempfile.mkdtemp(prefix="selftest-path-")
        self.addCleanup(shutil.rmtree, stubs, ignore_errors=True)

        def stub(name, body):
            path = os.path.join(stubs, name)
            with open(path, "w") as f:
                f.write(body)
            os.chmod(path, 0o755)

        # A CLI that hangs, prints nothing, and ends as timeout(1) leaves a
        # killed child: exit 124 with no output. That is the shape of the
        # live incident, reached here in ~1 s instead of 45 so the test stays
        # fast; the row only sees the exit code and the streams, which this
        # reproduces exactly.
        stub("alcove", "#!/bin/sh\nsleep 1\nexit 124\n")
        # http_code runs curl for the reach column; any 200 answer will do.
        stub("curl", "#!/bin/sh\nprintf '200\\n'\n")

        scrubbed = {k: v for k, v in list(os.environ.items())
                    if k not in ("GH_TOKEN", "GITLAB_TOKEN")}
        scrubbed.update(PATH=stubs + ":" + ALCOVE_BIN + ":" + scrubbed["PATH"],
                        BROKER_MODE="1", AGENT_SECRET_DIR=sec)

        p = subprocess.run(
            [os.path.join(ALCOVE_BIN, "reach-selftest")],
            capture_output=True, text=True, env=scrubbed, input="", timeout=120)
        self.assertEqual(p.returncode, 0,
                         "the table must be produced even with a failed row")
        self.assertRegex(
            p.stdout, r"alcove list failed \(exit 124\): no output at all",
            "a killed hang must print its exit code and say there was no "
            "output at all")


if __name__ == "__main__":
    unittest.main()
