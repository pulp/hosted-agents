"""buzz: the posting wrapper's self test (staff ccc4ce14, 2026-12-28).

Message text must come from stdin or a file, never as a command-line
argument a shell could expand before the CLI runs. The refused cases must
fail with the right form in the error; the passing cases must exec the
real binary with the argv untouched.
"""
import importlib.machinery
import importlib.util
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))

# The shim is a script without .py; SourceFileLoader reads it anyway.
_loader = importlib.machinery.SourceFileLoader(
    "buzz_shim", os.path.join(HERE, "..", "buzz"))
_spec = importlib.util.spec_from_loader("buzz_shim", _loader)
shim = importlib.util.module_from_spec(_spec)
_loader.exec_module(shim)


class Refused(unittest.TestCase):
    """Every shape of inline text the shim must refuse, in every
    subcommand that takes free text."""

    def assert_refused(self, argv):
        hit = shim.offending(argv)
        self.assertIsNotNone(hit, f"must refuse: {argv}")
        flag, right = hit
        # The error names the flag and shows the stdin form.
        self.assertIn(flag.split("=")[0], ("--content", "--diff", "--system-prompt"))
        self.assertIn("-", right)

    def test_send_content_inline(self):
        self.assert_refused(["messages", "send", "--channel", "x", "--content", "hi"])

    def test_send_content_attached(self):
        self.assert_refused(["messages", "send", "--channel", "x", "--content=hi"])

    def test_send_content_backticks(self):
        # The 2026-12-28 incident: `...` in double quotes runs as a
        # command. The shim cannot see the shell's expansion, but the
        # argument form itself is what it refuses.
        self.assert_refused(["messages", "send", "--channel", "x",
                             "--content", "ls `pwd`"])

    def test_edit_content_inline(self):
        self.assert_refused(["messages", "edit", "--event", "e", "--content", "hi"])

    def test_send_diff_inline(self):
        self.assert_refused(["messages", "send-diff", "--channel", "x",
                             "--diff", "diff --git"])

    def test_draft_create_prompt_inline(self):
        self.assert_refused(["agents", "draft-create", "--channel", "x",
                             "--display-name", "n", "--system-prompt", "be helpful"])

    def test_draft_update_prompt_attached(self):
        self.assert_refused(["agents", "draft-update", "--system-prompt=be helpful"])

    def test_global_format_flag_first(self):
        # --format compact sits before the subcommand; the scan is
        # positional so it must not hide the content flag.
        self.assert_refused(["--format", "compact", "messages", "send",
                             "--channel", "x", "--content", "hi"])


class Allowed(unittest.TestCase):
    """The stdin marker and every read-only shape pass the screen."""

    def assert_passes(self, argv):
        self.assertIsNone(shim.offending(argv))

    def test_send_stdin(self):
        self.assert_passes(["messages", "send", "--channel", "x", "--content", "-"])

    def test_send_content_attached_stdin(self):
        self.assert_passes(["messages", "send", "--channel", "x", "--content=-"])

    def test_reads_pass(self):
        for argv in (["messages", "get", "--channel", "x", "--since", "1"],
                     ["messages", "thread", "--channel", "x", "--event", "e"],
                     ["--help"], ["channels", "list"]):
            self.assert_passes(argv)

    def test_send_no_content_flag(self):
        # A missing --content is the real CLI's own error, not the shim's.
        self.assert_passes(["messages", "send", "--channel", "x"])

    def test_flag_at_end(self):
        # --content with no value: left for the real CLI to error on.
        self.assert_passes(["messages", "send", "--channel", "x", "--content"])


class Exec(unittest.TestCase):
    """End to end through the script: a refusal exits 2 with the error;
    everything else execs the binary named by BUZZ_REAL_BIN."""

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.real = os.path.join(self.dir.name, "real")
        with open(self.real, "w") as f:
            f.write("#!/bin/sh\necho real-buzz \"$@\"\n")
        os.chmod(self.real, 0o755)
        self.env = dict(os.environ, BUZZ_REAL_BIN=self.real)
        self.shim = os.path.join(self.dir.name, "buzz")
        with open(self.shim, "w") as f:
            f.write(open(os.path.join(HERE, "..", "buzz")).read())
        os.chmod(self.shim, 0o755)

    def tearDown(self):
        self.dir.cleanup()

    def run_shim(self, *argv, stdin=""):
        return subprocess.run([sys.executable, self.shim, *argv],
                              capture_output=True, text=True, input=stdin,
                              env=self.env)

    def test_refusal_exit_and_message(self):
        p = self.run_shim("messages", "send", "--channel", "x", "--content", "hi")
        self.assertEqual(p.returncode, 2)
        self.assertIn("refuses its text as a command-line argument", p.stderr)
        self.assertIn("--content -", p.stderr)

    def test_passthrough_execs_real_binary(self):
        p = self.run_shim("messages", "get", "--channel", "x")
        self.assertEqual(p.returncode, 0)
        self.assertEqual(p.stdout.strip(), "real-buzz messages get --channel x")

    def test_stdin_form_execs_real_binary(self):
        p = self.run_shim("messages", "send", "--channel", "x", "--content", "-",
                          stdin="hello")
        self.assertEqual(p.returncode, 0)
        self.assertEqual(p.stdout.strip(), "real-buzz messages send --channel x --content -")

    def test_stdin_form_forwards_stdin_to_real_binary(self):
        # The empty check reads stdin before the exec, so the text must
        # reach the real binary intact.
        dir_ = tempfile.TemporaryDirectory()
        try:
            real = os.path.join(dir_.name, "real")
            with open(real, "w") as f:
                f.write("#!/bin/sh\ncat\n")
            os.chmod(real, 0o755)
            env = dict(os.environ, BUZZ_REAL_BIN=real)
            p = subprocess.run(
                [sys.executable, self.shim, "messages", "send",
                 "--channel", "x", "--content", "-"],
                capture_output=True, text=True, input="hello\nworld", env=env)
            self.assertEqual(p.returncode, 0)
            self.assertEqual(p.stdout, "hello\nworld")
        finally:
            dir_.cleanup()

    def test_empty_stdin_refused(self):
        # The 2026-12-28 staff posts: a stdin marker with nothing behind
        # it must fail loudly, not post a blank message.
        p = self.run_shim("messages", "send", "--channel", "x", "--content", "-",
                          stdin="")
        self.assertEqual(p.returncode, 2)
        self.assertIn("empty or whitespace-only", p.stderr)

    def test_whitespace_stdin_refused(self):
        p = self.run_shim("messages", "send", "--channel", "x", "--content", "-",
                          stdin="  \n\t\n")
        self.assertEqual(p.returncode, 2)
        self.assertIn("empty or whitespace-only", p.stderr)

    def test_empty_stdin_attached_marker_refused(self):
        p = self.run_shim("messages", "send", "--channel", "x", "--content=-",
                          stdin="")
        self.assertEqual(p.returncode, 2)
        self.assertIn("empty or whitespace-only", p.stderr)

    def test_empty_stdin_no_marker_passes_through(self):
        # Reads never touch stdin: an empty stdin on a get is the real
        # binary's business, not a lost message.
        p = self.run_shim("messages", "get", "--channel", "x", stdin="")
        self.assertEqual(p.returncode, 0)
        self.assertEqual(p.stdout.strip(), "real-buzz messages get --channel x")

    def test_empty_stdin_send_without_content_flag(self):
        # --content with no value at all was left for the real CLI; the
        # empty check must not pre-empt its own error shape.
        p = self.run_shim("messages", "send", "--channel", "x", "--content",
                          stdin="")
        self.assertEqual(p.returncode, 0)
        self.assertEqual(p.stdout.strip(),
                         "real-buzz messages send --channel x --content")


if __name__ == "__main__":
    unittest.main()
