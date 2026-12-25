# Tests for the secret-broker machinery: broker-server (exec + spawn), and
# broker-client (one-shot + stdio relay). They run in CI on a plain checkout
# (python3 -m unittest discover), so they start a real server in a thread on an
# ephemeral port and drive it over the loopback interface exactly the way the
# session container's stubs do, with a trivial allowlisted tool (printf/echo and
# cat) standing in for the credential wrappers.
import base64
import importlib.machinery
import importlib.util
import json
import os
import subprocess
import sys
import threading
import time
import unittest
import urllib.request

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def load(name):
    """The executable files carry no .py extension, so import them by path."""
    path = os.path.join(BASE, name)
    spec = importlib.util.spec_from_file_location(name, path,
                                                  loader=importlib.machinery.SourceFileLoader(name, path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


server_mod = load("broker-server")
client_mod = load("broker-client")


class ServerThread(threading.Thread):
    """A real broker-server on an ephemeral port, with a test allowlist."""

    def __init__(self, tools=("cat",)):
        super().__init__(daemon=True)
        self.httpd = server_mod.ThreadingHTTPServer(("127.0.0.1", 0), server_mod.Handler)
        self.port = self.httpd.server_address[1]
        server_mod.TOOLS.clear()
        server_mod.TOOLS.extend(tools)
        server_mod.SPAWN_TOOLS.clear()
        server_mod.SPAWN_TOOLS.extend(tools)

    def run(self):
        self.httpd.serve_forever()

    def stop(self):
        self.httpd.shutdown()


class ExecTest(unittest.TestCase):
    def setUp(self):
        self.server = ServerThread()
        self.server.start()
        client_mod.PORT = self.server.port

    def tearDown(self):
        self.server.stop()

    def call(self, tool, argv, stdin=b""):
        body = json.dumps({"tool": tool, "argv": argv,
                           "stdin": base64.b64encode(stdin).decode()}).encode()
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.server.port}/exec", data=body,
            headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req) as resp:
            return json.loads(resp.read())

    def test_exec_roundtrip(self):
        r = self.call("cat", ["-"], b"hello credential-free world\n")
        self.assertEqual(r["exit"], 0)
        self.assertEqual(base64.b64decode(r["stdout"]), b"hello credential-free world\n")

    def test_exec_replays_exit_code_and_stderr(self):
        r = self.call("cat", ["/nonexistent/secret"])
        self.assertNotEqual(r["exit"], 0)
        self.assertIn(b"No such file", base64.b64decode(r["stderr"]))

    def test_tool_not_allowlisted(self):
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self.call("sh", ["-c", "cat /run/secrets/agent/nsec"])
        self.assertEqual(ctx.exception.code, 403)

    def test_path_in_tool_rejected(self):
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self.call("/usr/local/bin/github-api", [])
        self.assertEqual(ctx.exception.code, 403)

    def test_argv_must_be_strings(self):
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self.call("cat", ["-n", 42])
        self.assertEqual(ctx.exception.code, 400)

    def test_argv_too_long_rejected(self):
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self.call("cat", ["-n"] * 300)
        self.assertEqual(ctx.exception.code, 413)

    def test_exec_runs_in_empty_broker_private_dir(self):
        # gh, glab and git resolve a repo and its .git/config from the
        # working directory (staff review of PR 100, second round): every
        # exec must start in the server's empty 0700 work dir, not the
        # directory the server itself was started in, so a .git/config
        # planted there (if one ever could be) changes nothing.
        self.server.stop()
        self.server = ServerThread(tools=("pwd",))
        self.server.start()
        client_mod.PORT = self.server.port
        r = self.call("pwd", [])
        self.assertEqual(r["exit"], 0)
        d = base64.b64decode(r["stdout"]).decode().strip()
        self.assertNotEqual(d, os.getcwd(), "tools must not run in the server's own cwd")
        self.assertNotEqual(d, os.environ.get("HOME", ""), "tools must not run in HOME")
        self.assertEqual(os.listdir(d), [], "the tool work dir must be empty")
        self.assertEqual(os.stat(d).st_mode & 0o777, 0o700, "only the broker UID can enter the work dir")

    def test_client_env_not_inherited(self):
        # The wrapper runs with the server's environment, never the caller's:
        # this request "exports" nothing (there is no env field at all), and a
        # stray env key in the body is ignored rather than honored.
        body = json.dumps({"tool": "cat", "argv": ["-"], "stdin": "",
                           "env": {"EVIL": "1"}}).encode()
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.server.port}/exec", data=body,
            headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req) as resp:
            r = json.loads(resp.read())
        self.assertEqual(r["exit"], 0)

    def test_client_oneshot_roundtrip(self):
        # broker-client replays exit code and both streams, the way the session
        # stubs will use it.
        proc = subprocess.run(
            [sys.executable, os.path.join(BASE, "broker-client"), "cat", "-"],
            input=b"in through the stub\n", capture_output=True,
            env=dict(os.environ, BROKER_PORT=str(self.server.port)))
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout, b"in through the stub\n")

    def client_proc(self, stdin_timeout=None):
        env = dict(os.environ, BROKER_PORT=str(self.server.port))
        if stdin_timeout is not None:
            env["BROKER_STDIN_TIMEOUT"] = str(stdin_timeout)
        return subprocess.Popen(
            [sys.executable, os.path.join(BASE, "broker-client"), "cat", "-"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env=env)

    def test_client_stdin_open_and_silent_errors(self):
        # A wrapper started in the background with stdin still open used to
        # hang forever on read(); it must error instead (staff 82a5e4ce), and
        # never proceed with an empty body. Short timeout so the test is fast.
        # No communicate(): it closes the child's stdin even with no input,
        # which is exactly the hang this test must not let happen.
        proc = self.client_proc(stdin_timeout=1)
        try:
            proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
            self.fail("broker-client hung on an open, silent stdin")
        err = proc.stderr.read()
        self.assertEqual(proc.returncode, 2)
        self.assertIn(b"stdin is still open, add </dev/null", err)

    def test_client_stdin_slow_but_with_data(self):
        # Data arriving within the window is read to the end and forwarded,
        # exactly as before the fix.
        proc = self.client_proc()
        def feed():
            time.sleep(0.5)
            proc.stdin.write(b"late but real\n")
            proc.stdin.close()
        t = threading.Thread(target=feed)
        t.start()
        try:
            out = proc.stdout.read()
            err = proc.stderr.read()
            proc.wait(timeout=30)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
            self.fail("broker-client never returned after stdin closed")
        finally:
            t.join()
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(out, b"late but real\n")

    def test_client_stdin_closed_pipe(self):
        # An immediately closed pipe is EOF, not a hang: the call proceeds
        # with empty stdin as before.
        proc = self.client_proc()
        proc.stdin.close()
        try:
            out = proc.stdout.read()
            err = proc.stderr.read()
            proc.wait(timeout=30)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
            self.fail("broker-client hung on a closed stdin pipe")
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(out, b"")


class SpawnTest(unittest.TestCase):
    def setUp(self):
        self.server = ServerThread(tools=("cat",))
        self.server.start()
        client_mod.PORT = self.server.port

    def tearDown(self):
        self.server.stop()

    def test_stdio_relay_roundtrip(self):
        # cat as the spawned "MCP server": two exchanges, then EOF, exactly the
        # lifecycle jira-mcp's stub gives it.
        body = json.dumps({"tool": "cat"}).encode()
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.server.port}/spawn", data=body,
            headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req) as resp:
            port = json.loads(resp.read())["port"]

        import socket
        conn = socket.create_connection(("127.0.0.1", port))

        def send(ch, payload):
            conn.sendall(bytes([ch]) + len(payload).to_bytes(4, "big") + payload)

        def recv_exact(n):
            buf = b""
            while len(buf) < n:
                chunk = conn.recv(n - len(buf))
                self.assertTrue(chunk)
                buf += chunk
            return buf

        send(0, b"ping\n")
        header = recv_exact(5)
        self.assertEqual((header[0], int.from_bytes(header[1:], "big")), (1, 5))
        self.assertEqual(recv_exact(5), b"ping\n")
        send(0, b"")  # stdin EOF: cat exits
        # The exit frame (channel 3) follows the stdout EOF frame.
        frames = []
        while True:
            h = recv_exact(5)
            ch, ln = h[0], int.from_bytes(h[1:], "big")
            payload = recv_exact(ln) if ln else b""
            frames.append((ch, payload))
            if ch == 3:
                break
        self.assertIn((1, b""), frames)
        self.assertIn((3, (0).to_bytes(4, "big")), frames)
        conn.close()

    def test_spawn_runs_in_the_same_empty_work_dir(self):
        # The same cwd rule for spawned stdio tools (jira-mcp and friends):
        # the process starts in the server's empty work dir, not the
        # server's own cwd (staff review of PR 100, second round).
        self.server.stop()
        self.server = ServerThread(tools=("pwd",))
        self.server.start()
        client_mod.PORT = self.server.port
        body = json.dumps({"tool": "pwd"}).encode()
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.server.port}/spawn", data=body,
            headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req) as resp:
            port = json.loads(resp.read())["port"]

        import socket
        conn = socket.create_connection(("127.0.0.1", port))

        def recv_exact(n):
            buf = b""
            while len(buf) < n:
                chunk = conn.recv(n - len(buf))
                self.assertTrue(chunk)
                buf += chunk
            return buf

        # stdin EOF first: pwd never reads stdin, and the relay sends its
        # exit frame only after it. The frame order between the pwd line
        # and the stream EOFs is the relay threads' scheduling, not a
        # contract, so collect frames until the exit frame and check the
        # pwd line wherever it arrives.
        conn.sendall(bytes([0]) + (0).to_bytes(4, "big"))
        frames = []
        d = None
        while True:
            h = recv_exact(5)
            ch, ln = h[0], int.from_bytes(h[1:], "big")
            payload = recv_exact(ln) if ln else b""
            frames.append((ch, payload))
            if ch == 1 and ln and d is None:
                d = payload.decode().strip()
            if ch == 3:
                break
        self.assertIsNotNone(d, "pwd's stdout line must arrive before the exit frame")
        self.assertNotEqual(d, os.getcwd(), "spawned tools must not run in the server's own cwd")
        self.assertEqual(os.listdir(d), [], "the spawn work dir must be empty")
        self.assertIn((1, b""), frames, "pwd's stdout EOF frame must arrive")
        self.assertEqual(frames[-1][0], 3, "the exit frame is last")
        conn.close()

    def test_spawn_not_allowlisted(self):
        body = json.dumps({"tool": "sh"}).encode()
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.server.port}/spawn", data=body,
            headers={"Content-Type": "application/json"})
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(req)
        self.assertEqual(ctx.exception.code, 403)


if __name__ == "__main__":
    unittest.main()
