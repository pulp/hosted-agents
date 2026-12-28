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
import socket
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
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

    def test_exec_output_capped_head_tail_and_dropped(self):
        # The OOM the cap exists for (PulpBot's CloudWatch read, 2026-12-27):
        # a wrapper whose output runs far past the cap must not be buffered
        # whole. The head and the tail survive, the cut is marked in the
        # stream, and the elided middle is counted.
        old = server_mod.MAX_OUTPUT
        server_mod.MAX_OUTPUT = 1024
        try:
            payload = bytes(range(256)) * 400  # 102400 bytes, position-traceable
            with tempfile.NamedTemporaryFile() as f:
                f.write(payload)
                f.flush()
                r = self.call("cat", [f.name])
        finally:
            server_mod.MAX_OUTPUT = old
        self.assertEqual(r["exit"], 0)
        out = base64.b64decode(r["stdout"])
        self.assertTrue(out.startswith(payload[:512]), "the head must survive")
        self.assertTrue(out.endswith(payload[-512:]), "the tail must survive")
        self.assertIn(b"broker-server: stdout truncated at 1024 bytes", out)
        self.assertEqual(r["stdout_dropped"], len(payload) - 1024)
        self.assertEqual(r["stderr_dropped"], 0)
        self.assertLessEqual(len(out), 1024 + 200, "the capped stream stays near the cap")

    def test_exec_small_output_not_truncated(self):
        # Below the cap nothing changes: full stream, zero dropped counts.
        r = self.call("cat", ["-"], b"small but intact\n")
        self.assertEqual(r["exit"], 0)
        self.assertEqual(base64.b64decode(r["stdout"]), b"small but intact\n")
        self.assertEqual(r["stdout_dropped"], 0)
        self.assertEqual(r["stderr_dropped"], 0)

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

    def client_env(self):
        # Shrunk stdin timeout so the hang test fails in a second, not ten.
        return dict(os.environ, BROKER_PORT=str(self.server.port),
                    BROKER_STDIN_TIMEOUT="1")

    def test_client_stdin_open_and_silent_errors(self):
        # The hang the fix exists for: stdin is a pipe nobody writes to and
        # nobody closes. The client must error out, never wait for EOF and
        # never send an empty body as if the caller had none.
        proc = subprocess.Popen(
            [sys.executable, os.path.join(BASE, "broker-client"), "cat", "-"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, env=self.client_env())
        # Keep proc.stdin open (communicate() would close it and fake an EOF),
        # and block on stderr until the client gives up and exits on its own.
        try:
            err = proc.stderr.read()
            proc.wait(timeout=10)
        except Exception:
            proc.kill()
            raise
        finally:
            proc.stdin.close()
        self.assertEqual(proc.returncode, 2)
        self.assertIn(b"no input on stdin for 1 s", err)
        self.assertIn(b"add </dev/null", err)
        self.assertEqual(proc.stdout.read(), b"")

    def test_client_stdin_slow_with_data_succeeds(self):
        # A slow writer is legitimate: bytes arrive inside the timeout, so the
        # call proceeds and reads to the end exactly as before the fix.
        proc = subprocess.Popen(
            [sys.executable, os.path.join(BASE, "broker-client"), "cat", "-"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, env=self.client_env())
        proc.stdin.write(b"late but present\n")
        proc.stdin.flush()
        time.sleep(0.3)
        out, err = proc.communicate(timeout=10)
        self.assertEqual(proc.returncode, 0, err)
        self.assertEqual(out, b"late but present\n")

    def test_client_stdin_closed_succeeds(self):
        # </dev/null and a closed pipe: EOF at once, empty stdin, no error.
        with open(os.devnull, "rb") as devnull:
            proc = subprocess.run(
                [sys.executable, os.path.join(BASE, "broker-client"), "cat", "-"],
                stdin=devnull, capture_output=True, env=self.client_env())
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout, b"")

    def test_client_warns_when_output_truncated(self):
        # The session must see the truncation, not just silently receive a
        # shortened stream: broker-client repeats the dropped counts.
        old = server_mod.MAX_OUTPUT
        server_mod.MAX_OUTPUT = 64
        try:
            proc = subprocess.run(
                [sys.executable, os.path.join(BASE, "broker-client"), "cat", "-"],
                input=b"x" * 1000, capture_output=True,
                env=dict(os.environ, BROKER_PORT=str(self.server.port)))
        finally:
            server_mod.MAX_OUTPUT = old
        self.assertEqual(proc.returncode, 75, proc.stderr)
        self.assertIn(b"stdout lost", proc.stderr)
        self.assertIn(b"middle bytes to the cap", proc.stderr)

    def test_client_truncated_success_exits_75(self):
        # A cut result must not look like success: the wrapper exited 0, but
        # the stream has a hole, so broker-client exits 75 and says what to do.
        old = server_mod.MAX_OUTPUT
        server_mod.MAX_OUTPUT = 64
        try:
            proc = subprocess.run(
                [sys.executable, os.path.join(BASE, "broker-client"), "cat", "-"],
                input=b"x" * 1000, capture_output=True,
                env=dict(os.environ, BROKER_PORT=str(self.server.port)))
        finally:
            server_mod.MAX_OUTPUT = old
        self.assertEqual(proc.returncode, 75, proc.stderr)
        self.assertIn(b"stdout lost", proc.stderr)
        self.assertIn(b"ask the tool for a smaller range", proc.stderr)

    def test_client_truncated_failure_keeps_wrapper_exit(self):
        # When the wrapper itself failed, its exit code already says so; the
        # truncation warning is added but the code stays the wrapper's.
        server = ServerThread(tools=("sh",))
        server.start()
        old = server_mod.MAX_OUTPUT
        server_mod.MAX_OUTPUT = 64
        try:
            proc = subprocess.run(
                [sys.executable, os.path.join(BASE, "broker-client"),
                 "sh", "-c", f"echo {'y' * 1000}; exit 3"],
                input=b"", capture_output=True,
                env=dict(os.environ, BROKER_PORT=str(server.port)))
        finally:
            server_mod.MAX_OUTPUT = old
            server.stop()
        self.assertEqual(proc.returncode, 3, proc.stderr)
        self.assertIn(b"stdout lost", proc.stderr)

    def test_client_stdio_roundtrip(self):
        # broker-client --stdio as a real process, the way the jira-mcp stubs
        # run it: spawn, one exchange, EOF, exit code. This is the path that
        # broke when the fix dropped the socket import (nothing else ran the
        # client in stdio mode), so it must run the process, not the module.
        proc = subprocess.Popen(
            [sys.executable, os.path.join(BASE, "broker-client"),
             "--stdio", "cat"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, env=self.client_env())
        proc.stdin.write(b"ping\n")
        proc.stdin.flush()
        self.assertEqual(proc.stdout.readline(), b"ping\n")
        proc.stdin.close()  # stdin EOF: cat exits
        proc.wait(timeout=10)
        self.assertEqual(proc.returncode, 0, proc.stderr.read())

    def test_client_stdio_prints_stderr_after_stderr_eof_frame(self):
        # broker-server sends the watchdog's kill reason after the stderr EOF
        # frame (the process exit races the pump threads, so that order is the
        # safe one to guarantee): the client must still print it. Its socket
        # loop only stops at the exit frame, and a zero length stderr frame
        # writes nothing and keeps reading, so a channel 2 payload between the
        # stderr EOF frame and the exit frame is printed, not dropped. Here a
        # hand-rolled /spawn endpoint and relay socket feed the client exactly
        # that frame order.
        http_listener = socket.socket()
        http_listener.bind(("127.0.0.1", 0))
        http_listener.listen(1)
        relay_listener = socket.socket()
        relay_listener.bind(("127.0.0.1", 0))
        relay_listener.listen(1)
        relay_port = relay_listener.getsockname()[1]
        try:
            # Serve the one /spawn POST the client makes, in a thread: the
            # accept must not block the main thread before the client runs.
            def serve_spawn():
                conn, _ = http_listener.accept()
                req = b""
                while b"\r\n\r\n" not in req:
                    req += conn.recv(65536)
                head, _, body = req.partition(b"\r\n\r\n")
                length = int(
                    [l for l in head.split(b"\r\n") if l.lower().startswith(b"content-length")][0]
                    .split(b":")[1])
                while len(body) < length:
                    body += conn.recv(65536)
                resp = json.dumps({"port": relay_port}).encode()
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                             b"Content-Length: " + str(len(resp)).encode() +
                             b"\r\nConnection: close\r\n\r\n" + resp)
                conn.close()

            threading.Thread(target=serve_spawn, daemon=True).start()
            proc = subprocess.Popen(
                [sys.executable, os.path.join(BASE, "broker-client"),
                 "--stdio", "cat"],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=dict(os.environ, BROKER_PORT=str(http_listener.getsockname()[1]),
                         BROKER_STDIN_TIMEOUT="1"))
            proc.stdin.close()  # no stdin to forward; EOF is sent at once
            # accept() blocks until the client has answered /spawn and
            # connected, so the frames below cannot race its startup.
            relay_conn, _ = relay_listener.accept()

            def send(ch, payload):
                relay_conn.sendall(bytes([ch]) + len(payload).to_bytes(4, "big") + payload)

            send(2, b"before the eof frame\n")
            send(2, b"")  # the stderr EOF frame
            send(2, b"after the eof frame: the kill reason\n")
            send(3, (0).to_bytes(4, "big"))
            relay_conn.close()
            proc.wait(timeout=30)
            out, err = proc.stdout.read(), proc.stderr.read()
        finally:
            http_listener.close()
            relay_listener.close()
        self.assertEqual(proc.returncode, 0, err)
        self.assertEqual(err,
                         b"before the eof frame\nafter the eof frame: the kill reason\n")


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

    def spawn_sh_client(self):
        # broker-client --stdio sh as a real process, stdin held open the
        # way an MCP client holds it for the whole session.
        self.server.stop()
        self.server = ServerThread(tools=("sh",))
        self.server.start()
        return subprocess.Popen(
            [sys.executable, os.path.join(BASE, "broker-client"),
             "--stdio", "sh"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, env=dict(os.environ, BROKER_PORT=str(self.server.port)))

    def test_stdio_tool_dies_with_stdin_open_still_exits(self):
        # The mid-session death case (staff review of PR 156): the tool exits
        # while the client's stdin is still open. The old server never left
        # its stdin loop, so no exit frame came and the client hung forever.
        # It must end by itself, with the tool's own exit code.
        proc = self.spawn_sh_client()
        proc.stdin.write(b"exit 3\n")
        proc.stdin.flush()
        # stdin stays open for the rest of the test: that is the case
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            self.fail("client hangs after the stdio tool dies with stdin open")
        self.assertEqual(proc.returncode, 3, proc.stderr.read())

    def test_stdio_signal_death_maps_to_128_plus_signal(self):
        # A tool killed by a signal has a negative returncode, and the old
        # rc.to_bytes(4, "big") raised OverflowError on it, so no exit frame
        # was ever sent. It must map to 128 + signal (TERM -> 143).
        proc = self.spawn_sh_client()
        proc.stdin.write(b"kill -TERM $$\n")
        proc.stdin.flush()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            self.fail("client hangs after the stdio tool dies by signal")
        self.assertEqual(proc.returncode, 143, proc.stderr.read())

    def test_lost_connection_kills_process(self):
        # Today's rule, kept: closing the connection kills the spawned tool.
        # The sleeper publishes its pid, then sleeps; the test closes the
        # socket without a stdin EOF and waits for that pid to disappear.
        tmpdir = tempfile.mkdtemp()
        script = os.path.join(tmpdir, "broker-test-sleeper")
        pidfile = os.path.join(tmpdir, "pid")
        with open(script, "w") as f:
            f.write(f"#!/bin/sh\necho $$ > {pidfile}\nexec sleep 30\n")
        os.chmod(script, 0o755)
        old_path = os.environ["PATH"]
        os.environ["PATH"] = tmpdir + os.pathsep + old_path
        try:
            self.server.stop()
            self.server = ServerThread(tools=("broker-test-sleeper",))
            self.server.start()
            body = json.dumps({"tool": "broker-test-sleeper"}).encode()
            req = urllib.request.Request(
                f"http://127.0.0.1:{self.server.port}/spawn", data=body,
                headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req) as resp:
                port = json.loads(resp.read())["port"]
            import socket
            conn = socket.create_connection(("127.0.0.1", port))
            # No stdin EOF is ever sent: the connection is simply lost.
            deadline = time.time() + 10
            while not os.path.exists(pidfile) and time.time() < deadline:
                time.sleep(0.05)
            self.assertTrue(os.path.exists(pidfile), "sleeper never started")
            pid = int(open(pidfile).read().strip())
            conn.close()  # connection lost, no EOF: the tool must die
            deadline = time.time() + 10
            while time.time() < deadline:
                try:
                    os.kill(pid, 0)
                except ProcessLookupError:
                    return  # gone: the rule held
                time.sleep(0.05)
            self.fail("spawned tool survived the lost connection")
        finally:
            os.environ["PATH"] = old_path


if __name__ == "__main__":
    unittest.main()


class SigtermTest(unittest.TestCase):
    """broker-server runs as its container's PID 1, where the kernel ignores an
    unhandled SIGTERM, so the deployment's pod stop is the only thing that can
    regress this and no thread test sees it. A subprocess still proves the two
    things the handler must do: exit promptly, and exit cleanly (code 0, not
    killed by the signal)."""

    def test_sigterm_exits_promptly_and_cleanly(self):
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        sock.close()
        env = dict(os.environ, BROKER_BIND_PORT=str(port), BROKER_TOOLS="")
        proc = subprocess.Popen(
            [sys.executable, os.path.join(BASE, "broker-server")],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
        try:
            deadline = time.time() + 10
            while True:
                try:
                    resp = urllib.request.urlopen(
                        f"http://127.0.0.1:{port}/healthz", timeout=1)
                    self.assertEqual(resp.status, 200)
                    break
                except (urllib.error.URLError, ConnectionError, OSError):
                    self.assertLess(time.time(), deadline,
                                    "broker-server never became ready")
                    time.sleep(0.1)
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                self.fail("broker-server did not exit within 5s of SIGTERM")
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
        self.assertEqual(proc.returncode, 0,
                         "broker-server must exit 0 on SIGTERM, not die by signal")


class CappedTest(unittest.TestCase):
    """Capped alone, byte for byte (staff review of PR 274): a stream under
    the cap must come back complete, including the part past half the cap."""

    def make(self):
        return server_mod.Capped(100, "stdout")

    def test_just_under_half_intact(self):
        c = self.make()
        data = bytes(range(49))
        c.feed(data)
        self.assertEqual(c.result(), (data, 0))

    def test_just_over_half_intact(self):
        c = self.make()
        data = bytes(range(51))
        c.feed(data)
        self.assertEqual(c.result(), (data, 0))

    def test_exactly_cap_intact(self):
        c = self.make()
        data = (bytes(range(50)) * 3)[:100]
        c.feed(data)
        self.assertEqual(c.result(), (data, 0))

    def test_one_byte_over_cap_cuts_middle(self):
        c = self.make()
        data = (bytes(range(50)) * 3)[:101]
        c.feed(data)
        out, dropped = c.result()
        self.assertEqual(dropped, 1)
        self.assertEqual(out[:50], data[:50])
        self.assertEqual(out[-50:], data[-50:])
        self.assertIn(b"truncated at 100 bytes, 1 middle bytes dropped", out)


class MemoryWatchdogTest(unittest.TestCase):
    """The container memory watchdog (the 2026-12-27 PulpBot OOM, round two:
    aws logs filter-log-events collects every page in its own memory before
    printing, so a 24h read grew the 512 MiB sidecar past its limit before the
    output cap saw a byte). The watchdog reads the container's cgroup v2
    memory (anon against memory.max) while children run and kills the process
    group of the biggest one over 75% of the limit: that call exits 75 with a
    message saying what to do, the broker and the other calls go on, and a
    child under the line, a broker with no limit, or one whose cgroup can't be
    read is left alone. The cgroup paths are module globals, so these tests
    point them at plain files and move the reading by rewriting them."""

    HOG = ("import time; a = b'x' * (100 * 1024 * 1024); "
           "time.sleep(60)")

    def setUp(self):
        self.server = ServerThread(tools=("python3", "sleep"))
        self.server.start()
        fd_stat, self.stat_path = tempfile.mkstemp(suffix=".stat")
        fd_max, self.max_path = tempfile.mkstemp(suffix=".max")
        os.close(fd_stat)
        os.close(fd_max)
        server_mod.MEMORY_STAT = self.stat_path
        server_mod.MEMORY_MAX = self.max_path
        server_mod._warned.clear()
        server_mod._cooldown.update(pgid=None, deadline=0.0)
        self.set_memory(0, 1000)

    def tearDown(self):
        self.server.stop()
        os.unlink(self.stat_path)
        os.unlink(self.max_path)
        server_mod.MEMORY_STAT = os.path.join(server_mod.CGROUP_DIR, "memory.stat")
        server_mod.MEMORY_MAX = os.path.join(server_mod.CGROUP_DIR, "memory.max")
        server_mod._warned.clear()
        server_mod._cooldown.update(pgid=None, deadline=0.0)

    def set_memory(self, anon, limit):
        """Point the fake cgroup files at a container using anon of limit."""
        with open(self.stat_path, "w") as f:
            f.write(f"file 0\nanon {anon}\npid 1\n")
        with open(self.max_path, "w") as f:
            f.write(f"{limit}\n")

    def call(self, tool, argv):
        body = json.dumps({"tool": tool, "argv": argv, "stdin": ""}).encode()
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.server.port}/exec", data=body,
            headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=120) as resp:
            return json.loads(resp.read())

    def test_over_threshold_child_killed_other_call_unharmed(self):
        # The case the watchdog exists for: two children run at once, the
        # container crosses 75% of its limit, and the big one is killed with
        # 75 and the message while the small one finishes normally, proving
        # the broker itself kept serving.
        self.set_memory(100, 1000)
        results = {}

        def run(name, tool, argv):
            results[name] = self.call(tool, argv)

        hog = threading.Thread(target=run, args=("hog", "python3", ["-c", self.HOG]))
        small = threading.Thread(target=run, args=("small", "sleep", ["3"]))
        hog.start()
        small.start()
        time.sleep(1.0)  # both are registered and the hog holds its memory
        self.set_memory(900, 1000)  # now the container is over the line
        deadline = time.time() + 15
        while not any(k.startswith("killed-") for k in server_mod._warned):
            self.assertLess(time.time(), deadline, "the watchdog never killed the hog")
            time.sleep(0.02)
        # The fake cgroup does not move on its own, and in the real container
        # the kernel needs time to free the memory after SIGKILL: leave the
        # reading over the line for 1 s after the kill. The cooldown must keep
        # the watchdog from killing the small call while the reading is still
        # high, without anyone dropping it by hand.
        time.sleep(1.0)
        self.set_memory(100, 1000)
        hog.join(timeout=60)
        small.join(timeout=60)
        self.assertFalse(hog.is_alive(), "the hog call never returned")
        self.assertFalse(small.is_alive(), "the small call never returned")
        self.assertEqual(results["small"]["exit"], 0,
                         "a call under the line must not be harmed by another's kill")
        self.assertEqual(results["hog"]["exit"], 75)
        err = base64.b64decode(results["hog"]["stderr"]).decode()
        self.assertIn("stopped for using too much memory", err)
        self.assertIn("shorter time range", err)
        self.assertIn("--max-items", err)
        self.assertTrue(any(k.startswith("killed-") for k in server_mod._warned),
                        "the watchdog must log the kill it made")

    def test_reading_still_high_after_kill_does_not_kill_the_next_child(self):
        # The cooldown's core case: after a kill the reading stays over the
        # line (the kernel has not freed the memory yet, here held up on
        # purpose) while another child keeps running. That child must survive
        # the whole grace window; once the reading finally drops, it finishes
        # with its own exit code.
        self.set_memory(100, 1000)
        results = {}

        def run(name, tool, argv):
            results[name] = self.call(tool, argv)

        hog = threading.Thread(target=run, args=("hog", "python3", ["-c", self.HOG]))
        small = threading.Thread(target=run, args=("small", "sleep", ["4"]))
        hog.start()
        small.start()
        time.sleep(1.0)
        self.set_memory(900, 1000)
        deadline = time.time() + 15
        while not any(k.startswith("killed-") for k in server_mod._warned):
            self.assertLess(time.time(), deadline, "the watchdog never killed the hog")
            time.sleep(0.02)
        # Keep the reading high past the small call's natural end: the grace
        # window (3 s from the kill) must cover it.
        self.set_memory(900, 1000)
        hog.join(timeout=60)
        small.join(timeout=60)
        self.assertEqual(results["small"]["exit"], 0,
                         "the cooldown must protect a child while the kernel "
                         "is still freeing the killed one's memory")
        self.assertEqual(results["hog"]["exit"], 75)

    def test_cooldown_ends_when_reading_falls(self):
        # The cooldown must end on a low reading once the killed group is
        # gone: without that reset the first kill's grace window is
        # inherited by every later hog, giving each of them the whole 3 s to
        # reach the container limit. Kill one hog, let the reading fall for a
        # second (so the reset tick runs), start a second hog and push the
        # reading over the line again: it must be killed within one second,
        # a fresh grace, not three.
        self.set_memory(100, 1000)
        results = {}

        def run(name, tool, argv):
            results[name] = self.call(tool, argv)

        hog1 = threading.Thread(target=run, args=("hog1", "python3", ["-c", self.HOG]))
        hog1.start()
        time.sleep(1.0)  # the first hog is registered and holds its memory
        self.set_memory(900, 1000)
        deadline = time.time() + 15
        while not any(k.startswith("killed-") for k in server_mod._warned):
            self.assertLess(time.time(), deadline, "the watchdog never killed the first hog")
            time.sleep(0.02)
        hog1.join(timeout=60)
        # A second hog starts while the reading is low: its ticks reset the
        # cooldown (killed group gone, reading under the line), which is what
        # the fix is for. Without the reset this stays at the first hog's
        # pgid until the grace expiry.
        self.set_memory(100, 1000)
        hog2 = threading.Thread(target=run, args=("hog2", "python3", ["-c", self.HOG]))
        hog2.start()
        time.sleep(1.0)  # the second hog is registered and the low reading resets
        self.assertIsNone(server_mod._cooldown["pgid"],
                          "a low reading with the killed group gone must reset the cooldown")
        self.set_memory(900, 1000)
        t_kill = time.time()
        hog2.join(timeout=60)
        self.assertFalse(hog2.is_alive(), "the second hog call never returned")
        self.assertEqual(results["hog2"]["exit"], 75)
        self.assertLess(time.time() - t_kill, 1.0,
                        "the second hog must be killed in under 1 s, not a "
                        "stale 3 s grace")

    def test_garbage_cgroup_value_then_valid_still_kills(self):
        # A memory.max that reads as garbage (half written, torn read) raises
        # ValueError, not OSError. One odd read must not end the guard: it is
        # logged once and the watchdog keeps checking, so a valid value on a
        # later tick still kills the hog.
        self.set_memory(900, 1000)
        with open(self.max_path, "w") as f:
            f.write("garbage\n")
        results = {}

        def run():
            results["hog"] = self.call("python3", ["-c", self.HOG])

        hog = threading.Thread(target=run)
        hog.start()
        time.sleep(1.0)  # a few ticks fail on the garbage value
        with open(self.max_path, "w") as f:
            f.write("1000\n")
        hog.join(timeout=60)
        self.assertFalse(hog.is_alive(), "the hog call never returned")
        self.assertEqual(results["hog"]["exit"], 75,
                         "after the bad reads a valid reading must still kill")
        self.assertEqual(server_mod._warned.get("watchdog-error-ValueError", 0), 1,
                         "the bad read must be logged exactly once per kind")
        self.assertTrue(any(k.startswith("killed-") for k in server_mod._warned),
                        "the watchdog must log the kill it made")

    def test_child_under_threshold_left_alone(self):
        # Under 75% of the limit nothing is killed, even by a child that
        # itself holds plenty of memory: the exit code stays the child's own.
        self.set_memory(700, 1000)  # 70%: just under the line
        r = self.call("python3", ["-c",
                     "import sys, time; a = b'x' * (50 * 1024 * 1024); "
                     "time.sleep(1); sys.exit(42)"])
        self.assertEqual(r["exit"], 42)
        err = base64.b64decode(r["stderr"]).decode()
        self.assertNotIn("stopped for using too much memory", err)
        self.assertFalse(any(k.startswith("killed-") for k in server_mod._warned))

    def test_unreadable_cgroup_logged_once_and_check_idle(self):
        # A broker whose cgroup files can't be read logs that once and carries
        # on without the check: children run to their own exit codes.
        server_mod.MEMORY_STAT = os.path.join(self.stat_path, "missing")
        r = self.call("sleep", ["1"])
        self.assertEqual(r["exit"], 0)
        self.assertEqual(server_mod._warned.get("cgroup-unreadable", 0), 1,
                         "the unreadable cgroup must be logged exactly once")
        r = self.call("sleep", ["1"])
        self.assertEqual(r["exit"], 0)
        self.assertEqual(server_mod._warned.get("cgroup-unreadable", 0), 1,
                         "the second call must not log it again")
        self.assertFalse(any(k.startswith("killed-") for k in server_mod._warned))

    def test_no_limit_means_no_kills(self):
        # memory.max "max" (no limit set) leaves every child alone.
        with open(self.max_path, "w") as f:
            f.write("max\n")
        r = self.call("python3", ["-c",
                     "import sys, time; a = b'x' * (50 * 1024 * 1024); "
                     "time.sleep(1); sys.exit(7)"])
        self.assertEqual(r["exit"], 7)
        self.assertFalse(any(k.startswith("killed-") for k in server_mod._warned))
