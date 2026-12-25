"""Real HTTP peers, including an opt-in installed OpenCode consumer; no model."""

import http.client
import json
import os
import shutil
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from contextlib import ExitStack, contextmanager
from pathlib import Path
from types import MethodType, SimpleNamespace
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
if not hasattr(socketserver, "UnixStreamServer"):
    # Windows consumer check uses TCP only, not the production Unix boundary.
    with patch.object(socketserver, "UnixStreamServer", socketserver.TCPServer, create=True):
        import gaslux_opencode_model_proxy as proxy
else:
    import gaslux_opencode_model_proxy as proxy


CHUNK = (b'data: {"id":"fixture","choices":[{"index":0,"delta":{"content":"ok"},'
         b'"finish_reason":null}]}\n\n')
FINISH = b'data: {"id":"fixture","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}\n\n'
DONE = b"data: [DONE]\n\n"


class BodyDeadlineTests(unittest.TestCase):
    def peers(self, stack, mode, seconds=0.35):
        class Producer(socketserver.StreamRequestHandler):
            def handle(self):
                try:
                    self.rfile.readline()
                    length = 0
                    while (line := self.rfile.readline()) not in (b"\r\n", b""):
                        if line.lower().startswith(b"content-length:"):
                            length = int(line.split(b":", 1)[1])
                    self.rfile.read(length)
                    if mode in ("status", "header"):
                        self.wfile.write(b"HTTP/1.1 200 " if mode == "status"
                                         else b"HTTP/1.1 200 OK\r\nX-Fixture: ")
                        for _ in range(30):
                            self.wfile.write(b"a")
                            time.sleep(0.04)
                        self.wfile.write(b"\r\n\r\n")
                        return
                    self.wfile.write(
                        b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n"
                        b"Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
                    )
                    self.wfile.write(f"{len(CHUNK):x}\r\n".encode() + CHUNK + b"\r\n")
                    if mode == "complete":
                        payload = FINISH + DONE
                        self.wfile.write(
                            f"{len(payload):x}\r\n".encode() + payload + b"\r\n0\r\n\r\n"
                        )
                    else:
                        self.wfile.write(b"1;" if mode == "chunk" else b"0\r\nX-Fixture: ")
                        for _ in range(30):
                            self.wfile.write(b"a")
                            time.sleep(0.04)
                        self.wfile.write(b"\r\n")
                except OSError:
                    pass

        class Boundary(proxy.Handler):
            def do_POST(self):
                self.server.deadline = time.monotonic() + seconds
                try:
                    super().do_POST()
                finally:
                    self.server.handled.set()

        upstream = stack.enter_context(socketserver.TCPServer(("127.0.0.1", 0), Producer))
        server = stack.enter_context(socketserver.TCPServer(("127.0.0.1", 0), Boundary))
        server.handled = threading.Event()
        for name in (
            "calls",
            "forwarded",
            "completed",
            "denied",
            "retry_after",
            "checkpoint_cancelled",
        ):
            setattr(server, name, 0)
        for name in (
            "request_bytes",
            "request_components",
            "output_limits",
            "inference_seconds",
            "response_bytes",
            "token_usage",
            "finish_reasons",
            "upstream_http_errors",
        ):
            setattr(server, name, [])
        server.denial_categories = {}
        server.record_denial = MethodType(proxy.ModelServer.record_denial, server)
        server.deadline = time.monotonic() + seconds
        server.route = None
        server.compact_tools = False
        server.client_model = proxy.MODEL
        server.tools = frozenset()
        server.max_output = proxy.MAX_OUTPUT
        server.local_timeout = False
        server.checkpoint_gate = None
        server.component_metrics = False
        server.gemini_signatures = None
        real_connection = http.client.HTTPConnection
        stack.enter_context(
            patch.object(
                proxy.http.client,
                "HTTPConnection",
                side_effect=lambda host, port, timeout: real_connection(
                    "127.0.0.1", upstream.server_address[1], timeout=timeout
                ),
            )
        )

        def stop(peer, thread):
            peer.shutdown()
            thread.join(3)

        for peer in (upstream, server):
            thread = threading.Thread(target=peer.serve_forever, kwargs={"poll_interval": 0.02})
            thread.start()
            stack.callback(stop, peer, thread)
        return server, real_connection

    def test_trickled_headers_cannot_extend_deadline(self):
        for mode in ("status", "header"):
            with self.subTest(mode=mode), ExitStack() as stack:
                self.check_trickled_headers(stack, mode)

    def check_trickled_headers(self, stack, mode):
        server, connection = self.peers(stack, mode)
        client = connection(*server.server_address, timeout=3)
        stack.callback(client.close)
        began = time.monotonic()
        client.request(
            "POST", proxy.PATH,
            json.dumps({"model": proxy.MODEL,
                        "messages": [{"role": "user", "content": "fixture"}],
                        "stream": True}),
            {"Content-Type": "application/json"},
        )
        response = client.getresponse()
        self.assertEqual(response.status, 502)
        self.assertEqual(response.read(), b"")
        self.assertLess(time.monotonic() - began, 0.9)
        self.assertTrue(server.handled.wait(2))
        self.assertEqual(server.denial_categories, {"UPSTREAM_HEADERS_TIMEOUT": 1})
        self.assertEqual((server.forwarded, server.completed), (1, 0))
        self.assertEqual(server.token_usage, [None])

    def test_header_response_is_closed_if_deadline_expires_after_parsing(self):
        response = Mock()
        upstream = SimpleNamespace(sock=object(), getresponse=lambda: response)

        @contextmanager
        def expired_after_return(_sock, _deadline):
            yield
            raise TimeoutError("RESPONSE_DEADLINE")

        with (patch.object(proxy, "local_socket_deadline", expired_after_return),
              self.assertRaises(TimeoutError)):
            proxy.local_response_headers(upstream, time.monotonic() + 1)
        response.close.assert_called_once_with()

    def test_trickled_chunk_and_trailer_cannot_extend_body_deadline(self):
        for mode in ("chunk", "trailer"):
            with self.subTest(mode=mode), ExitStack() as stack:
                server, connection = self.peers(stack, mode)
                client = connection(*server.server_address, timeout=3)
                stack.callback(client.close)
                began = time.monotonic()
                client.request(
                    "POST",
                    proxy.PATH,
                    json.dumps(
                        {
                            "model": proxy.MODEL,
                            "messages": [{"role": "user", "content": "fixture"}],
                            "stream": True,
                        }
                    ),
                    {"Content-Type": "application/json"},
                )
                response = client.getresponse()
                self.assertEqual(response.status, 502)
                self.assertEqual(response.read(), b"")
                self.assertLess(time.monotonic() - began, 0.9)
                self.assertTrue(server.handled.wait(2))
                self.assertEqual(server.denial_categories, {"UPSTREAM_BODY_TIMEOUT": 1})
                self.assertEqual((server.forwarded, server.completed), (1, 0))
                self.assertGreater(server.response_bytes[0], 0)
                self.assertEqual(server.token_usage, [None])
                self.assertEqual(server.finish_reasons, [None])

    def test_complete_chunked_response_is_delivered_unchanged(self):
        with ExitStack() as stack:
            server, connection = self.peers(stack, "complete", seconds=3)
            client = connection(*server.server_address, timeout=3)
            stack.callback(client.close)
            client.request(
                "POST",
                proxy.PATH,
                json.dumps(
                    {
                        "model": proxy.MODEL,
                        "messages": [{"role": "user", "content": "fixture"}],
                        "stream": True,
                    }
                ),
                {"Content-Type": "application/json"},
            )
            response = client.getresponse()
            self.assertEqual(response.status, 200)
            self.assertEqual(response.read(), CHUNK + FINISH + DONE)
            self.assertTrue(server.handled.wait(2))
            self.assertEqual((server.completed, server.denied), (1, 0))

    @unittest.skipUnless(os.environ.get("GASLUX_OPENCODE_BIN"), "opt-in installed OpenCode")
    def test_installed_opencode_observes_timeout_without_partial_success(self):
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as directory, ExitStack() as stack:
            home = Path(directory)
            server, _ = self.peers(stack, "chunk")
            server.route = SimpleNamespace(
                provider="ollama",
                path=proxy.PATH,
                timeout=0.35,
                request=lambda row: (
                    json.dumps(row).encode(),
                    {"Content-Type": "application/json"},
                ),
            )
            config = {
                "$schema": "https://opencode.ai/config.json",
                "model": f"fixture/{proxy.MODEL}",
                "enabled_providers": ["fixture"],
                "autoupdate": False,
                "share": "disabled",
                "plugin": [],
                "mcp": {},
                "snapshot": False,
                "lsp": False,
                "skills": {"paths": [], "urls": []},
                "permission": {"*": "deny"},
                "provider": {
                    "fixture": {
                        "npm": "@ai-sdk/openai-compatible",
                        "name": "fixture",
                        "options": {"baseURL": f"http://127.0.0.1:{server.server_address[1]}/v1"},
                        "models": {
                            proxy.MODEL: {
                                "name": "fixture",
                                "limit": {"context": 16384, "output": 128},
                            }
                        },
                    }
                },
                "agent": {
                    "fixture": {"mode": "primary", "tools": {"*": False}},
                    "title": {"disable": True},
                },
            }
            config_path = home / "opencode.json"
            config_path.write_text(json.dumps(config), encoding="utf-8")
            env = {
                key: os.environ[key]
                for key in (
                    "PATH",
                    "SystemRoot",
                    "COMSPEC",
                    "PATHEXT",
                    "APPDATA",
                    "LOCALAPPDATA",
                    "LD_LIBRARY_PATH",
                )
                if key in os.environ
            }
            env.update(
                {
                    "HOME": str(home),
                    "USERPROFILE": str(home),
                    "XDG_CONFIG_HOME": str(home / "config"),
                    "XDG_DATA_HOME": str(home / "data"),
                    "XDG_CACHE_HOME": str(home / "cache"),
                    "OPENCODE_CONFIG": str(config_path),
                    "OPENCODE_DISABLE_AUTOUPDATE": "true",
                    "OPENCODE_DISABLE_DEFAULT_PLUGINS": "true",
                    "OPENCODE_DISABLE_EXTERNAL_SKILLS": "true",
                    "OPENCODE_DISABLE_CLAUDE_CODE": "true",
                    "OPENCODE_EXPERIMENTAL_DISABLE_FILEWATCHER": "true",
                    "CI": "true",
                    "TERM": "dumb",
                    "OPENCODE_DISABLE_MODELS_FETCH": "true",
                    "TEMP": str(home),
                    "TMP": str(home),
                }
            )
            if shutil.which("git"):
                subprocess.run(
                    ["git", "init", "-q", str(home)],
                    env=env,
                    check=True,
                    capture_output=True,
                    timeout=5,
                )
            began = time.monotonic()
            try:
                result = subprocess.run(
                    [
                        os.environ["GASLUX_OPENCODE_BIN"],
                        "--print-logs",
                        "run",
                        "--format",
                        "json",
                        "--model",
                        f"fixture/{proxy.MODEL}",
                        "--agent",
                        "fixture",
                        "Return fixture text only.",
                    ],
                    cwd=home,
                    env=env,
                    capture_output=True,
                    timeout=30,
                )
            except subprocess.TimeoutExpired as error:
                self.fail(
                    f"consumer timeout: calls={server.calls}, denied={server.denial_categories}, "
                    f"stderr={(error.stderr or b'')[-2000:]!r}"
                )
            self.assertLess(time.monotonic() - began, 20)
            self.assertTrue(server.handled.wait(2))
            self.assertEqual(server.denial_categories, {"UPSTREAM_BODY_TIMEOUT": 1})
            self.assertEqual((server.forwarded, server.completed), (1, 0))
            events = [
                json.loads(line) for line in result.stdout.splitlines() if line.startswith(b"{")
            ]
            self.assertTrue(
                any(row.get("type") == "error" for row in events), result.stderr[-1000:]
            )
            self.assertFalse(any(row.get("type") in ("text", "step_finish") for row in events))


if __name__ == "__main__":
    unittest.main()
