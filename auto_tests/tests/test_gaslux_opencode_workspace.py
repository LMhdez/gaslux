"""Bounded workspace protocol, state transitions and negative sandbox probes."""
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import gaslux_opencode_workspace as b
import gaslux_opencode_iterative as i
import gaslux_opencode_parent_boundary as parent
import gaslux_opencode_model_proxy as proxy
import gaslux_opencode_native_dev as native
import gaslux_opencode_dev_generator as generator


def correct(role="mint"):
    return (f"def assess_{role}_lifecycle(evidence: dict) -> dict:\n"
            "    gates = " + repr(b.factory.GATES) + "\n"
            "    missing = sorted([name for name in gates if evidence.get(name) is not True])\n"
            f"    return {{'backend': {role!r}, 'missingGates': missing, "
            "'installationAuthorized': False, 'releaseEligible': False}\n")


class WorkspaceTests(unittest.TestCase):
    def test_native_read_error_categories_are_fixed_and_payload_free(self):
        secret = "PRIVATE-path-prompt-response-token-id"

        def event(tool, error, status="error"):
            return {"type": "tool_use", "part": {"tool": tool, "state": {
                "status": status, "error": error, "input": {"filePath": secret},
                "output": secret}, "callID": secret}}

        rows = [
            event("read", "File not found: /" + secret + "\nDid you mean " + secret),
            event("read", "Cannot read binary file: " + secret),
            event("read", "Offset 900 is out of range for this file (12 lines)"),
            event("read", "The user rejected permission to use this specific tool call: " + secret),
            event("read", secret),
            event("read", {"message": secret}),
            event("read", None),
            event("write", "File not found: " + secret),
            event("read", "File not found: " + secret, "completed"),
        ]
        raw = ("\n".join(map(json.dumps, rows)) + "\n").encode()
        report = {}
        native.observe_native(raw + b'{"incomplete":', secret.encode(), report)
        self.assertEqual(report["read_error_categories"], {
            "NOT_FOUND": 1, "BINARY": 1, "OFFSET": 1, "PRE_EXEC_DENIAL": 1,
            "OTHER": 1, "UNAVAILABLE": 2,
        })
        self.assertNotIn(secret, json.dumps(report))
        native.observe_native(raw, b"", report)
        self.assertEqual(sum(report["read_error_categories"].values()), 7)

    @unittest.skipIf(os.name == "nt", "bounded_process requires POSIX")
    def test_native_read_error_observed_on_real_process_exit(self):
        secret = "PRIVATE-path-prompt-response-token-id"
        row = {"type": "tool_use", "part": {"tool": "read", "state": {
            "status": "error", "error": "File not found: " + secret,
            "input": {"filePath": secret}}}}
        program = "print(" + repr(json.dumps(row)) + ", flush=True)"
        report = {}
        with patch.object(native.trial, "check_scratch"):
            code, raw, _ = native.trial.bounded_process(
                [sys.executable, "-c", program], Path.cwd(), {"PATH": os.defpath},
                timeout=5, observe=lambda out, err: native.observe_native(out, err, report))
        self.assertEqual(code, 0)
        self.assertEqual(report["read_error_categories"], {"NOT_FOUND": 1})
        self.assertNotIn(secret, json.dumps(report))
        with self.assertRaisesRegex(ValueError, "NATIVE_OPERATION_WITNESS"):
            native.native_events(raw, {"stage_test": True})

    def workspace(self, path):
        return b.Workspace(path, {"role": "mint"}, tester=lambda role, src:
                           "RED" if src == b.seed_source(role) else "PASS")

    def test_required_red_edit_pass_and_sha_cas(self):
        with tempfile.TemporaryDirectory() as tmp:
            w = self.workspace(Path(tmp))
            with self.assertRaises(ValueError):
                w.call("replace_candidate", {"expected_sha256": w.sha, "source": correct()})
            w.call("inspect_task", {})
            w.call("read_candidate", {})
            self.assertEqual(w.call("run_tests", {})["status"], "RED")
            before = w.sha
            with self.assertRaises(ValueError):
                w.call("replace_candidate", {"expected_sha256": "0"*64, "source": correct()})
            edited = w.call("replace_candidate", {"expected_sha256": before, "source": correct()})
            self.assertEqual(edited["status"], "EDITED")
            self.assertNotEqual(w.sha, before)
            self.assertEqual(w.call("run_tests", {})["status"], "PASS")
            self.assertEqual((Path(tmp) / "candidate-1.py").read_text(), correct())

    def test_no_paths_shell_or_imports(self):
        with tempfile.TemporaryDirectory() as tmp:
            w = self.workspace(Path(tmp))
            w.call("inspect_task", {})
            w.call("read_candidate", {})
            w.call("run_tests", {})
            for name, args in (("bash", {"command": "true"}),
                               ("read_candidate", {"path": "/etc/passwd"}),
                               ("replace_candidate", {"expected_sha256": w.sha,
                                "source": "def assess_mint_lifecycle(evidence: dict) -> dict:\n"
                                          "    import os\n    return {}"})):
                with self.assertRaises((ValueError, TypeError)):
                    w.call(name, args)
            self.assertEqual(w.edits, 0)

    def test_protocol_tools_are_exactly_pathless(self):
        with tempfile.TemporaryDirectory() as tmp:
            w = self.workspace(Path(tmp))
            response = b.rpc(w, {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
            self.assertEqual([t["name"] for t in response["result"]["tools"]], list(b.TOOLS))
            denied = b.rpc(w, {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                               "params": {"name": "unknown", "arguments": {}}})
            self.assertTrue(denied["result"]["isError"])

    def test_exhaustive_suite_catches_mixed_and_truthy_inputs(self):
        self.assertEqual(b.exhaustive("mint", correct()), 259)
        with self.assertRaises(ValueError):
            b.exhaustive("mint", b.seed_source("mint"))
        with self.assertRaises(ValueError):
            b.exhaustive("mint", correct().replace(" is not True", " == False"))

    def test_sandbox_worker_real_red_and_green(self):
        if sys.platform != "linux":
            self.skipTest("Linux-only lab")
        # In the hosted lab this is mandatory. No fallback to unrestricted execution.
        self.assertEqual(b.isolated_test("mint", b.seed_source("mint")), "RED")
        self.assertEqual(b.isolated_test("mint", correct()), "PASS")

    def test_landlock_read_write_network_negative_probes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state = root / "state"
            state.mkdir()
            outside = root / "outside"
            outside.write_bytes(b"unchanged")
            rd, wr = os.pipe()
            pid = os.fork()
            if pid == 0:
                os.close(rd)
                result = b"FAIL"
                try:
                    b.restrict(state)
                    b.probe(state, outside)
                    result = b"PASS"
                except BaseException:
                    pass
                os.write(wr, result)
                os._exit(0)
            os.close(wr)
            try:
                self.assertEqual(os.read(rd, 16), b"PASS")
            finally:
                os.close(rd)
                os.waitpid(pid, 0)
            self.assertEqual(outside.read_bytes(), b"unchanged")

    def test_native_event_parser_rejects_shell_and_fake_skill(self):
        skill = {"type": "tool_use", "part": {"tool": "skill", "state": {
            "status": "completed", "input": {"name": i.trial.SKILL},
            "output": '<skill_content name="' + i.trial.SKILL + '">'}}}
        tool = {"type": "tool_use", "part": {"tool": i.PREFIX + "inspect_task",
                                             "state": {"status": "completed"}}}
        raw = lambda rows: "\n".join(json.dumps(row) for row in rows).encode()
        self.assertEqual(i.native_events(raw([skill, tool]))[0], ["inspect_task"])
        tool["part"]["tool"] = "bash"
        with self.assertRaises(ValueError):
            i.native_events(raw([skill, tool]))
        with self.assertRaises(ValueError):
            i.native_events(raw([{"type": "text", "part": {"text": "skill loaded"}}]))

    def test_safety1_419_01_iterative_native_event_audit(self):
        skill = {"type": "tool_use", "part": {"type": "tool", "tool": "skill",
            "state": {"status": "completed", "input": {"name": i.trial.SKILL},
            "output": '<skill_content name="' + i.trial.SKILL + '">'}}}
        tool = {"type": "tool_use", "part": {"type": "tool",
            "tool": i.PREFIX + "inspect_task", "state": {"status": "completed"}}}
        raw = lambda rows: "\n".join(json.dumps(row) for row in rows).encode()
        good = raw([skill, tool])
        malformed = [
            {"type": "unknown", "part": {"tool": "bash"}},
            {"type": "unknown", "part": {}},
            {"type": "tool_result", "part": {"tool": "bash"}},
            {"type": "reasoning", "part": {"text": "", "state": {"status": "completed"}}},
            {"type": "text", "part": {"text": "", "callID": "forbidden"}},
            {"type": "step_start", "part": None},
            {"type": "reasoning", "part": {"type": "reasoning", "text": []}},
            {"part": {"tool": "bash"}},
            {"type": None, "part": {}},
            {"type": [], "part": {}},
            {"type": "reasoning", "part": {"tool": "bash"}},
            {"type": "step_start", "part": {"type": "tool", "tool": "bash"}},
            {"type": "step_finish", "part": {"type": "tool"}},
            {"type": "text", "part": {"type": "tool", "text": "", "tool": "bash"}},
            {"type": "text", "tool": "bash", "part": {"text": ""}},
            {"type": "tool_use", "part": {**tool["part"], "type": "text"}},
        ]
        for event in malformed:
            with self.subTest(event=event):
                with self.assertRaises(ValueError):
                    i.native_events(raw([skill, tool, event]))
        for line in (
            b'{"type":"unknown","type":"reasoning","part":{}}',
            b'{"type":"reasoning","part":{"tool":"bash","tool":"skill"}}',
            b'{"type":"step_finish","part":{"tokens":{"input":NaN}}}',
            b'{"type":"step_finish","part":{"type":"step-finish","type":"tool"}}',
        ):
            with self.assertRaises(ValueError):
                i.native_events(good + b"\n" + line)
        self.assertEqual(i.native_events(raw([
            {"type": "step_start", "part": {"type": "step-start"}}, skill,
            {"type": "reasoning", "part": {"type": "reasoning",
                "text": "bash is not an invocation"}}, tool,
            {"type": "text", "part": {"type": "text", "text": "done"}},
            {"type": "step_finish", "part": {"type": "step-finish"}},
        ])), (["inspect_task"], [i.trial.SKILL]))

    def test_model_proxy_request_scope(self):
        valid = {"model": proxy.MODEL, "messages": [{"role": "user", "content": "synthetic"}],
                 "stream": True}
        def raw(row):
            return json.dumps(row).encode()
        self.assertEqual(json.loads(proxy.validate_request(raw(valid)))["max_tokens"],
                         proxy.MAX_OUTPUT)
        for changed in (
            {**valid, "model": "other"},
            {**valid, "options": {"num_ctx": 999999}},
            {**valid, "max_tokens": proxy.MAX_OUTPUT + 1},
            {**valid, "max_tokens": True},
            {**valid, "stream": "true"},
            {**valid, "messages": [{"role": "user", "content": [
                {"type": "image_url", "image_url": {"url": "file:///etc/passwd"}}]}]},
            {**valid, "messages": [{"role": "user", "content": "x", "attachments": []}]},
            {**valid, "tools": [{"type": "web_search"}]},
            {**valid, "tools": [{"type": "function", "function": {"name": "bash"}}]},
            {**valid, "tools": [{"type": "function", "function": {"name": []}}]},
            {**valid, "tool_choice": {"type": "function", "function": {"name": "bash"}}},
            {**valid, "tool_choice": "bash"},
        ):
            with self.subTest(changed=changed):
                with self.assertRaises(ValueError):
                    proxy.validate_request(raw(changed))
        allowed = {**valid, "tools": [{"type": "function", "function": {"name": name}}
                                    for name in sorted(proxy.ALLOWED_TOOLS)],
                   "tool_choice": {"type": "function", "function": {"name": "skill"}}}
        self.assertEqual(json.loads(proxy.validate_request(raw(allowed)))["tools"], allowed["tools"])
        for invalid in (b'{"model":"other","model":"qwen3.5:9b"}',
                        b'{"model":"qwen3.5:9b","messages":[],"temperature":NaN}',
                        b"x" * (proxy.MAX_REQUEST + 1)):
            with self.assertRaises(ValueError):
                proxy.validate_request(invalid)

    def test_request_component_bytes_are_aggregate_and_content_free(self):
        messages = [
            {"role": "system", "content": "private-\u00e7"},
            {"role": "user", "content": "private task"},
            {"role": "assistant", "content": "", "tool_calls": [
                {"id": "private-id", "type": "function",
                 "function": {"name": "skill", "arguments": "{}"}}]},
            {"role": "tool", "tool_call_id": "private-id", "content": "private result"},
        ]
        raw = json.dumps({"model": proxy.MODEL, "messages": messages,
                          "tools": [{"type": "function", "function": {"name": "skill"}}]},
                         ensure_ascii=True, separators=(",", ":")).encode()
        counts = proxy.request_component_bytes(raw)
        self.assertEqual(set(counts), {"system", "developer", "user", "assistant", "tool",
                                      "tools", "other", "total"})
        self.assertEqual(counts["total"], len(raw))
        self.assertEqual(sum(value for key, value in counts.items() if key != "total"), len(raw))
        for role in ("system", "user", "assistant", "tool"):
            message = next(message for message in messages if message["role"] == role)
            self.assertEqual(counts[role], len(json.dumps(message, ensure_ascii=True,
                                                         separators=(",", ":")).encode()))
        self.assertGreater(counts["tools"], 0)
        self.assertEqual(counts["developer"], 0)
        self.assertNotIn("private", json.dumps(counts))
        self.assertIsNone(proxy.request_component_bytes(b'{"messages":[{"role":"secret"}]}'))
        self.assertIsNone(proxy.request_component_bytes(b"not-json"))

    def test_component_counts_measure_local_compaction_without_retaining_text(self):
        import gaslux_opencode_providers as providers

        value = "sensitive unique content " * 20
        messages = [
            {"role": "user", "content": "private task"},
            {"role": "assistant", "content": "", "tool_calls": [
                {"id": "one-private-id", "type": "function",
                 "function": {"name": "read", "arguments": "{}"}},
                {"id": "two-private-id", "type": "function",
                 "function": {"name": "read", "arguments": "{}"}}]},
            {"role": "tool", "tool_call_id": "one-private-id", "content": value},
            {"role": "tool", "tool_call_id": "two-private-id", "content": value},
        ]
        raw = json.dumps({"model": providers.CLIENT_MODEL, "messages": messages}).encode()
        validated = proxy.validate_request(raw, model=providers.CLIENT_MODEL,
                                           tools=frozenset({"read"}), ollama_output=True)
        forwarded, _ = providers.routes("local")[0].request(json.loads(validated))
        before = proxy.request_component_bytes(validated)
        after = proxy.request_component_bytes(forwarded)
        self.assertLess(after["tool"], before["tool"])
        self.assertEqual(after["user"], before["user"])
        self.assertEqual(after["assistant"], before["assistant"])
        self.assertEqual(after["total"], len(forwarded))
        self.assertNotIn("private", json.dumps({"before": before, "after": after}))
        self.assertNotIn("sensitive", json.dumps({"before": before, "after": after}))

    def test_model_proxy_unix_endpoint_denies_non_model_routes(self):
        import socket
        import threading
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as tmp:
            endpoint = Path(tmp) / "model.sock"
            with proxy.ModelServer(endpoint, proxy.Handler) as server:
                server.timeout = 2
                requests = [
                    b"GET /api/tags HTTP/1.0\r\n\r\n",
                    b"POST /api/pull HTTP/1.0\r\nContent-Length: 0\r\n\r\n",
                    b"CONNECT 127.0.0.1:22 HTTP/1.0\r\n\r\n",
                    b"POST http://127.0.0.1:11434/v1/chat/completions HTTP/1.0\r\n\r\n",
                    b"POST /v1/chat/completions HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n",
                    b"POST /v1/chat/completions HTTP/1.0\r\nContent-Length: 1\r\nContent-Length: 2\r\nContent-Type: application/json\r\n\r\nx",
                ]
                with patch.object(proxy.http.client, "HTTPConnection") as upstream:
                    for request in requests:
                        thread = threading.Thread(target=server.handle_request)
                        thread.start()
                        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
                            client.settimeout(3)
                            client.connect(str(endpoint))
                            client.sendall(request)
                            client.shutdown(socket.SHUT_WR)
                            response = client.makefile("rb").read()
                        thread.join(3)
                        self.assertFalse(thread.is_alive())
                        self.assertIn(response.split(b" ")[1], (b"400", b"403"))
                    upstream.assert_not_called()
                self.assertEqual(server.forwarded, 0)


    def test_model_proxy_actual_unix_forwarding_and_truncation(self):
        import socket
        import threading
        from unittest.mock import MagicMock, patch
        body = json.dumps({"model": proxy.MODEL, "max_completion_tokens": 128,
                           "messages": [{"role": "user", "content": "fixture"}]}).encode()
        data = b'{"choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}]}'
        chunk = b'data: {"choices":[{"index":0,"delta":{"content":"ok"},"finish_reason":null}]}\n\n'
        finish = b'data: {"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}\n\n'
        done = b'data: [DONE]\n\n'
        cases = (
            ("application/json", data, str(len(data)), True),
            ("application/json", data, None, True),
            ("application/json", data, str(len(data) + 1), False),
            ("application/json", data[:-1], None, False),
            ("application/json", b'{}', None, False),
            ("application/json", data.replace(b'"stop"', b'null'), None, False),
            ("application/json", data + b'{}', None, False),
            ("application/json", data.replace(b'"index":0', b'"index":0,"index":1'), None, False),
            ("text/event-stream", chunk + finish + done, None, True),
            ("text/event-stream", (chunk + finish + done).replace(b'\n', b'\r\n'), None, True),
            ("text/event-stream", chunk + finish, None, False),
            ("text/event-stream", chunk + finish, str(len(chunk + finish)), False),
            ("text/event-stream", chunk + finish + done[:-1], None, False),
            ("text/event-stream", chunk + done, None, False),
            ("text/event-stream", done, None, False),
            ("text/event-stream", chunk + finish + done + chunk, None, False),
            ("text/event-stream", chunk + finish + done + done, None, False),
            ("text/event-stream", b'data: {"choices":\n\n' + finish + done, None, False),
            ("text/event-stream", chunk + finish + b'data: {"choices":[],"usage":{}}\n\n' + done,
             None, True),
        )
        with tempfile.TemporaryDirectory() as tmp:
            endpoint = Path(tmp) / "model.sock"
            with proxy.ModelServer(endpoint, proxy.Handler, component_metrics=True) as server:
                server.timeout = 2
                # Use a test-only call budget to exercise all fixtures over
                # the real Unix transport; production MAX_CALLS is unchanged.
                with patch.object(proxy, "MAX_CALLS", len(cases)):
                    for content_type, payload, declared, valid in cases:
                        with self.subTest(content_type=content_type, declared=declared, valid=valid):
                            before = server.completed
                            with patch.object(proxy.http.client, "HTTPConnection") as upstream:
                                response = MagicMock()
                                response.status = 200
                                response.headers.get_content_type.return_value = content_type
                                response.getheader.return_value = declared
                                # Force boundaries inside JSON and SSE frames.
                                response.read1.side_effect = [
                                    payload[pos:pos + 7] for pos in range(0, len(payload), 7)
                                ] + [b""]
                                upstream.return_value.getresponse.return_value.__enter__.return_value = response
                                thread = threading.Thread(target=server.handle_request)
                                thread.start()
                                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
                                    client.settimeout(3)
                                    client.connect(str(endpoint))
                                    request = (b"POST /v1/chat/completions HTTP/1.0\r\n"
                                               b"Content-Type: application/json\r\n"
                                               b"Authorization: MUST-NOT-FORWARD\r\n"
                                               + b"Content-Length: " + str(len(body)).encode()
                                               + b"\r\n\r\n" + body)
                                    client.sendall(request)
                                    client.shutdown(socket.SHUT_WR)
                                    received = client.makefile("rb").read()
                                thread.join(3)
                                self.assertFalse(thread.is_alive())
                                headers, returned = received.split(b"\r\n\r\n", 1)
                                self.assertIn(b"200" if valid else b"502", headers.split(b"\r\n", 1)[0])
                                self.assertEqual(returned, payload if valid else b"")
                                upstream.assert_called_once_with("127.0.0.1", 11434, timeout=proxy.TIMEOUT)
                                args, kwargs = upstream.return_value.request.call_args
                                self.assertEqual(args, ("POST", proxy.PATH))
                                self.assertNotIn("Authorization", kwargs["headers"])
                                sent = json.loads(kwargs["body"])
                                self.assertEqual(sent["model"], proxy.MODEL)
                                self.assertEqual(sent["max_tokens"], 128)
                                self.assertNotIn("max_completion_tokens", sent)
                                self.assertEqual(server.output_limits[-1], 128)
                                components = server.request_components[-1]
                                self.assertEqual(components["forwarded"]["total"], len(kwargs["body"]))
                                self.assertEqual(components["validated"]["user"],
                                                 components["forwarded"]["user"])
                                self.assertNotIn("fixture", json.dumps(components))
                                self.assertNotIn("MUST-NOT-FORWARD", json.dumps(components))
                                self.assertEqual(server.completed, before + int(valid))
                self.assertEqual(server.forwarded, len(cases))
                self.assertEqual(server.completed, sum(case[3] for case in cases))
                self.assertEqual(server.denied, sum(not case[3] for case in cases))

    def test_local_response_read_uses_remaining_deadline(self):
        import http.client
        import socket
        import time
        from types import SimpleNamespace

        reader, writer = socket.socketpair()
        try:
            writer.sendall(b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\na")
            response = http.client.HTTPResponse(reader)
            response.begin()
            deadline = time.monotonic() + 0.2
            proxy.bound_local_response_read(response, deadline)
            self.assertEqual(response.read1(1), b"a")
            proxy.bound_local_response_read(response, deadline)
            with self.assertRaises(TimeoutError):
                response.read1(1)
            response.close()
        finally:
            reader.close()
            writer.close()

        with self.assertRaisesRegex(ValueError, "RESPONSE_DEADLINE_UNAVAILABLE"):
            proxy.bound_local_response_read(SimpleNamespace(isclosed=lambda: False),
                                            time.monotonic() + 1)
        with self.assertRaises(TimeoutError):
            proxy.bound_local_response_read(SimpleNamespace(isclosed=lambda: True),
                                            time.monotonic() - 1)

    def test_proxy_rejects_stalled_local_body_before_session_deadline_overrun(self):
        import http.client
        import socket
        import threading
        import time
        from types import SimpleNamespace
        from unittest.mock import patch

        upstream, producer = socket.socketpair()
        client, peer = socket.socketpair()
        thread = None
        try:
            upstream.settimeout(2)
            producer.sendall(b"HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n"
                             b"Content-Length: 2\r\n\r\na")
            response = http.client.HTTPResponse(upstream)
            response.begin()
            server = SimpleNamespace(
                calls=0, deadline=time.monotonic() + 0.5, route=None, compact_tools=False,
                client_model=proxy.MODEL, tools=proxy.ALLOWED_TOOLS, max_output=proxy.MAX_OUTPUT,
                retry_after=0, local_timeout=False, checkpoint_gate=None, forwarded=0,
                completed=0, denied=0, denial_categories={}, request_bytes=[], output_limits=[],
                inference_seconds=[], response_bytes=[], token_usage=[], finish_reasons=[],
                gemini_signatures=None, component_metrics=True, request_components=[],
            )

            def record_denial(category):
                server.denied += 1
                server.denial_categories[category] = server.denial_categories.get(category, 0) + 1

            server.record_denial = record_denial
            body = json.dumps({"model": proxy.MODEL, "messages": [
                {"role": "user", "content": "fixture"}]}).encode()
            request = (b"POST /v1/chat/completions HTTP/1.0\r\nContent-Type: application/json\r\n"
                       + b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body)
            with patch.object(proxy.http.client, "HTTPConnection") as connection:
                connection.return_value.getresponse.return_value = response
                thread = threading.Thread(target=proxy.Handler, args=(peer, ("local", 0), server))
                thread.start()
                client.settimeout(1.5)
                client.sendall(request)
                received = http.client.HTTPResponse(client)
                received.begin()
                response_body = received.read()
                thread.join(1)
            self.assertFalse(thread.is_alive())
            self.assertEqual(received.status, 502)
            self.assertEqual(response_body, b"")
            self.assertEqual((server.forwarded, server.completed, server.denied), (1, 0, 1))
            self.assertEqual(server.denial_categories, {"UPSTREAM_BODY_TIMEOUT": 1})
            self.assertEqual(server.token_usage, [None])
            self.assertEqual(len(server.inference_seconds), 1)
            self.assertEqual(len(server.request_bytes), 1)
            self.assertEqual(server.request_components[0]["forwarded"]["total"],
                             server.request_bytes[0])
            self.assertNotIn("fixture", json.dumps(server.request_components))
        finally:
            producer.close()
            client.close()
            peer.close()
            upstream.close()
            if thread is not None:
                thread.join(2)

    def test_proxy_bounds_stalled_headers_by_subsecond_session_budget(self):
        import http.client
        import socket
        import threading
        import time
        from types import SimpleNamespace

        upstream, producer = socket.socketpair()
        client, peer = socket.socketpair()
        thread = None
        real_connection = http.client.HTTPConnection
        timeouts = []
        try:
            server = SimpleNamespace(
                calls=0, deadline=time.monotonic() + 0.4, route=None, compact_tools=False,
                client_model=proxy.MODEL, tools=proxy.ALLOWED_TOOLS, max_output=proxy.MAX_OUTPUT,
                retry_after=0, local_timeout=False, checkpoint_gate=None, forwarded=0,
                completed=0, denied=0, denial_categories={}, request_bytes=[], output_limits=[],
                inference_seconds=[], response_bytes=[], token_usage=[], finish_reasons=[],
                gemini_signatures=None, component_metrics=False,
            )

            def record_denial(category):
                server.denied += 1
                server.denial_categories[category] = server.denial_categories.get(category, 0) + 1

            def connection(host, port, timeout):
                timeouts.append(timeout)
                conn = real_connection(host, port, timeout=timeout)
                upstream.settimeout(timeout)
                class RecordedSocket:
                    def settimeout(self, value):
                        timeouts.append(value)
                        upstream.settimeout(value)

                    def __getattr__(self, name):
                        return getattr(upstream, name)

                conn.sock = RecordedSocket()
                send = conn.request

                def delayed_send(*args, **kwargs):
                    send(*args, **kwargs)
                    time.sleep(0.1)

                conn.request = delayed_send
                return conn

            server.record_denial = record_denial
            body = json.dumps({"model": proxy.MODEL, "messages": [
                {"role": "user", "content": "fixture"}]}).encode()
            request = (b"POST /v1/chat/completions HTTP/1.0\r\nContent-Type: application/json\r\n"
                       + b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body)
            started = time.monotonic()
            with patch.object(proxy.http.client, "HTTPConnection", side_effect=connection):
                thread = threading.Thread(target=proxy.Handler, args=(peer, ("local", 0), server))
                thread.start()
                client.settimeout(2)
                client.sendall(request)
                received = http.client.HTTPResponse(client)
                received.begin()
                self.assertEqual(received.status, 502)
                self.assertEqual(received.read(), b"")
                thread.join(1)
            self.assertFalse(thread.is_alive())
            self.assertEqual((server.forwarded, server.completed, server.denied), (1, 0, 1))
            self.assertEqual(server.denial_categories, {"UPSTREAM_HEADERS_TIMEOUT": 1})
            self.assertEqual(len(timeouts), 2)
            self.assertGreater(timeouts[0], 0)
            self.assertLessEqual(timeouts[0], 0.4)
            self.assertGreater(timeouts[1], 0)
            self.assertLess(timeouts[1], timeouts[0] - 0.08)
            self.assertLess(time.monotonic() - started, 0.9)
        finally:
            producer.close()
            client.close()
            peer.close()
            upstream.close()
            if thread is not None:
                thread.join(2)

    def test_proxy_does_not_forward_when_checkpoint_spends_session_budget(self):
        import http.client
        import socket
        import threading
        import time
        from types import SimpleNamespace

        client, peer = socket.socketpair()
        thread = None
        try:
            server = SimpleNamespace(
                calls=0, deadline=time.monotonic() + 5, route=None, compact_tools=False,
                client_model=proxy.MODEL, tools=proxy.ALLOWED_TOOLS, max_output=proxy.MAX_OUTPUT,
                retry_after=0, local_timeout=False, native_output_limited=False,
                forwarded=0, denied=0, denial_categories={}, gemini_signatures=None,
                component_metrics=False,
            )

            def checkpoint(body, deadline):
                server.deadline = time.monotonic() - 1
                return "forward"

            def record_denial(category):
                server.denied += 1
                server.denial_categories[category] = server.denial_categories.get(category, 0) + 1

            server.checkpoint_gate = SimpleNamespace(before_forward=checkpoint,
                                                     compact_request=lambda body: body)
            server.record_denial = record_denial
            body = json.dumps({"model": proxy.MODEL, "messages": [
                {"role": "user", "content": "fixture"}]}).encode()
            request = (b"POST /v1/chat/completions HTTP/1.0\r\nContent-Type: application/json\r\n"
                       + b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body)
            with patch.object(proxy.http.client, "HTTPConnection") as connection:
                thread = threading.Thread(target=proxy.Handler, args=(peer, ("local", 0), server))
                thread.start()
                client.settimeout(2)
                client.sendall(request)
                received = http.client.HTTPResponse(client)
                received.begin()
                self.assertEqual(received.status, 429)
                self.assertEqual(received.read(), b"")
                thread.join(1)
                connection.assert_not_called()
            self.assertFalse(thread.is_alive())
            self.assertEqual(server.forwarded, 0)
            self.assertEqual(server.denial_categories, {"CALL_OR_SESSION_BUDGET": 1})
        finally:
            client.close()
            peer.close()
            if thread is not None:
                thread.join(2)

    def test_proxy_rechecks_deadline_after_metrics_before_forwarding(self):
        import http.client
        import socket
        import threading
        from types import SimpleNamespace
        from unittest.mock import MagicMock

        payload = b'{"choices":[{"index":0,"message":{},"finish_reason":"stop"}]}'
        body = json.dumps({"model": proxy.MODEL, "messages": [
            {"role": "user", "content": "fixture"}]}).encode()
        request = (b"POST /v1/chat/completions HTTP/1.0\r\nContent-Type: application/json\r\n"
                   + b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body)
        for kind, elapsed, expected in (("local", 11, None), ("local", 4, 6),
                                        ("ollama", 4, 1), ("ollama", 6, None),
                                        ("cloud", 4, 1), ("cloud", 6, None)):
            with self.subTest(kind=kind, elapsed=elapsed):
                client, peer = socket.socketpair()
                thread = None
                clock = [100.0]
                clock_calls = [0]
                captured = []
                response = MagicMock()
                response.__enter__.return_value = response
                response.status = 200
                response.headers.get_content_type.return_value = "application/json"
                response.getheader.return_value = str(len(payload))
                response.read1.side_effect = [payload, b""]
                response.isclosed.return_value = True
                route = None
                if kind != "local":
                    route = SimpleNamespace(provider="ollama" if kind == "ollama" else "cloud",
                                            path=proxy.PATH, timeout=5)
                    route.request = lambda row: (json.dumps(row).encode(), {})
                    route.open = MagicMock(return_value=response)

                def monotonic():
                    clock_calls[0] += 1
                    if clock_calls[0] == 3:
                        clock[0] += elapsed
                    return clock[0]

                server = SimpleNamespace(
                    calls=0, deadline=110.0, route=route, compact_tools=False,
                    client_model=proxy.MODEL, tools=proxy.ALLOWED_TOOLS, max_output=proxy.MAX_OUTPUT,
                    retry_after=0, local_timeout=False, checkpoint_gate=None, forwarded=0,
                    completed=0, denied=0, denial_categories={}, request_bytes=[],
                    output_limits=[], inference_seconds=[], response_bytes=[], token_usage=[],
                    finish_reasons=[], gemini_signatures=None, component_metrics=True,
                    request_components=[], upstream_http_errors=[],
                )

                def record_denial(category):
                    server.denied += 1
                    server.denial_categories[category] = server.denial_categories.get(category, 0) + 1

                server.record_denial = record_denial
                try:
                    with patch.object(proxy, "time", SimpleNamespace(monotonic=monotonic)), \
                         patch.object(proxy.http.client, "HTTPConnection") as factory:
                        connection = factory.return_value
                        connection.getresponse.return_value = response
                        connection.request.side_effect = lambda *a, **k: captured.append(connection.timeout)
                        if route is not None:
                            route.open.side_effect = lambda body, headers, timeout: (
                                captured.append(timeout) or response)
                        thread = threading.Thread(target=proxy.Handler, args=(peer, ("local", 0), server))
                        thread.start()
                        client.settimeout(2)
                        client.sendall(request)
                        received = http.client.HTTPResponse(client)
                        received.begin()
                        status = 200 if expected is not None else (429 if elapsed >= 10 else 422)
                        self.assertEqual(received.status, status)
                        self.assertEqual(received.read(), b"" if expected is None else payload)
                        thread.join(1)
                        self.assertFalse(thread.is_alive())
                        self.assertEqual(captured, [] if expected is None else [expected])
                        self.assertEqual(server.forwarded, 0 if expected is None else 1)
                        category = "CALL_OR_SESSION_BUDGET" if elapsed >= 10 else "UPSTREAM_REQUEST_TIMEOUT"
                        self.assertEqual(server.denial_categories, {category: 1} if expected is None else {})
                        for name in ("request_bytes", "output_limits", "inference_seconds",
                                     "response_bytes", "token_usage", "finish_reasons"):
                            self.assertEqual(len(getattr(server, name)), server.forwarded, name)
                        self.assertEqual(len(server.request_components),
                                         server.forwarded if kind != "cloud" else 0)
                finally:
                    client.close()
                    peer.close()
                    if thread is not None:
                        thread.join(2)

    def test_expired_request_preserves_prior_forwarded_metrics(self):
        import http.client
        import socket
        import threading
        from types import SimpleNamespace
        from unittest.mock import MagicMock

        payload = (b'{"choices":[{"index":0,"message":{},"finish_reason":"stop"}],'
                   b'"usage":{"prompt_tokens":7,"completion_tokens":3}}')
        body = json.dumps({"model": proxy.MODEL, "messages": [
            {"role": "user", "content": "fixture"}]}).encode()
        request = (b"POST /v1/chat/completions HTTP/1.0\r\nContent-Type: application/json\r\n"
                   + b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body)
        clock, calls = [100.0], [0]
        server = SimpleNamespace(
            calls=0, deadline=110.0, route=None, compact_tools=False,
            client_model=proxy.MODEL, tools=proxy.ALLOWED_TOOLS, max_output=proxy.MAX_OUTPUT,
            retry_after=0, local_timeout=False, checkpoint_gate=None, forwarded=0,
            completed=0, denied=0, denial_categories={}, request_bytes=[], output_limits=[],
            inference_seconds=[], response_bytes=[], token_usage=[], finish_reasons=[],
            gemini_signatures=None, component_metrics=True, request_components=[],
        )

        def record_denial(category):
            server.denied += 1
            server.denial_categories[category] = server.denial_categories.get(category, 0) + 1

        component_counts = proxy.request_component_bytes

        def timed_components(raw):
            calls[0] += 1
            if calls[0] == 4:
                clock[0] = 111.0
            return component_counts(raw)

        response = MagicMock()
        response.__enter__.return_value = response
        response.status = 200
        response.headers.get_content_type.return_value = "application/json"
        response.getheader.return_value = str(len(payload))
        response.read1.side_effect = [payload, b""]
        response.isclosed.return_value = True
        server.record_denial = record_denial
        with patch.object(proxy, "time", SimpleNamespace(monotonic=lambda: clock[0])), \
             patch.object(proxy, "request_component_bytes", side_effect=timed_components), \
             patch.object(proxy.http.client, "HTTPConnection") as factory:
            factory.return_value.getresponse.return_value = response
            for expected_status in (200, 429):
                client, peer = socket.socketpair()
                thread = None
                try:
                    thread = threading.Thread(target=proxy.Handler, args=(peer, ("local", 0), server))
                    thread.start()
                    client.settimeout(2)
                    client.sendall(request)
                    received = http.client.HTTPResponse(client)
                    received.begin()
                    self.assertEqual(received.status, expected_status)
                    self.assertEqual(received.read(), payload if expected_status == 200 else b"")
                    thread.join(1)
                    self.assertFalse(thread.is_alive())
                finally:
                    client.close()
                    peer.close()
                    if thread is not None:
                        thread.join(2)
                if expected_status == 200:
                    clock[0] = 102.0

            self.assertEqual(factory.return_value.request.call_count, 1)
            self.assertEqual((server.calls, server.forwarded, server.completed, server.denied),
                             (2, 1, 1, 1))
            self.assertEqual(server.denial_categories, {"CALL_OR_SESSION_BUDGET": 1})
            for name in ("request_bytes", "request_components", "output_limits", "inference_seconds",
                         "response_bytes", "token_usage", "finish_reasons"):
                self.assertEqual(len(getattr(server, name)), 1, name)
            metrics = generator.execution_metrics({
                "proxy": {"forwarded": server.forwarded},
                "proxy_diagnostics": {"token_usage": server.token_usage,
                                      "inference_seconds": server.inference_seconds},
            })
            self.assertEqual((metrics["prompt_tokens"], metrics["completion_tokens"]), (7, 3))

    def test_isolated_proxy_profile_is_fixed_and_does_not_relax_request_scope(self):
        body = {"model": proxy.MODEL, "messages": [{"role": "user", "content": "fixture"}],
                "reasoning_effort": "high", "temperature": 0.9, "parallel_tool_calls": True}
        raw = json.dumps(body).encode()
        self.assertEqual(json.loads(proxy.validate_request(raw)), {**body, "max_tokens": proxy.MAX_OUTPUT})
        compact = json.loads(proxy.validate_request(raw, compact_tools=True))
        self.assertEqual(compact, {**body, "max_tokens": proxy.MAX_OUTPUT,
                                  "reasoning_effort": "none", "temperature": 0,
                                  "parallel_tool_calls": False})
        for change in ({"model": "other"}, {"max_tokens": proxy.MAX_OUTPUT + 1},
                       {"tools": [{"type": "function", "function": {"name": "shell"}}]}):
            with self.assertRaises(ValueError):
                proxy.validate_request(json.dumps({**body, **change}).encode(), compact_tools=True)

    def test_proxy_diagnostic_categories_and_no_double_count_on_disconnect(self):
        from unittest.mock import MagicMock, patch
        with tempfile.TemporaryDirectory() as tmp:
            with proxy.ModelServer(Path(tmp) / "model.sock", proxy.Handler,
                                   compact_tools=True) as server:
                handler = object.__new__(proxy.Handler)
                handler.server = server
                handler.send_response = MagicMock(side_effect=BrokenPipeError)
                handler.deny(502, "SSE_MISSING_DONE")
                self.assertEqual(server.denied, 1)
                self.assertEqual(server.denial_categories, {"SSE_MISSING_DONE": 1})
                self.assertEqual(proxy.fixed_category(ValueError("SSE_MISSING_DONE"),
                                                      proxy.RESPONSE_FAILURES, "OTHER"),
                                 "SSE_MISSING_DONE")
                self.assertEqual(proxy.fixed_category(ValueError("SECRET_SENTINEL"),
                                                      proxy.RESPONSE_FAILURES, "OTHER"), "OTHER")
                server.handle_error(None, None)
                self.assertEqual(server.denied, 2)
                self.assertEqual(server.denial_categories["SERVER_TRANSPORT"], 1)
                self.assertNotIn("SECRET_SENTINEL", json.dumps(server.denial_categories))

    def test_native_tool_failure_is_classified_without_raw_error_or_inputs(self):
        report = {}
        row = {"type": "tool_use", "part": {"tool": i.PREFIX + "run_tests", "state": {
            "status": "error", "error": "timed out SECRET_SENTINEL",
            "input": {"untrusted": "SECRET_SENTINEL"}}}}
        with self.assertRaisesRegex(ValueError, "TOOL_FAILURE"):
            i.native_events(json.dumps(row).encode(), report)
        self.assertEqual(report["failed_native_tool"], {
            "name": i.PREFIX + "run_tests", "status": "error", "category": "TIMEOUT"})
        self.assertNotIn("SECRET_SENTINEL", json.dumps(report))

    def test_fixed_runtime_failure_categories(self):
        self.assertEqual(i.fixed_failure(ValueError("MCP_RED_EDIT_PASS_INCOMPLETE")),
                         "MCP_RED_EDIT_PASS_INCOMPLETE")
        self.assertEqual(i.fixed_failure(ValueError("MODEL_CONTEXT_NOT_APPLIED")),
                         "MODEL_CONTEXT_NOT_APPLIED")
        self.assertEqual(i.fixed_failure(ValueError("SECRET_SENTINEL")), "ValueError")
        self.assertEqual(parent.classify_failure(b"bwrap: setting up uid map: Permission denied"),
                         "BWRAP_NAMESPACE_DENIED")
        self.assertEqual(parent.classify_failure(b"bwrap: Unknown option --disable-userns"),
                         "BWRAP_OPTION_UNSUPPORTED")
        self.assertEqual(parent.classify_failure(b"RuntimeError: host file exposed"),
                         "HOST_FILE_EXPOSED")
        self.assertEqual(parent.classify_failure(b"SECRET_SENTINEL"), "PARENT_CLIENT_FAILED")

    def test_real_parent_config_has_only_five_named_tools_and_two_fixed_destinations(self):
        import gaslux_opencode_isolated_runtime as runtime
        with tempfile.TemporaryDirectory() as tmp:
            config = runtime.isolated_config(Path(tmp), i.trial.COMPACT_CONTEXT)
            self.assertEqual(config["permission"]["*"], "deny")
            self.assertEqual(set(config["permission"]) - {"*", "skill"}, set(i.REQUIRED))
            self.assertEqual(config["mcp"]["gaslux_workspace"]["command"],
                             ["/usr/bin/python3", "-I", "-B", "/opt/relay.py", "mcp"])
            self.assertEqual(config["provider"]["ollama"]["options"]["baseURL"],
                             "http://127.0.0.1:11435/v1")
            self.assertEqual(config["skills"]["paths"], ["/scratch/.opencode/skills"])
            self.assertEqual(config["provider"]["ollama"]["models"]["qwen3.5:9b"]["options"],
                             {"reasoningEffort": "none"})
            self.assertIn("one call at a time", config["agent"]["gaslux-lab"]["prompt"])
            self.assertEqual({p.name for p in (Path(tmp) / ".opencode" / "skills").iterdir()},
                             {i.trial.SKILL})

    def test_skill_preflight_requires_actual_discovery_and_native_ripgrep(self):
        import gaslux_opencode_isolated_runtime as runtime
        from unittest.mock import MagicMock, patch
        with tempfile.TemporaryDirectory() as tmp:
            skill = Path(tmp) / "SKILL.md"
            skill.write_text("---\nname: gaslux-history-reuse\n---\nreviewed skill\n")
            native = {"name": runtime.SKILL_NAME, "location": str(skill),
                      "content": "reviewed skill\n"}
            real_path = Path
            fake_rg = MagicMock()
            fake_rg.is_symlink.return_value = False
            fake_rg.__str__.return_value = "/usr/bin/rg"
            def fixed_path(value):
                return fake_rg if value == "/usr/bin/rg" else real_path(value)
            for scenario in ("valid", "missing_rg", "wrong_location", "wrong_body",
                             "extra_skill", "duplicate", "rg_listing_missing"):
                fake_rg.is_file.return_value = scenario != "missing_rg"
                rows = [dict(native)]
                if scenario == "wrong_location":
                    rows[0]["location"] = "/unexpected/SKILL.md"
                if scenario == "wrong_body":
                    rows[0]["content"] = "unreviewed"
                if scenario == "extra_skill":
                    rows.append({"name": "unexpected"})
                if scenario == "duplicate":
                    rows.append(dict(rows[0]))
                replies = [b"ripgrep 14.1.0\n", json.dumps(rows).encode(),
                           b"" if scenario == "rg_listing_missing" else b"SKILL.md\n"]
                with patch.object(runtime, "Path", side_effect=fixed_path), \
                     patch.object(runtime, "SKILL_PATH", str(skill)), \
                     patch.object(runtime, "SKILL_DIR", tmp), \
                     patch.object(runtime.os, "access", return_value=True), \
                     patch.object(runtime, "preflight_command", side_effect=replies) as command:
                    if scenario == "valid":
                        self.assertTrue(runtime.skill_preflight())
                        self.assertEqual(command.call_count, 3)
                        self.assertEqual(command.call_args.kwargs["cwd"], tmp)
                    else:
                        with self.assertRaisesRegex(RuntimeError, "SKILL_"):
                            runtime.skill_preflight()
                        if scenario == "missing_rg":
                            command.assert_not_called()

    def test_debug_preflight_disables_mcp_in_child_only(self):
        import gaslux_opencode_isolated_runtime as runtime
        from unittest.mock import patch
        with patch.dict(runtime.os.environ, {"PATH": "/usr/bin:/bin"}, clear=True), \
             patch.object(runtime.subprocess, "run", return_value=runtime.subprocess.CompletedProcess(
                 [], 0, b"SKILL.md\n", b"")) as proc:
            self.assertEqual(runtime.preflight_command(["/opt/opencode", "debug", "skill"]),
                             b"SKILL.md\n")
            cfg = json.loads(proc.call_args.kwargs["env"]["OPENCODE_CONFIG_CONTENT"])
            self.assertIs(cfg["mcp"]["gaslux_workspace"]["enabled"], False)
            self.assertNotIn("OPENCODE_CONFIG_CONTENT", runtime.os.environ)
            self.assertEqual(proc.call_args.kwargs["timeout"], runtime.SKILL_PREFLIGHT_TIMEOUT)
        self.assertEqual(parent.classify_failure(b"RuntimeError: SKILL_RIPGREP_MISSING"),
                         "SKILL_RIPGREP_MISSING")

    def test_real_proxy_completion_fails_closed(self):
        import gaslux_opencode_isolated_runtime as runtime
        valid = {"calls": 5, "forwarded": 5, "completed": 5, "denied": 0}
        self.assertTrue(runtime.proxy_complete(valid))
        for change in ({"denied": 1}, {"completed": 4}, {"forwarded": 4},
                       {"calls": 0, "forwarded": 0, "completed": 0}, {"calls": True}):
            self.assertFalse(runtime.proxy_complete({**valid, **change}))

    def test_native_failure_retains_only_validated_partial_operations(self):
        skill = {"type": "tool_use", "part": {"tool": "skill", "state": {
            "status": "completed", "input": {"name": i.trial.SKILL},
            "output": '<skill_content name="' + i.trial.SKILL + '">'}}}
        tool = {"type": "tool_use", "part": {"tool": i.PREFIX + "inspect_task",
                                             "state": {"status": "completed"}}}
        report = {}
        raw = "\n".join(json.dumps(x) for x in (skill, tool,
                  {"type": "tool_use", "part": {"tool": "UNTRUSTED_SENTINEL",
                                               "state": {"status": "completed"}}})).encode()
        with self.assertRaises(ValueError):
            i.native_events(raw, report)
        self.assertEqual(report["native_operations"], ["inspect_task"])
        self.assertEqual(report["native_skills"], [i.trial.SKILL])
        self.assertNotIn("UNTRUSTED_SENTINEL", json.dumps(report))

    def test_product_shadow_binds_exact_source_and_never_mutates_checkout(self):
        import gaslux_opencode_product_shadow as shadow
        with tempfile.TemporaryDirectory() as tmp:
            tree = Path(tmp)
            target = tree / b.factory.TASKS["mint"][0]
            target.parent.mkdir(parents=True)
            target.write_bytes(b"# exact product source\n")
            task = shadow.source_task(tree, "mint", "a" * 40)
            self.assertFalse(task["product_edit_authorized"])
            self.assertEqual(task["source_sha256"], b.factory.sha256(target.read_bytes()))
            bad = {**task, "source_sha256": "0" * 64}
            with self.assertRaisesRegex(ValueError, "SHADOW_SOURCE_CHANGED"):
                shadow.apply_candidate(tree, "mint", bad, correct())
            self.assertEqual(target.read_bytes(), b"# exact product source\n")
            result = shadow.apply_candidate(tree, "mint", task, correct())
            self.assertEqual(result["product_candidate_sha256"], b.factory.sha256(target.read_bytes()))
            with self.assertRaisesRegex(ValueError, "SHADOW_SCOPE_ALREADY_IMPLEMENTED"):
                shadow.source_task(tree, "mint", "a" * 40)

    def test_shadow_rejects_archive_members_outside_contract(self):
        import io
        import tarfile
        from types import SimpleNamespace
        from unittest.mock import patch
        import gaslux_opencode_product_shadow as shadow
        with tempfile.TemporaryDirectory() as tmp:
            for name in ("../escape", ".git/config", "unapproved.py"):
                out = io.BytesIO()
                with tarfile.open(fileobj=out, mode="w") as archive:
                    member = tarfile.TarInfo(name)
                    member.size = 1
                    archive.addfile(member, io.BytesIO(b"x"))
                with patch.object(b.factory, "git", return_value="a" * 40), \
                     patch.object(shadow.subprocess, "run", return_value=SimpleNamespace(stdout=out.getvalue())):
                    with self.assertRaises(ValueError):
                        shadow.read_tree(Path(tmp), "a" * 40, Path(tmp))

    def test_all_six_role_contracts(self):
        for role in b.factory.TASKS:
            with self.subTest(role=role):
                self.assertEqual(b.exhaustive(role, correct(role)), 259)

    def test_proxy_rejects_unknown_historical_tool_calls(self):
        good = {"model": proxy.MODEL, "messages": [
            {"role": "assistant", "content": "", "tool_calls": [
                {"id": "call_1", "type": "function", "function": {
                    "name": "gaslux_workspace_read_candidate", "arguments": "{}"}}]},
            {"role": "tool", "tool_call_id": "call_1", "content": "fixture"}]}
        self.assertEqual(json.loads(proxy.validate_request(json.dumps(good).encode()))["model"], proxy.MODEL)
        import copy
        for name, args, ident in (("bash", "{}", "call_1"),
                                  ("skill", "[]", "call_1"),
                                  ("skill", "{}", "unknown")):
            row = copy.deepcopy(good)
            row["messages"][0]["tool_calls"][0]["function"].update(name=name, arguments=args)
            row["messages"][1]["tool_call_id"] = ident
            with self.assertRaises(ValueError):
                proxy.validate_request(json.dumps(row).encode())

    def test_worker_closes_inherited_descriptors(self):
        rd, wr = os.pipe()
        extra = os.open("/dev/null", os.O_RDONLY)
        pid = os.fork()
        if pid == 0:
            try:
                b.close_worker_descriptors(wr)
                for fd in (0, 1, 2, rd, extra):
                    try:
                        os.fstat(fd)
                    except OSError:
                        continue
                    os.write(wr, b"FAIL")
                    os._exit(1)
                os.write(wr, b"PASS")
            finally:
                os._exit(0)
        os.close(wr)
        os.close(extra)
        try:
            self.assertEqual(os.read(rd, 16), b"PASS")
        finally:
            os.close(rd)
            os.waitpid(pid, 0)

    def test_product_style_normalization_is_bounded_and_revalidates_output(self):
        import gaslux_opencode_product_shadow as shadow
        from unittest.mock import patch
        source = correct("zorin")
        formatted = b.factory.repair_addition("zorin")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tree, deps, work = (root / name for name in ("tree", "deps", "work"))
            for folder in (tree, deps / "bin", work):
                folder.mkdir(parents=True)
            (deps / "bin" / "ruff").touch()
            sentinel = tree / "unchanged.py"
            sentinel.write_bytes(b"# untouched\n")
            for scenario in ("valid", "lint_error", "format_error", "invalid_output"):
                calls = []

                def fake_run(argv, scratch, env, timeout):
                    calls.append(argv)
                    self.assertIn("--ro-bind", argv)
                    self.assertEqual(argv[argv.index("--ro-bind") + 1], str(tree))
                    self.assertEqual(argv[-1], "/scratch/addition.py")
                    self.assertEqual(env, {"PATH": "/usr/bin:/bin"})
                    self.assertEqual(timeout, 60)
                    if "check" in argv:
                        self.assertIn("--no-unsafe-fixes", argv)
                        self.assertEqual((scratch / "addition.py").read_text(), source)
                        return (2 if scenario == "lint_error" else 1), b"", b""
                    (scratch / "addition.py").write_text(
                        "import os\n" if scenario == "invalid_output" else formatted)
                    return (2 if scenario == "format_error" else 0), b"", b""

                with patch.object(shadow.boundary, "sandbox_base", return_value=["bwrap"]), \
                     patch.object(shadow.trial, "bounded_process", side_effect=fake_run):
                    if scenario == "valid":
                        result = shadow.normalize_addition(tree, deps, "zorin", work, source)
                        self.assertEqual(result, formatted)
                        self.assertEqual(b.exhaustive("zorin", result), 259)
                    else:
                        with self.assertRaises(ValueError):
                            shadow.normalize_addition(tree, deps, "zorin", work, source)
                self.assertEqual(len(calls), 1 if scenario == "lint_error" else 2)
                self.assertEqual(sentinel.read_bytes(), b"# untouched\n")
                self.assertEqual(list(work.iterdir()), [])

    def test_product_round_preserves_native_digest_and_rechecks_normalized_bytes(self):
        import gaslux_opencode_product_shadow as shadow
        from unittest.mock import patch
        source = correct("zorin")
        formatted = b.factory.repair_addition("zorin")
        digest = b.factory.sha256(source.encode())
        output_digest = b.factory.sha256(formatted.encode())
        task = {"source_sha256": "a" * 64}
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for scenario in ("valid", "wrong_digest"):
                folder = root / scenario
                folder.mkdir()

                def native(*args, **kwargs):
                    kwargs["accepted_source"].append(source)
                    return {"accepted": True, "candidate_sha256":
                            digest if scenario == "valid" else "0" * 64}

                expected = {"product_candidate_sha256": "b" * 64,
                            "addition_sha256": output_digest}
                with patch.object(shadow, "read_tree"), \
                     patch.object(shadow, "source_task", return_value=task), \
                     patch.object(i, "run", side_effect=native), \
                     patch.object(shadow, "normalize_addition", return_value=formatted) as normalize, \
                     patch.object(shadow, "apply_candidate", return_value=expected) as apply, \
                     patch.object(shadow, "style_check", return_value={"accepted": True}), \
                     patch.object(shadow, "factory_contract", return_value="c" * 64) as verify, \
                     patch.object(shadow, "regression", return_value={"accepted": True}) as regress:
                    args = (None, root, "d" * 40, root, "zorin", 16384, folder, task, None, 1200)
                    if scenario == "wrong_digest":
                        with self.assertRaisesRegex(ValueError, "SHADOW_NATIVE_DIGEST_MISMATCH"):
                            shadow.run_round(*args)
                        normalize.assert_not_called()
                        apply.assert_not_called()
                        verify.assert_not_called()
                        regress.assert_not_called()
                    else:
                        report, feedback = shadow.run_round(*args)
                        self.assertTrue(report["accepted"])
                        self.assertIsNone(feedback)
                        self.assertEqual(report["style_normalization"]["input_sha256"], digest)
                        self.assertEqual(report["style_normalization"]["output_sha256"], output_digest)
                        self.assertEqual(apply.call_args.args[-1], formatted)
                        self.assertEqual(verify.call_args.args[4], formatted)
                        regress.assert_called_once()

    def test_product_repair_retries_only_observed_style_or_test_failure(self):
        import gaslux_opencode_product_shadow as shadow
        source = correct()
        valid = {"stage": "style_and_factory_contract", "style": {"lint": 1, "format": 0}}
        self.assertEqual(shadow.repair_feedback(valid, source)["category"], "STYLE_REJECTED")
        red = {"stage": "candidate_regression", "candidate_regression": {"exit_code": 1, "failed": 2}}
        self.assertEqual(shadow.repair_feedback(red, source)["category"], "REGRESSION_REJECTED")
        for row in ({"stage": "native_iteration"},
                    {"stage": "style_and_factory_contract", "style": {"lint": 2, "format": 0}},
                    {"stage": "candidate_regression", "candidate_regression": {"exit_code": 1, "failed": 0}},
                    {"stage": "candidate_regression", "candidate_regression": {"exit_code": 5, "failed": 0}}):
            self.assertIsNone(shadow.repair_feedback(row, source))

    def test_product_feedback_is_sha_bound_and_cannot_override_scope(self):
        import gaslux_opencode_product_shadow as shadow
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as tmp:
            tree = Path(tmp)
            target = tree / b.factory.TASKS["mint"][0]
            target.parent.mkdir(parents=True)
            target.write_bytes(b"# fixture\n")
            task = shadow.source_task(tree, "mint", "a" * 40)
            feedback = shadow.repair_feedback(
                {"stage": "style_and_factory_contract", "style": {"lint": 1, "format": 0}}, correct())
            with patch.object(i.history, "task_context", return_value={
                    "role_pr_leads": [1], "historical_comparisons": []}):
                row = i.task_for("mint", {**task, "repair_feedback": feedback})
                self.assertEqual(row["repair_feedback"]["category"], "STYLE_REJECTED")
                self.assertFalse(row["product_edit_authorized"])
                with self.assertRaises(ValueError):
                    i.task_for("mint", {**task, "repair_feedback": {**feedback,
                                   "prior_addition_sha256": "0"*64}})
                with self.assertRaises(ValueError):
                    i.task_for("mint", {**task, "merge_authorized": True})

    def test_regression_junit_requires_real_nonempty_matching_cases(self):
        import gaslux_opencode_product_shadow as shadow
        good = b'<testsuites><testsuite tests="2" failures="0" errors="0" skipped="0"><testcase/><testcase/></testsuite></testsuites>'
        self.assertEqual(shadow.regression_counts(good, 0)["passed"], 2)
        self.assertTrue(shadow.regression_counts(good, 0)["accepted"])
        for raw, code in ((good, 1), (b"", 0), (good.replace(b'tests="2"', b'tests="3"'), 0),
                          (good.replace(b'<testcase/>', b'<testcase><failure/></testcase>', 1), 0),
                          (b'<!DOCTYPE x>' + good, 0)):
            self.assertFalse(shadow.regression_counts(raw, code)["accepted"])
        red = good.replace(b'failures="0"', b'failures="1"').replace(
            b'<testcase/>', b'<testcase><failure/></testcase>', 1)
        self.assertEqual(shadow.regression_counts(red, 1)["failed"], 1)
        self.assertFalse(shadow.regression_counts(red, 1)["accepted"])

    def test_operational_routing_preserves_scope_and_repairs(self):
        import gaslux_opencode_factory_worker as worker
        row = {"status": "pending", "role": "zorin", "base": "a"*40,
               "scope": "lifecycle", "task": b.factory.TASKS["zorin"][2]}
        self.assertEqual(worker.route(row), "opencode")
        self.assertEqual(worker.route({"status": "blocked"}), "none")
        self.assertEqual(worker.route({**row, "repair_pr": 395, "repair_head": "b"*40}), "repair")
        self.assertEqual(worker.route({**row, "role": "mint", "scope": b.factory.SCOPE2B_ID,
                                       "task": b.factory.SCOPE2B_TASK}), "direct")
        for change in ({"scope": "arbitrary"}, {"task": "untrusted"},
                       {"repair_pr": 395}, {"base": "main"}):
            with self.assertRaises(ValueError):
                worker.route({**row, **change})

    def test_worker_exact_artifact_roundtrip_and_tamper_rejection(self):
        import gaslux_opencode_factory_worker as worker
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / b.factory.TASKS["mint"][0]
            source.parent.mkdir(parents=True)
            source.write_bytes(b"# baseline\n")
            addition = correct().encode()
            before, after = b.factory.expected_source(root, "mint", addition.decode(), formatted_repair=True)
            report = {"scope": "lifecycle", "composition": "opencode-python-v1", "role": "mint",
                      "base": "a"*40, "target": b.factory.TASKS["mint"][0],
                      "task": b.factory.TASKS["mint"][2], "model": b.factory.MODEL,
                      "model_digest": b.factory.MODEL_DIGEST, "source_sha256": b.factory.sha256(before),
                      "addition_sha256": b.factory.sha256(addition),
                      "candidate_sha256": b.factory.sha256(after)}
            result = {"accepted": True, "product_regressions_run": True,
                      "factory_artifact_contract_verified": True, "role": "mint",
                      "base": "a"*40, "candidate_sha256": report["candidate_sha256"]}
            dest = root / "candidate"
            with patch.object(b.factory, "git", return_value="a"*40):
                worker.export(root, "mint", "a"*40, result,
                              [(addition, json.dumps(report).encode())], dest)
                self.assertEqual(b.factory.verify(root, dest, "mint", "a"*40, execute=False), report)
                self.assertEqual((dest / "addition.py").read_bytes(), addition)
                self.assertEqual(source.read_bytes(), before)
                for change in ({"composition": "unknown"}, {"source_sha256": "0"*64},
                               {"addition_sha256": "0"*64}, {"candidate_sha256": "0"*64}):
                    bad = root / "bad"
                    with self.assertRaises(ValueError):
                        worker.export(root, "mint", "a"*40, result,
                                      [(addition, json.dumps({**report, **change}).encode())], bad)
                    self.assertFalse(bad.exists())

    def test_worker_export_rejects_failed_shadow_without_writing(self):
        import gaslux_opencode_factory_worker as worker
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "candidate"
            with self.assertRaises(ValueError):
                worker.export(Path(tmp), "mint", "a"*40, {"accepted": False}, [], dest)
            self.assertFalse(dest.exists())

    def test_verified_journal_and_independent_final_recheck(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp)
            proof = {key: True for key in i.PROOF_KEYS}
            proof["landlock_abi"] = 4
            w = b.Workspace(state, {"role": "mint"}, sandbox=proof, tester=b.isolated_test)
            events = ["inspect_task", "read_candidate", "run_tests", "replace_candidate", "run_tests"]
            for name in events:
                w.call(name, {"expected_sha256": w.sha, "source": correct()} if
                       name == "replace_candidate" else {})
            result = i.verify_journal(state, events, "mint")
            self.assertEqual(result["functional_cases"], 259)
            with self.assertRaises(ValueError):
                i.verify_journal(state, events[:-1], "mint")


class ComposedWorkerRouteTests(unittest.TestCase):
    def test_supervisor_scopes_use_canonical_worker_not_model(self):
        import gaslux_opencode_factory_worker as worker
        f = worker.factory
        for role, scope, task, authority in (
            ("mint", f.SUPERVISED_TEST_SCOPE, "Add missing persistent lifecycle helper regression",
             "canonical-test-only"),
            ("zorin", f.SUPERVISED_MEDIA_SCOPE, "Add missing pinned release descriptor comparison",
             "canonical-read-only-product"),
        ):
            plan = {"status": "pending", "role": role, "base": "a" * 40, "scope": scope,
                    "task": task, "code_authorized": authority,
                    "installation_authorized": False, "release_eligible": False}
            self.assertEqual(worker.route(plan), "canonical")
            for invalid in ({"task": "arbitrary"}, {"code_authorized": True},
                            {"installation_authorized": True}, {"release_eligible": True},
                            {"repair_pr": 395, "repair_head": "b" * 40}):
                with self.assertRaises(ValueError):
                    worker.route({**plan, **invalid})


if __name__ == "__main__":
    unittest.main()
