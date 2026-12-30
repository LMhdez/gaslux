"""Offline contracts for the exact-dev OpenCode generator and zero-cost router."""

import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import gaslux_opencode_dev_generator as generator
import gaslux_opencode_dev_workspace as workspace
import gaslux_opencode_model_proxy as proxy
import gaslux_opencode_providers as providers
import gaslux_opencode_workspace as broker
import gaslux_opencode_native_dev as native


class FreeRoutes(unittest.TestCase):
    def test_routing_metadata_reorders_eligible_routes_and_expires(self):
        first = providers.Route("zen", "a-free", "example.invalid", "/v1", "secret-a")
        second = providers.Route("openrouter", "b:free", "example.invalid", "/v1", "secret-b")
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "route.json"
            wall, mono = 100000, 100.0
            with (
                patch.dict(os.environ, {"GITHUB_RUN_NUMBER": "1"}),
                patch.object(providers.time, "time", side_effect=lambda: wall),
                patch.object(providers.time, "monotonic", side_effect=lambda: mono),
            ):
                router = providers.Router([first, second], state_path=path)
                router.observe(second, {"accepted": True, "elapsed_seconds": 9.5})
                self.assertEqual(list(router.available()), [second, first])
                self.assertNotIn("secret", path.read_text())
                restored = providers.Router([first, second], state_path=path)
                self.assertEqual(list(restored.available()), [second, first])
                with patch.dict(os.environ, {"GITHUB_RUN_NUMBER": "4"}):
                    self.assertEqual(list(restored.available()), [first, second])
                restored.pause(first, 120)
                restored.reject_route(second)
                restarted = providers.Router([first, second], state_path=path)
                self.assertEqual(list(restarted.available()), [])
                wall += 121
                mono += 121
                self.assertEqual(list(restarted.available()), [first])
                wall += providers.MODEL_COOLDOWN
                mono += providers.MODEL_COOLDOWN
                self.assertEqual(list(restarted.available()), [second, first])
                wall += providers.STATE_TTL
                mono += providers.STATE_TTL
                expired = providers.Router([first, second], state_path=path)
                self.assertEqual(list(expired.available()), [first, second])

    def test_routing_metadata_cannot_admit_unknown_routes_or_invalid_state(self):
        route = providers.Route("zen", "a-free", "example.invalid", "/v1", "secret")
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "route.json"
            for raw in (b"not-json", b"x" * (providers.MAX_ROUTE_STATE + 1),
                        b'{"schema": 1, "saved_at": true, "providers": {}, "models": []}'):
                path.write_bytes(raw)
                router = providers.Router([route], state_path=path)
                self.assertEqual(list(router.available()), [route])
            other = providers.Route("openrouter", "unlisted", "example.invalid", "/v1", "key")
            router = providers.Router([route], state_path=path)
            router.observe(other, {"accepted": True, "elapsed_seconds": 1})
            self.assertEqual(list(router.available()), [route])
            self.assertEqual(router.health, {})
            router.observe(route, {"accepted": False, "elapsed_seconds": 1,
                                   "proxy_diagnostics": {"denial_categories": {"UPSTREAM_QUOTA": 1}}})
            self.assertEqual(router.health, {})

    def test_paid_or_toolless_catalog_entries_are_ineligible(self):
        eligible = {
            "limit": {"context": 200000},
            "capabilities": {"tools": {"supported": True}},
            "cost": {"text": {"input": {"price": 0}, "output": {"price": 0}}},
            "api": {"chat-completions": {"base_url": "https://opencode.ai/inference/openai/v1"}},
        }
        paid = dict(eligible, cost={"text": {"input": {"price": 0.1}, "output": {"price": 0}}})
        zen = dict(
            zip(
                providers.ZEN_MODELS, (eligible, paid, dict(eligible, capabilities={})), strict=True
            )
        )
        router = {
            providers.ROUTER_MODELS[0]: {
                "pricing": {"prompt": "0", "completion": "0"},
                "supported_parameters": ["tools"],
                "context_length": 1048576,
            }
        }
        environment = {"GASLUX_OPENROUTER_FREE_API_KEY": "unit-test-key"}
        routes = providers.routes(
            "cloud",
            environ=environment,
            read_catalog={providers.ZEN_CATALOG: zen, providers.ROUTER_CATALOG: router}.__getitem__,
        )
        self.assertEqual([route.provider for route in routes], ["zen", "openrouter"])
        body, headers = routes[1].request({"model": providers.CLIENT_MODEL, "messages": []})
        self.assertEqual(json.loads(body)["provider"]["max_price"], {"prompt": 0, "completion": 0})
        self.assertEqual(headers["Authorization"], "Bearer unit-test-key")
        self.assertNotIn("unit-test-key", repr(routes[1]))
        self.assertNotIn("models", json.loads(body))

    def test_quota_cooldown_skips_same_provider_and_expires(self):
        first = providers.Route(
            "zen", "a-free", "example.invalid", "/v1/chat/completions", "public"
        )
        second = providers.Route(
            "zen", "b-free", "example.invalid", "/v1/chat/completions", "public"
        )
        local = providers.routes("local")[0]
        router = providers.Router([first, second, local])
        clock = 100.0
        with patch.object(providers.time, "monotonic", side_effect=lambda: clock):
            candidates = router.available()
            self.assertEqual(next(candidates), first)
            router.pause(first, providers.retry_after("30"))
            self.assertEqual(list(candidates), [local])
            clock += 31
            self.assertEqual(list(router.available()), [first, second, local])

    def test_failed_model_does_not_block_alternates_or_repeat_next_gap(self):
        first = providers.Route("openrouter", "a:free", "example.invalid", "/v1", "fixture")
        second = providers.Route("openrouter", "b:free", "example.invalid", "/v1", "fixture")
        router = providers.Router([first, second])
        router.reject_route(first)
        self.assertEqual(list(router.available()), [second])
        self.assertEqual(list(router.available()), [second])

    def test_cloud_token_limit_is_translated_without_increasing_or_relaxing_cost(self):
        for provider in ("gemini", "openrouter"):
            route = providers.Route(provider, "fixture", "example.invalid", "/v1", "key")
            body, _ = route.request({"model": providers.CLIENT_MODEL, "messages": [],
                                     "max_completion_tokens": 384, "max_tokens": 256})
            sent = json.loads(body)
            self.assertEqual(sent["max_tokens"], 256)
            self.assertNotIn("max_completion_tokens", sent)
            if provider == "openrouter":
                self.assertEqual(sent["provider"]["max_price"], {"prompt": 0, "completion": 0})
                self.assertIs(sent["provider"]["require_parameters"], True)

    def test_openrouter_minimal_parameters_keep_scope_and_zero_cost(self):
        route = providers.Route("openrouter", "fixture:free", "example.invalid", "/v1", "key")
        tools = [{"type": "function", "function": {"name": "skill"}}]
        messages = [{"role": "user", "content": "fixture"}]
        row = {"model": providers.CLIENT_MODEL, "messages": messages, "tools": tools,
               "tool_choice": "auto", "stream": True, "stream_options": {"include_usage": True},
               "max_tokens": 256, "max_completion_tokens": 384, "parallel_tool_calls": False,
               "reasoning_effort": "none", "temperature": 0, "seed": 1, "stop": ["fixture"]}
        sent = json.loads(route.request(row)[0])
        self.assertEqual(set(sent), {"model", "messages", "tools", "stream", "max_tokens", "provider"})
        self.assertEqual(sent["tools"], tools)
        self.assertEqual(sent["messages"], messages)
        self.assertEqual(sent["max_tokens"], 256)
        self.assertEqual(sent["provider"], {"max_price": {"prompt": 0, "completion": 0},
                                            "require_parameters": True})
        self.assertEqual(json.loads(route.request(dict(row, tool_choice="required"))[0])["tool_choice"],
                         "required")

    def test_gemini_signatures_are_session_local_and_exact_call_bound(self):
        call = {"id": "function-call-1", "type": "function",
                "function": {"name": "skill", "arguments": '{"name":"gaslux-history-reuse"}'}}
        signed = {**call, "extra_content": {"google": {"thought_signature": "opaque123=="}}}
        row = {"choices": [{"index": 0, "message": {"tool_calls": [signed]}, "finish_reason": "tool_calls"}]}
        cache = proxy.GeminiSignatures()
        raw = json.dumps(row).encode()
        proxy.validate_response("application/json", raw)
        cache.capture("application/json", raw, {"skill"})
        history = {"messages": [{"role": "assistant", "tool_calls": [json.loads(json.dumps(call))]}]}
        self.assertEqual(cache.restore(history)["messages"][0]["tool_calls"][0], signed)
        for changed in ({**call, "id": "another"}, {**call, "function": {"name": "skill", "arguments": "{}"}}):
            clean = {"messages": [{"role": "assistant", "tool_calls": [changed]}]}
            self.assertNotIn("extra_content", cache.restore(clean)["messages"][0]["tool_calls"][0])
        clean = {"messages": [{"role": "assistant", "tool_calls": [call]}]}
        self.assertNotIn("extra_content", proxy.GeminiSignatures().restore(clean)["messages"][0]["tool_calls"][0])
        # Client-supplied metadata is still rejected by the original proxy gate.
        with self.assertRaises(ValueError):
            proxy.validate_request(json.dumps({"model": providers.CLIENT_MODEL, "messages": [
                {"role": "assistant", "tool_calls": [signed]}]}).encode(),
                model=providers.CLIENT_MODEL, tools={"skill"})

    def test_gemini_stream_signature_reassembles_fragmented_arguments(self):
        first = {"choices": [{"index": 0, "delta": {"tool_calls": [
            {"index": 0, "id": "call-1", "type": "function",
             "function": {"name": "skill", "arguments": '{"name":'},
             "extra_content": {"google": {"thought_signature": "signature=="}}}
        ]}, "finish_reason": None}]}
        second = {"choices": [{"index": 0, "delta": {"tool_calls": [
            {"index": 0, "function": {"arguments": '"fixture"}'}}
        ]}, "finish_reason": "tool_calls"}]}
        raw = ("data: " + json.dumps(first) + "\n\ndata: " + json.dumps(second) + "\n\ndata: [DONE]\n\n").encode()
        proxy.validate_response("text/event-stream", raw)
        cache = proxy.GeminiSignatures()
        cache.capture("text/event-stream", raw, {"skill"})
        call = {"id": "call-1", "type": "function", "function": {"name": "skill", "arguments": '{"name": "fixture"}'}}
        result = cache.restore({"messages": [{"role": "assistant", "tool_calls": [call]}]})
        self.assertEqual(result["messages"][0]["tool_calls"][0]["extra_content"],
                         {"google": {"thought_signature": "signature=="}})

    def test_http_diagnostics_only_expose_fixed_categories(self):
        for status, message, expected in ((400, "missing thought_signature SECRET", "thought_signature"),
                                          (404, "no endpoints SECRET", "endpoint_unavailable"),
                                          (404, "No endpoints found that satisfy the max price SECRET", "endpoint_price_filter"),
                                          (404, "No endpoints found matching required parameters SECRET", "endpoint_parameter_filter"),
                                          (404, "No endpoints found matching data policy SECRET", "endpoint_data_policy"),
                                          (429, "SECRET", "quota"),
                                          (400, "unknown SECRET", "request_rejected")):
            self.assertEqual(proxy.upstream_error_kind(status, json.dumps({"error": {"message": message}}).encode()),
                             expected)
        self.assertEqual(proxy.upstream_error_kind(400, b"not-json"), "request_rejected")

    def test_local_context_preserves_unique_results_and_call_ids(self):
        raw = "source text\n" * 100
        messages = [
            {"role": "system", "content": raw},
            {"role": "assistant", "content": "", "reasoning_content": "repeated thinking",
             "tool_calls": [{"id": "a", "type": "function", "function": {"name": "read", "arguments": "{}"}}]},
            {"role": "tool", "tool_call_id": "a", "content": raw},
            {"role": "tool", "tool_call_id": "b", "content": raw},
            {"role": "tool", "tool_call_id": "c", "content": raw + "different"},
        ]
        body, _ = providers.routes("local")[0].request({"model": providers.CLIENT_MODEL, "messages": messages})
        compact = json.loads(body)["messages"]
        self.assertEqual(compact[0], messages[0])
        self.assertEqual(compact[1]["tool_calls"], messages[1]["tool_calls"])
        self.assertNotIn("reasoning_content", compact[1])
        self.assertEqual(compact[2], messages[2])
        self.assertEqual(compact[3]["tool_call_id"], "b")
        self.assertIn("Exact duplicate", compact[3]["content"])
        self.assertEqual(compact[4], messages[4])
        self.assertIn("reasoning_content", messages[1])

    def test_ollama_output_limit_is_forwarded_using_the_supported_field(self):
        route = providers.routes("local")[0]
        base = {"model": providers.CLIENT_MODEL, "messages": [{"role": "user", "content": "fixture"}],
                "stream": True}
        for limits, expected in (({}, 1024), ({"max_tokens": 512}, 512),
                                 ({"max_completion_tokens": 384}, 384),
                                 ({"max_tokens": 512, "max_completion_tokens": 384}, 384),
                                 ({"max_tokens": 256, "max_completion_tokens": 384}, 256)):
            with self.subTest(limits=limits):
                raw = json.dumps({**base, **limits}).encode()
                checked = proxy.validate_request(raw, model=providers.CLIENT_MODEL,
                                                 max_output=1024, ollama_output=True)
                body, _ = route.request(json.loads(checked))
                sent = json.loads(body)
                self.assertEqual(sent["max_tokens"], expected)
                self.assertNotIn("max_completion_tokens", sent)
                self.assertEqual(sent["stream_options"], {"include_usage": True})
                self.assertEqual(sent["reasoning_effort"], "none")
        for limits in ({"max_completion_tokens": 1025}, {"max_tokens": True},
                       {"max_tokens": 1025, "max_completion_tokens": 128}):
            with self.assertRaisesRegex(ValueError, "OUTPUT_LIMIT"):
                proxy.validate_request(json.dumps({**base, **limits}).encode(),
                                       model=providers.CLIENT_MODEL, max_output=1024, ollama_output=True)
        # Cloud routing retains its original parameter semantics.
        cloud = json.loads(proxy.validate_request(
            json.dumps({**base, "max_completion_tokens": 384}).encode(),
            model=providers.CLIENT_MODEL, max_output=1024))
        self.assertEqual(cloud["max_completion_tokens"], 384)
        self.assertNotIn("max_tokens", cloud)

    def test_usage_receipt_never_exposes_untrusted_response_text(self):
        usage = {"prompt_tokens": 2300, "completion_tokens": 90, "private_text": "sentinel"}
        result = {"choices": [{"index": 0, "message": {"content": "private"},
                               "finish_reason": "stop"}], "usage": usage}
        expected = {"prompt_tokens": 2300, "completion_tokens": 90}
        self.assertEqual(proxy.validate_response("application/json", json.dumps(result).encode()), expected)
        finish = {"choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]}
        final = {"choices": [], "usage": usage}
        sse = ("data: " + json.dumps(finish) + "\n\ndata: " + json.dumps(final)
               + "\n\ndata: [DONE]\n\n").encode()
        self.assertEqual(proxy.validate_response("text/event-stream", sse), expected)
        self.assertIsNone(proxy.usage_counts({"usage": {"prompt_tokens": True, "completion_tokens": 1}}))
        with self.assertRaisesRegex(ValueError, "SSE_MISSING_DONE"):
            proxy.validate_response("text/event-stream", sse.removesuffix(b"data: [DONE]\n\n"))

    def test_openrouter_repeated_terminal_usage_is_provider_bound(self):
        for reason in ("stop", "tool_calls", "length"):
            with self.subTest(reason=reason):
                choice = {"index": 0, "delta": {"role": "assistant", "content": ""},
                          "finish_reason": reason, "native_finish_reason": reason}
                terminal = {"id": "gen-fixture", "choices": [choice]}
                accounting = {**terminal, "usage": {"prompt_tokens": 12, "completion_tokens": 3}}

                def stream(*rows, done=True):
                    result = "".join("data: " + json.dumps(row) + "\n\n" for row in rows)
                    return (result + ("data: [DONE]\n\n" if done else "")).encode()

                raw = stream(terminal, accounting)
                receipt = {}
                self.assertEqual(proxy.validate_response("text/event-stream", raw,
                                 provider="openrouter", receipt=receipt),
                                 {"prompt_tokens": 12, "completion_tokens": 3})
                self.assertEqual(receipt, {"finish_reason": reason})
                for provider in (None, "gemini", "ollama"):
                    with self.assertRaisesRegex(ValueError, "SSE_AFTER_FINISH"):
                        proxy.validate_response("text/event-stream", raw, provider=provider)
                for bad_choice in (
                    {**choice, "delta": {"content": "new output"}},
                    {**choice, "delta": {"tool_calls": []}},
                    {**choice, "delta": {"reasoning": "new output"}},
                    {**choice, "delta": {"role": "user"}},
                    {**choice, "finish_reason": "content_filter"},
                    {**choice, "native_finish_reason": "different"},
                    {**choice, "error": {"message": "failed"}},
                ):
                    with self.assertRaisesRegex(ValueError, "SSE_AFTER_FINISH"):
                        proxy.validate_response("text/event-stream",
                            stream(terminal, {**accounting, "choices": [bad_choice]}),
                            provider="openrouter")
                for bad_frame in (
                    {**accounting, "id": "different"},
                    {**accounting, "usage": {"prompt_tokens": True, "completion_tokens": 3}},
                    terminal,
                ):
                    with self.assertRaisesRegex(ValueError, "SSE_AFTER_FINISH"):
                        proxy.validate_response("text/event-stream", stream(terminal, bad_frame),
                                                provider="openrouter")
                with self.assertRaisesRegex(ValueError, "SSE_AFTER_FINISH"):
                    proxy.validate_response("text/event-stream",
                        stream(terminal, accounting, accounting), provider="openrouter")
                with self.assertRaisesRegex(ValueError, "SSE_MISSING_DONE"):
                    proxy.validate_response("text/event-stream",
                        stream(terminal, accounting, done=False), provider="openrouter")
                with self.assertRaisesRegex(ValueError, "RESPONSE_OBJECT"):
                    proxy.validate_response("text/event-stream",
                        stream(terminal, {**accounting, "error": {"code": 429}}),
                        provider="openrouter")

    def test_response_finish_reason_is_not_confused_with_transport_completion(self):
        for reason in ("length", "tool_calls", "stop"):
            receipt = {}
            row = {"choices": [{"index": 0, "message": {}, "finish_reason": reason}]}
            proxy.validate_response("application/json", json.dumps(row).encode(), receipt=receipt)
            self.assertEqual(receipt, {"finish_reason": reason})
            chunk = {"choices": [{"index": 0, "delta": {}, "finish_reason": reason}]}
            sse = ("data: " + json.dumps(chunk) + "\n\ndata: [DONE]\n\n").encode()
            receipt = {}
            proxy.validate_response("text/event-stream", sse, receipt=receipt)
            self.assertEqual(receipt, {"finish_reason": reason})
            receipt = {}
            with self.assertRaisesRegex(ValueError, "SSE_MISSING_DONE"):
                proxy.validate_response("text/event-stream", sse.removesuffix(b"data: [DONE]\n\n"),
                                        receipt=receipt)
            self.assertEqual(receipt, {})

    def test_proxy_accepts_only_alias_and_admitted_tools(self):
        raw = {
            "model": providers.CLIENT_MODEL,
            "messages": [{"role": "user", "content": "fixture"}],
            "tools": [{"type": "function", "function": {"name": "gaslux_workspace_search_source"}}],
        }
        names = {"gaslux_workspace_search_source"}
        self.assertEqual(
            json.loads(
                proxy.validate_request(
                    json.dumps(raw).encode(),
                    model=providers.CLIENT_MODEL,
                    tools=names,
                    max_output=4096,
                )
            )["max_tokens"],
            4096,
        )
        raw["model"] = "paid-model"
        with self.assertRaisesRegex(ValueError, "REQUEST_SCOPE"):
            proxy.validate_request(
                json.dumps(raw).encode(), model=providers.CLIENT_MODEL, tools=names
            )
        raw["model"] = providers.CLIENT_MODEL
        raw["tools"][0]["function"]["name"] = "bash"
        with self.assertRaisesRegex(ValueError, "TOOLS_SCOPE"):
            proxy.validate_request(
                json.dumps(raw).encode(), model=providers.CLIENT_MODEL, tools=names
            )


class NativeWorkspace(unittest.TestCase):
    def test_shared_sandbox_remounts_tmp_readonly_and_redirects_temp(self):
        with patch.object(native.boundary, "BWRAP") as bwrap:
            bwrap.is_file.return_value = True
            bwrap.is_symlink.return_value = False
            args = native.boundary.sandbox_base()
        offset = args.index("--tmpfs")
        self.assertEqual(args[offset:offset + 4],
                         ["--tmpfs", "/tmp", "--remount-ro", "/tmp"])
        for name in ("TMPDIR", "TMP", "TEMP"):
            offset = args.index(name)
            self.assertEqual(args[offset - 1:offset + 2], ["--setenv", name, "/scratch"])

    @unittest.skipUnless(sys.platform == "linux" and Path("/usr/bin/bwrap").is_file(),
                         "requires Linux Bubblewrap")
    def test_shared_sandbox_tmp_is_readonly_and_tempfiles_stay_in_scratch(self):
        try:
            native.boundary.namespace_preflight()
        except native.boundary.BoundaryFailure as error:
            if str(error) == "BWRAP_NAMESPACE_DENIED":
                self.skipTest("Bubblewrap user namespaces unavailable")
            raise
        with tempfile.TemporaryDirectory(dir=".") as temp:
            scratch = Path(temp).resolve()
            code = (
                "import os,tempfile; "
                "assert os.statvfs('/tmp').f_flag & os.ST_RDONLY; "
                "assert not os.access('/tmp', os.W_OK); "
                "f=tempfile.NamedTemporaryFile(); "
                "assert f.name.startswith('/scratch/'); f.write(b'ok'); f.flush()"
            )
            result = subprocess.run(
                native.boundary.sandbox_base() + [
                    "--bind", str(scratch), "/scratch",
                    "/usr/bin/python3", "-I", "-B", "-c", code,
                ], capture_output=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_native_tmp_mount_is_isolated_and_refuses_existing_destination(self):
        with tempfile.TemporaryDirectory(dir=".") as temp:
            root = Path(temp)
            scratch = root / "scratch"
            scratch.mkdir()
            mount = native.native_tmp_mount(root, scratch)
            self.assertEqual(mount, ["--ro-bind", str(root / "native-readonly-tmp"), "/tmp"])
            self.assertTrue((scratch / "home" / "tmp").is_dir())
            self.assertEqual(list((root / "native-readonly-tmp").iterdir()), [])
        with tempfile.TemporaryDirectory(dir=".") as temp:
            root = Path(temp)
            scratch = root / "scratch"
            scratch.mkdir()
            (root / "native-readonly-tmp").mkdir()
            with self.assertRaises(FileExistsError):
                native.native_tmp_mount(root, scratch)
        with tempfile.TemporaryDirectory(dir=".") as temp:
            root = Path(temp).resolve()
            scratch = root / "scratch"
            scratch.mkdir()
            target = root / "outside"
            target.mkdir()
            try:
                (root / "native-readonly-tmp").symlink_to(target, target_is_directory=True)
            except OSError:
                return
            with self.assertRaises(FileExistsError):
                native.native_tmp_mount(root, scratch)
            self.assertEqual(list(target.iterdir()), [])

    def test_native_tmp_preflight_rejects_writable_or_redirected_paths(self):
        runtime = native.runtime
        location = "/scratch/home/tmp"
        with patch.dict(os.environ, {"TMPDIR": location}), \
             patch.object(runtime.os, "ST_RDONLY", 1, create=True), \
             patch.object(runtime.os, "statvfs", return_value=SimpleNamespace(f_flag=1),
                          create=True) as flags, \
             patch.object(runtime.os.path, "realpath", side_effect=lambda path: path) as realpath, \
             patch.object(runtime.os.path, "isdir", return_value=True) as isdir, \
             patch.object(runtime.os, "access", return_value=True) as access:
            runtime.native_tmp_preflight()
            flags.return_value = SimpleNamespace(f_flag=0)
            with self.assertRaisesRegex(RuntimeError, "NATIVE_TMP_POLICY_INVALID"):
                runtime.native_tmp_preflight()
            flags.return_value = SimpleNamespace(f_flag=1)
            realpath.side_effect = lambda path: "/elsewhere" if path == location else path
            with self.assertRaisesRegex(RuntimeError, "NATIVE_TMP_POLICY_INVALID"):
                runtime.native_tmp_preflight()
            realpath.side_effect = lambda path: path
            isdir.return_value = False
            with self.assertRaisesRegex(RuntimeError, "NATIVE_TMP_POLICY_INVALID"):
                runtime.native_tmp_preflight()
            isdir.return_value = True
            access.return_value = False
            with self.assertRaisesRegex(RuntimeError, "NATIVE_TMP_POLICY_INVALID"):
                runtime.native_tmp_preflight()
            access.return_value = True
            flags.side_effect = OSError("private detail")
            with self.assertRaisesRegex(RuntimeError, "^NATIVE_TMP_POLICY_INVALID$"):
                runtime.native_tmp_preflight()
        with patch.dict(os.environ, {"TMPDIR": "/tmp"}):
            with self.assertRaisesRegex(RuntimeError, "NATIVE_TMP_POLICY_INVALID"):
                runtime.native_tmp_preflight()

    def test_native_launcher_passes_readonly_tmp_and_private_temp_environment(self):
        route = providers.Route("ollama", providers.LOCAL_MODEL, "127.0.0.1",
                                "/v1/chat/completions", "", timeout=1)
        task = {"task": {"id": "test", "editable": ["test.py"], "test": "test.py",
                         "target": "product.py"}}
        model = SimpleNamespace(
            calls=0, forwarded=0, completed=0, denied=0, denial_categories={},
            inference_seconds=[], token_usage=[], request_bytes=[], request_components=[],
            response_bytes=[], output_limits=[], finish_reasons=[])
        manager = MagicMock()
        with tempfile.TemporaryDirectory(dir=".") as temp:
            root = Path(temp).resolve()
            source = root / "source"
            source.mkdir()
            session = root / "session"
            session.mkdir()
            manager.__enter__.side_effect = lambda: ((session / "model.sock").touch(), model)[1]
            with patch.object(native.os, "geteuid", return_value=1000, create=True), \
                 patch.object(native.os, "readlink", return_value="host-namespace"), \
                 patch.object(native.boundary, "namespace_preflight"), \
                 patch.object(native.boundary, "sandbox_base", return_value=["bwrap", "--tmpfs", "/tmp"]), \
                 patch.object(native.broker, "landlock_abi"), \
                 patch.object(native, "consumer_read_range", return_value=None), \
                 patch.object(native, "prompt_for", return_value="prompt"), \
                 patch.object(native, "native_config", return_value={"model": "fixture"}), \
                 patch.object(native.proxy, "ModelServer", return_value=manager), \
                 patch.object(native.threading, "Thread") as thread, \
                 patch.object(native.trial, "bounded_process", side_effect=ValueError("STOP")) as process:
                thread.return_value.is_alive.return_value = False
                with self.assertRaisesRegex(ValueError, "^STOP$"):
                    native.run_native(Path("binary"), None, route, task, source, session, {}, 30)
            argv = process.call_args.args[0]
            offset = argv.index("--ro-bind")
            self.assertEqual(argv[offset:offset + 3],
                             ["--ro-bind", str(session / "native-readonly-tmp"), "/tmp"])
            for name in ("TMPDIR", "TMP", "TEMP"):
                offset = argv.index(name)
                self.assertEqual(argv[offset - 1:offset + 2],
                                 ["--setenv", name, "/scratch/home/tmp"])

    def test_native_tmp_refusal_precedes_skill_and_legacy_path_is_unchanged(self):
        runtime = native.runtime
        data = {"namespaces": {}, "protected_paths": [], "native": True}
        with patch.object(runtime.socket, "create_connection", side_effect=OSError()), \
             patch.object(runtime, "native_tmp_preflight",
                          side_effect=RuntimeError("NATIVE_TMP_POLICY_INVALID")) as temporary, \
             patch.object(runtime, "skill_preflight", side_effect=RuntimeError("SKILL_STOP")) as skill:
            with self.assertRaisesRegex(RuntimeError, "^NATIVE_TMP_POLICY_INVALID$"):
                runtime.namespace_launch(data, "prompt")
            skill.assert_not_called()
            temporary.assert_called_once_with()
            temporary.reset_mock()
            with self.assertRaisesRegex(RuntimeError, "^SKILL_STOP$"):
                runtime.namespace_launch(dict(data, native=False), "prompt")
            temporary.assert_not_called()

    @unittest.skipUnless(sys.platform == "linux" and Path("/usr/bin/bwrap").is_file(),
                         "requires Linux Bubblewrap")
    def test_native_tmp_mount_linux_readonly_and_writable_rejected(self):
        try:
            native.boundary.namespace_preflight()
        except native.boundary.BoundaryFailure as error:
            if str(error) == "BWRAP_NAMESPACE_DENIED":
                self.skipTest("Bubblewrap user namespaces unavailable")
            raise
        with tempfile.TemporaryDirectory(dir=".") as temp:
            root = Path(temp).resolve()
            scratch = root / "scratch"
            scratch.mkdir()
            mount = native.native_tmp_mount(root, scratch)
            base = native.boundary.sandbox_base() + [
                "--bind", str(scratch), "/scratch", "--dir", "/opt",
                "--ro-bind", str(Path(native.runtime.__file__).resolve()), "/opt/relay.py",
                "--setenv", "TMPDIR", "/scratch/home/tmp", "--chdir", "/scratch",
            ]
            command = ["/usr/bin/python3", "-I", "-B", "-c",
                       "import runpy; runpy.run_path('/opt/relay.py')['native_tmp_preflight']()"]
            ok = subprocess.run(base + mount + command, capture_output=True, timeout=30)
            self.assertEqual(ok.returncode, 0, ok.stderr)
            denied = subprocess.run(base + ["--tmpfs", "/tmp"] + command,
                                    capture_output=True, timeout=30)
            self.assertNotEqual(denied.returncode, 0)
            self.assertIn(b"NATIVE_TMP_POLICY_INVALID", denied.stderr)

    def task(self):
        return {"id": "test-gap", "editable": ["assets/live/gaslux_demo.py", "auto_tests/tests/test_demo.py"],
                "target": "assets/live/gaslux_demo.py", "test": "auto_tests/tests/test_demo.py",
                "instructions": "Add tested read-only behavior."}

    def fixture(self, root):
        for name in ("assets/live/gaslux_demo.py", "auto_tests/tests/test_demo.py", "untouched.py"):
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("old\n")
        return native.snapshot(root)

    def test_native_permissions_and_scope(self):
        task = self.task()
        with tempfile.TemporaryDirectory() as temp:
            config = native.native_config(Path(temp), task)
            self.assertEqual(config["$schema"], "https://opencode.ai/config.json")
            self.assertEqual((Path(temp) / ".opencode" / ".gitignore").read_text(),
                             "node_modules\npackage.json\npackage-lock.json\nbun.lock\n.gitignore")
        self.assertEqual(config["mcp"], {})
        self.assertEqual(config["permission"]["*"], "deny")
        self.assertEqual(config["permission"]["external_directory"], "deny")
        self.assertEqual(config["permission"]["edit"]["untouched.py"] if "untouched.py" in config["permission"]["edit"]
                         else config["permission"]["edit"]["*"], "deny")
        self.assertEqual(config["permission"]["edit"]["scratch/project/assets/live/gaslux_demo.py"], "allow")
        self.assertEqual(config["permission"]["bash"], {"*": "deny", native.test_command(task): "allow"})

    def test_local_stages_are_single_file_and_ordered(self):
        test = "auto_tests/tests/test_q4os_calamares_adapter.py"
        task = dict(self.task(), id=native.Q4OS_TASK, target=native.Q4OS_CONSUMER,
                    test=test, editable=[test, native.Q4OS_CONSUMER, native.Q4OS_ADAPTER])
        stages = native.local_stages(task)
        self.assertEqual([s["editable"] for s in stages],
                         [[native.Q4OS_ADAPTER], [native.Q4OS_CONSUMER], [test]])
        self.assertEqual([s["stage_test"] for s in stages], [False, False, True])
        self.assertNotIn("Run exactly:", native.prompt_for(stages[0], True))
        self.assertIn("8-4-4-4-12", native.prompt_for(stages[0], True))
        self.assertIn("filePath /scratch/project/" + native.Q4OS_ADAPTER,
                      native.prompt_for(stages[0], True))
        self.assertTrue(stages[-1]["controller_test"])
        self.assertNotIn("Run exactly:", native.prompt_for(stages[-1], True))
        self.assertIn("controller executes all tests independently", native.prompt_for(stages[-1], True))
        self.assertIn("filePath /scratch/project/" + test, native.prompt_for(stages[-1], True))
        with tempfile.TemporaryDirectory() as temp:
            test_config = native.native_config(Path(temp), stages[-1])
        for tool in ("read", "glob", "grep", "bash"):
            self.assertEqual(test_config["permission"][tool], "deny")
        with tempfile.TemporaryDirectory() as temp:
            config = native.native_config(Path(temp), stages[0])
        self.assertEqual(config["permission"]["bash"], "deny")
        for tool in ("read", "glob", "grep"):
            self.assertEqual(config["permission"][tool], "deny")
        with tempfile.TemporaryDirectory() as temp:
            consumer = native.native_config(Path(temp), stages[1])
        self.assertEqual(consumer["permission"]["read"]["*"], "deny")
        self.assertEqual(consumer["permission"]["read"][native.Q4OS_CONSUMER], "allow")
        self.assertEqual(config["agent"]["gaslux-lab"]["steps"], native.STAGE_STEPS)
        self.assertEqual(native.OUTPUT, 1536)
        with self.assertRaisesRegex(ValueError, "NATIVE_STAGE_SCOPE"):
            native.local_stages(dict(task, editable=[test, native.Q4OS_CONSUMER]))

    def test_registered_consumer_read_is_exact_function_range(self):
        import gaslux_functional_contracts as functional

        for row in functional.SPECS.values():
            with self.subTest(task=row["task"]), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                consumer = root / row["consumer"]
                consumer.parent.mkdir(parents=True)
                content = ("# unrelated\n" * 100
                           + f"def {row['function']}(*, value):\n"
                           + "    return {'writeAuthorized': False}\n\n"
                           + "# trailing unrelated source\n" * 100)
                consumer.write_text(content)
                task = dict(self.task(), id=row["task"], target=row["consumer"],
                            test=row["test"], editable=sorted(functional.paths(row)),
                            instructions=functional.instructions(row))
                stages = native.local_stages(task)
                self.assertIsNone(native.consumer_read_range(stages[0], root))
                self.assertEqual(native.consumer_read_range(stages[1], root), (101, 2))
                prompt = native.prompt_for(dict(stages[1], consumer_read_range=(101, 2)), True)
                self.assertIn("offset=101 and limit=2", prompt)
                self.assertIn("smallest exact unique text replacements", prompt)
                self.assertEqual(consumer.read_text(), content)
                with self.assertRaisesRegex(ValueError, "NATIVE_STAGE_SCOPE"):
                    native.consumer_read_range(dict(stages[1], editable=[row["adapter"]]), root)
                consumer.write_text("def other():\n    pass\n")
                with self.assertRaisesRegex(ValueError, "NATIVE_BASELINE_SCOPE"):
                    native.consumer_read_range(stages[1], root)

    def test_mint_prompt_prioritizes_exact_keys_and_literal_membership(self):
        import gaslux_functional_contracts as functional

        row = functional.SPECS["mint-live-installer-integration"]
        task = dict(self.task(), id=row["task"], target=row["consumer"], test=row["test"],
                    editable=sorted(functional.paths(row)), instructions=functional.instructions(row))
        stage = native.local_stages(task)[0]
        prompt = native.prompt_for(dict(stage, correction="AST_ATTRIBUTE_SCOPE"), True)
        self.assertIn("set(metadata) != {'kernel', 'initrd'}", prompt)
        self.assertIn("metadata['kernel']", prompt)
        self.assertIn("no regex or method calls are needed", prompt)

    def test_registered_contracts_use_controller_tests_and_narrow_native_tools(self):
        import gaslux_functional_contracts as functional

        for task_id, row in functional.SPECS.items():
            task = dict(self.task(), id=task_id, target=row["consumer"], test=row["test"],
                        editable=sorted(functional.paths(row)), instructions=functional.instructions(row))
            stages = native.local_stages(task)
            self.assertEqual([s["editable"] for s in stages],
                             [[row["adapter"]], [row["consumer"]], [row["test"]]])
            for stage in stages:
                with self.subTest(task=task_id, stage=stage["stage"]), tempfile.TemporaryDirectory() as temp:
                    config = native.native_config(Path(temp), stage)
                    self.assertEqual(config["permission"]["bash"], "deny")
                    self.assertEqual(config["permission"]["glob"], "deny")
                    self.assertEqual(config["permission"]["grep"], "deny")
                    self.assertNotIn("Run exactly:", native.prompt_for(stage, True))
                    if stage["stage"] == 2:
                        self.assertEqual(config["permission"]["read"][row["consumer"]], "allow")
                    else:
                        self.assertEqual(config["permission"]["read"], "deny")
            self.assertTrue(stages[-1]["controller_test"])
            self.assertIn("controller executes all tests independently", native.prompt_for(stages[-1], True))
            self.assertIn("trusted contract rejected", native.prompt_for(
                dict(stages[0], correction="REGISTERED_CONTRACT_RED"), True))
            with self.assertRaisesRegex(ValueError, "NATIVE_STAGE_SCOPE"):
                native.local_stages(dict(task, editable=[row["adapter"], row["test"]]))

    def test_registered_checkpoint_checks_actual_model_edits_and_never_publishes_oracle_consumer(self):
        import ast
        import gaslux_functional_contracts as functional

        for row in functional.SPECS.values():
            with self.subTest(task=row["task"]), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                source = root / "source"
                original = (
                    f"def {row['function']}(*, x):\n    return {{'writeAuthorized': False}}\n"
                    if row["direct"] else
                    f"def {row['function']}(*, x):\n    result = {{'writeAuthorized': False}}\n    return result\n"
                )
                consumer = source / row["consumer"]
                consumer.parent.mkdir(parents=True)
                consumer.write_text(original)
                helper = f"def {row['helper']}(metadata):\n    return 0\n"
                expected = ast.unparse(functional.expected_consumer(row, original))
                proposals = {row["adapter"]: helper}
                seen = []

                def oracle(spec, product, scratch):
                    self.assertEqual(spec, row)
                    self.assertEqual((product / row["adapter"]).read_text(), helper)
                    self.assertEqual((product / row["consumer"]).read_text(), expected)
                    self.assertFalse((product / row["test"]).exists())
                    seen.append(product)
                    return True

                with patch.object(functional, "check_diagnosis", side_effect=lambda *args: "PASS" if oracle(*args) else "ORACLE_BEHAVIOR") as check:
                    self.assertEqual(generator.registered_checkpoint(row, 1, proposals, source, root), "PASS")
                    self.assertEqual(set(proposals), {row["adapter"]})
                    self.assertEqual(generator.registered_checkpoint(
                        row, 2, {**proposals, row["consumer"]: expected}, source, root), "PASS")
                    self.assertEqual(generator.registered_checkpoint(
                        row, 2, {**proposals, row["consumer"]: expected.replace("False", "True")},
                        source, root), "CONSUMER_SCOPE")
                    self.assertEqual(check.call_count, 2)
                self.assertEqual(consumer.read_text(), original)
                self.assertTrue(all(not path.exists() for path in seen))

    def test_stage_checkpoint_stops_on_failed_independent_contract(self):
        test = "auto_tests/tests/test_q4os_calamares_adapter.py"
        task = dict(self.task(), id=native.Q4OS_TASK, target=native.Q4OS_CONSUMER,
                    test=test, editable=[test, native.Q4OS_CONSUMER, native.Q4OS_ADAPTER])
        route = providers.Route("ollama", providers.LOCAL_MODEL, "127.0.0.1",
                                "/v1/chat/completions", "", timeout=providers.LOCAL_CALL_TIMEOUT)
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "source"
            source.mkdir()
            result = {}
            with patch.object(native, "run_native", return_value={native.Q4OS_ADAPTER: "x = 1\n"}) as run, \
                 patch.object(generator.resolver, "_validate_merged_bytes"), \
                 patch.object(native, "q4os_check", return_value="RED"):
                with self.assertRaisesRegex(ValueError, "NATIVE_STAGE_CONTRACT"):
                    generator.staged_native(None, None, route, {"task": task}, source, root, 120, result)
            self.assertEqual(run.call_count, 1)
            self.assertFalse(result["stages"][0]["accepted"])
            self.assertFalse((source / native.Q4OS_ADAPTER).exists())

    def test_checkpoint_roundtrip_and_repair_revalidate_exact_prefix(self):
        test = "auto_tests/tests/test_q4os_calamares_adapter.py"
        task = dict(self.task(), id=native.Q4OS_TASK, base="a" * 40, target=native.Q4OS_CONSUMER,
                    test=test, editable=[test, native.Q4OS_CONSUMER, native.Q4OS_ADAPTER],
                    upstream={"file": "pinned"})
        bundle = {"task": task, "references": {"pinned": "verified upstream"}}
        route = providers.Route("ollama", providers.LOCAL_MODEL, "127.0.0.1",
                                "/v1/chat/completions", "", timeout=providers.LOCAL_CALL_TIMEOUT)
        adapter = {native.Q4OS_ADAPTER: "def root_uuid(partitions): return None\n"}
        consumer = {native.Q4OS_CONSUMER: "x = 2\n"}
        stage = native.local_stages(task)[0]
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            cache = root / "cache"
            source = root / "source"
            source.mkdir()
            with patch.dict(os.environ, {"GASLUX_CHECKPOINT_DIR": str(cache)}):
                file = generator.checkpoint_file(bundle, stage)
                binding = generator.checkpoint_binding(bundle, stage, route, {})
                generator.save_checkpoint(file, binding, adapter)
                self.assertEqual(generator.load_checkpoint(file, binding), adapter)
                self.assertIsNone(generator.load_checkpoint(file, dict(binding, base="b" * 40)))
                self.assertIsNone(generator.load_checkpoint(file, dict(binding, prefix="b" * 64)))
                row = json.loads(file.read_text())
                row["updates"][native.Q4OS_ADAPTER] += "# changed\n"
                file.write_text(json.dumps(row))
                self.assertIsNone(generator.load_checkpoint(file, binding))
                generator.save_checkpoint(file, binding, adapter)
                result = {}
                session = root / "session"
                session.mkdir()
                with patch.object(native, "run_native", side_effect=[adapter, adapter, consumer, {test: "x = 3\n"}]) as run, \
                     patch.object(native, "q4os_check", side_effect=["RED_VALID_ROOT", "RED_DUPLICATE", "PASS", "PASS"]), \
                     patch.object(generator, "candidate_tests", return_value={
                         "status": "PASS", "diagnosis": "fixture", "cases": 5}):
                    actual = generator.staged_native(None, None, route, bundle, source, session, 120, result)
                self.assertEqual(set(actual), set(task["editable"]))
                self.assertEqual(run.call_count, 4)
                self.assertEqual(run.call_args_list[1].args[3]["task"]["correction"], "RED_DUPLICATE")
                self.assertIn("Two root entries", native.prompt_for(run.call_args_list[1].args[3]["task"], True))
                self.assertTrue(all(row["accepted"] for row in result["stages"]))
                self.assertEqual(result["stages"][0]["attempts"][0]["origin"], "cache_revalidated")
                self.assertFalse((source / native.Q4OS_ADAPTER).exists())
                session2 = root / "session2"
                session2.mkdir()
                with patch.object(native, "run_native", return_value={test: "x = 3\n"}) as run, \
                     patch.object(native, "q4os_check", return_value="PASS") as check, \
                     patch.object(generator, "candidate_tests", return_value={
                         "status": "PASS", "diagnosis": "fixture", "cases": 5}):
                    result2 = {}
                    generator.staged_native(None, None, route, bundle, source, session2, 120, result2)
                self.assertEqual(run.call_count, 1)
                self.assertEqual(check.call_count, 2)
                self.assertEqual([x["origin"] for x in result2["stages"]],
                                 ["cache_revalidated", "cache_revalidated", "native"])

    def test_registered_intermediate_cache_is_task_bound_and_revalidated(self):
        import gaslux_functional_contracts as functional
        route = providers.Route("ollama", providers.LOCAL_MODEL, "127.0.0.1",
                                "/v1/chat/completions", "", timeout=providers.LOCAL_CALL_TIMEOUT)
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            cache = root / "cache"
            source = root / "source"
            source.mkdir()
            with patch.dict(os.environ, {"GASLUX_CHECKPOINT_DIR": str(cache)}):
                observed = set()
                for task_id, row in functional.SPECS.items():
                    task = dict(self.task(), id=task_id, base="a"*40, target=row["consumer"],
                                test=row["test"], editable=sorted(functional.paths(row)),
                                upstream={"file": "pinned", "license": "MIT"})
                    bundle = {"task": task, "references": {"pinned": "verified upstream"}}
                    stages = native.local_stages(task)
                    self.assertIsNone(generator.checkpoint_file(bundle, stages[2]))
                    self.assertEqual(native.stage_output(stages[0]), native.OUTPUT)
                    self.assertEqual(native.stage_output(stages[2]), native.REGISTERED_TEST_OUTPUT)
                    self.assertEqual(native.REGISTERED_TEST_OUTPUT, 2048)
                    self.assertIn("from " + Path(row["adapter"]).stem + " import " + row["helper"],
                                  native.prompt_for(stages[2], True))
                    first = {row["adapter"]: "x = 1\n"}
                    second = {row["consumer"]: "x = 2\n"}
                    for stage, edits, prefix in ((stages[0], first, {}), (stages[1], second, first)):
                        file = generator.checkpoint_file(bundle, stage)
                        self.assertNotIn(file, observed)
                        observed.add(file)
                        binding = generator.checkpoint_binding(bundle, stage, route, prefix)
                        generator.save_checkpoint(file, binding, edits)
                        self.assertEqual(generator.load_checkpoint(file, binding), edits)
                        self.assertIsNone(generator.load_checkpoint(file, dict(binding, task="different")))
                        self.assertIsNone(generator.load_checkpoint(file, dict(binding, controller="different")))
                        self.assertIsNone(generator.load_checkpoint(file, dict(binding, upstream_identity="different")))
                    session = root / task_id
                    session.mkdir()
                    with patch.object(native, "run_native", return_value={row["test"]: "x = 3\n"}) as run, \
                         patch.object(generator, "registered_checkpoint", return_value="PASS") as check, \
                         patch.object(generator, "candidate_tests", return_value={
                             "status": "PASS", "diagnosis": "fixture", "cases": 5}):
                        result = {}
                        actual = generator.staged_native(None, None, route, bundle, source, session, 120, result)
                    self.assertEqual(run.call_count, 1)
                    self.assertEqual(check.call_count, 2)
                    self.assertEqual([x["origin"] for x in result["stages"]],
                                     ["cache_revalidated", "cache_revalidated", "native"])
                    self.assertEqual(set(actual), set(task["editable"]))
                self.assertEqual(len(observed), 6)

    def test_stage_feedback_is_fixed_and_exact_binding_only(self):
        import gaslux_functional_contracts as functional

        row = functional.SPECS["hop-shrink-integration"]
        task = dict(self.task(), id=row["task"], base="a" * 40, target=row["consumer"],
                    test=row["test"], editable=sorted(functional.paths(row)),
                    upstream={"file": "pinned", "license": "MIT"})
        bundle = {"task": task, "references": {"pinned": "verified upstream"}}
        route = providers.routes("local")[0]
        stage = native.local_stages(task)[0]
        binding = generator.checkpoint_binding(bundle, stage, route, {})
        allowed = generator.feedback_codes(task, stage)
        with tempfile.TemporaryDirectory() as temp:
            with patch.dict(os.environ, {"GASLUX_CHECKPOINT_DIR": temp}):
                path = generator.feedback_file(bundle, stage)
                generator.save_feedback(path, binding, "AST_ATTRIBUTE_SCOPE", allowed)
                self.assertEqual(generator.load_feedback(path, binding, allowed), "AST_ATTRIBUTE_SCOPE")
                self.assertIsNone(generator.load_feedback(path, dict(binding, base="b" * 40), allowed))
                self.assertIsNone(generator.load_feedback(path, dict(binding, model="other"), allowed))
                self.assertIsNone(generator.load_feedback(path, dict(binding, prefix="c" * 64), allowed))
                old = path.read_bytes()
                generator.save_feedback(path, binding, "arbitrary model response", allowed)
                self.assertEqual(path.read_bytes(), old)
                path.write_bytes(b"x" * 1025)
                self.assertIsNone(generator.load_feedback(path, binding, allowed))

    def test_bounded_repair_history_is_backward_compatible_and_exact(self):
        import gaslux_functional_contracts as functional

        row = functional.SPECS["hop-shrink-integration"]
        task = dict(self.task(), id=row["task"], base="a" * 40, target=row["consumer"],
                    test=row["test"], editable=sorted(functional.paths(row)),
                    upstream={"file": "pinned", "license": "MIT"})
        bundle = {"task": task, "references": {"pinned": "verified upstream"}}
        stage = native.local_stages(task)[0]
        binding = generator.checkpoint_binding(bundle, stage, providers.routes("local")[0], {})
        allowed = generator.feedback_codes(task, stage)
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "feedback.json"
            generator.save_cache_row(path, {"schema": 1, "binding": generator.feedback_binding(binding),
                                            "diagnosis": "AST_ATTRIBUTE_SCOPE"})
            self.assertEqual(generator.load_feedback_history(path, binding, allowed),
                             ("AST_ATTRIBUTE_SCOPE",))
            sequence = ["HOP_BOUNDS", "AST_ATTRIBUTE_SCOPE"] * 4
            for diagnosis in sequence:
                generator.save_feedback(path, binding, diagnosis, allowed)
            expected = tuple(sequence[-6:])
            self.assertEqual(generator.load_feedback_history(path, binding, allowed), expected)
            self.assertEqual(generator.load_feedback(path, binding, allowed), expected[-1])
            self.assertEqual(generator.load_feedback_history(
                path, dict(binding, prefix="b" * 64), allowed), ())
            self.assertEqual(generator.load_feedback_history(
                path, dict(binding, controller="c" * 64), allowed), ())
            old = path.read_bytes()
            generator.save_feedback(path, binding, "untrusted exception text", allowed)
            self.assertEqual(path.read_bytes(), old)
            for history in (["HOP_BOUNDS"] * 7, ["HOP_BOUNDS", "unknown"], [True], "HOP_BOUNDS"):
                generator.save_cache_row(path, {"schema": 2, "binding": generator.feedback_binding(binding),
                                                "history": history})
                self.assertEqual(generator.load_feedback_history(path, binding, allowed), ())

    def test_repair_strategy_is_fixed_for_all_registered_metadata_tasks(self):
        import gaslux_functional_contracts as functional

        tasks = [dict(self.task(), id=row["task"], target=row["consumer"], test=row["test"],
                      editable=sorted(functional.paths(row)), instructions=functional.instructions(row))
                 for row in functional.SPECS.values()]
        q4os_test = "auto_tests/tests/test_q4os_calamares_adapter.py"
        tasks.append(dict(self.task(), id=native.Q4OS_TASK, target=native.Q4OS_CONSUMER,
                          test=q4os_test, editable=[q4os_test, native.Q4OS_CONSUMER, native.Q4OS_ADAPTER]))
        for task in tasks:
            with self.subTest(task=task["id"]):
                stage = native.local_stages(task)[-1]
                self.assertEqual(native.repair_strategy(stage), "baseline")
                once = dict(stage, correction="TEST_IMPORT", correction_history=["TEST_IMPORT"])
                self.assertEqual(native.repair_strategy(once), "targeted")
                cumulative = dict(stage, correction="TEST_ASSERTION",
                                  correction_history=["TEST_IMPORT", "TEST_ASSERTION"])
                self.assertEqual(native.repair_strategy(cumulative), "cumulative")
                prompt = native.prompt_for(cumulative, True)
                self.assertIn(native.TEST_FEEDBACK["TEST_IMPORT"], prompt)
                self.assertIn(native.TEST_FEEDBACK["TEST_ASSERTION"], prompt)
                repeated = dict(stage, correction="TEST_ASSERTION",
                                correction_history=["TEST_ASSERTION", "TEST_IMPORT", "TEST_ASSERTION"])
                self.assertEqual(native.repair_strategy(repeated), "reconstruct")
                self.assertIn("rebuild only the test file", native.prompt_for(repeated, True))
                for history in (["untrusted text", "TEST_ASSERTION"], ["TEST_IMPORT"], [True],
                                ["TEST_ASSERTION"] * 7):
                    with self.assertRaisesRegex(ValueError, "NATIVE_STAGE_SCOPE"):
                        native.prompt_for(dict(repeated, correction_history=history), True)

    def test_reviewed_migration_registry_is_explicit_and_never_admits_final_tests(self):
        binding = {"task": "cachyos-archiso-integration", "base": "a" * 40, "stage": 1}
        self.assertIsNone(generator.reviewed_checkpoint_controller(binding))
        with patch.dict(generator.REVIEWED_CHECKPOINT_MIGRATIONS,
                        {(binding["task"], binding["base"], 1): "b" * 64}):
            self.assertEqual(generator.reviewed_checkpoint_controller(binding), "b" * 64)
            for changed in ({"stage": 2}, {"stage": 3}, {"stage": True}, {"base": "c" * 40},
                            {"task": "other"}):
                self.assertIsNone(generator.reviewed_checkpoint_controller(dict(binding, **changed)))

    def test_metadata_fixture_matrix_distinguishes_valid_values_and_invalid_groups(self):
        import gaslux_functional_contracts as functional

        # Execute only the trusted fixture definitions, with test doubles.
        namespace = {}
        exec(functional.METADATA_HELPER_CHECK, namespace)
        diagnose = namespace["metadata_helper_diagnosis"]
        for task_id in sorted(functional.METADATA_TASKS):
            valid, groups = functional.metadata_fixtures(task_id)

            def passing(value):
                for fixture, expected in valid:
                    if type(value) is dict and value == fixture:
                        return expected
                raise ValueError("fixture refusal")

            with self.subTest(task=task_id):
                self.assertIsNone(diagnose(passing, valid, groups))
                self.assertEqual(diagnose(lambda value: None, valid, groups), "METADATA_VALID")
                self.assertGreaterEqual(len(valid), 10)
                for category, fixtures in groups:
                    self.assertTrue(fixtures)
                    bad = fixtures[0]

                    def wrongly_accepted(value):
                        if type(value) is type(bad) and value == bad:
                            return None
                        return passing(value)

                    def unexpected_exception(value):
                        if type(value) is type(bad) and value == bad:
                            raise TypeError("private diagnostic")
                        return passing(value)

                    self.assertEqual(diagnose(wrongly_accepted, valid, groups), category)
                    self.assertEqual(diagnose(unexpected_exception, valid, groups), category)
                row = functional.SPECS[task_id]
                source = functional.program(row)
                compile(source, "<trusted fixture contract>", "exec")
                self.assertTrue(source.endswith(functional.ORACLE))
                self.assertIn("metadata_helper_diagnosis", source)
                self.assertNotIn("hop_helper_diagnosis", source)

    def test_metadata_rejection_markers_are_fixed_and_never_grant_pass(self):
        import gaslux_functional_contracts as functional

        hop = functional.SPECS["hop-shrink-integration"]
        for task_id in functional.METADATA_TASKS:
            row = functional.SPECS[task_id]
            task = dict(self.task(), id=task_id, target=row["consumer"], test=row["test"],
                        editable=sorted(functional.paths(row)), instructions=functional.instructions(row))
            stage = native.local_stages(task)[0]
            for diagnosis, hint in functional.METADATA_FEEDBACK.items():
                marker = ("GASLUX_METADATA_RED_" + diagnosis + "\n").encode()
                self.assertEqual(functional.classify_oracle_result(row, 43, b"", marker), diagnosis)
                self.assertIn(diagnosis, generator.feedback_codes(task, stage))
                self.assertIn(hint, native.prompt_for(dict(stage, correction=diagnosis), True))
                for spec, code, stdout, stderr in (
                    (hop, 43, b"", marker),
                    (row, 0, b"", marker),
                    (row, 43, b"private text", marker),
                    (row, 43, b"", marker + b"private text"),
                    (row, 42, b"", marker),
                ):
                    result = functional.classify_oracle_result(spec, code, stdout, stderr)
                    self.assertNotIn(result, functional.METADATA_FEEDBACK)
                    self.assertNotEqual(result, "PASS")

    def test_hop_helper_diagnostics_distinguish_fixed_fixture_failures(self):
        import gaslux_functional_contracts as functional

        # Execute only the trusted fixture definitions, with test doubles.
        namespace = {}
        exec(functional.HOP_HELPER_CHECK, namespace)
        diagnose = namespace["hop_helper_diagnosis"]
        geometry = {"currentBytes": 8192, "minimumBytes": 4096,
                    "targetBytes": 6144, "alignmentBytes": 512}

        def passing(value):
            if type(value) is not dict or any(type(v) is not int for v in value.values()):
                raise ValueError("fixture refusal")
            if value == geometry:
                return 2048
            if value == dict(geometry, targetBytes=4096):
                return 4096
            raise ValueError("fixture refusal")

        self.assertIsNone(diagnose(passing))
        self.assertEqual(diagnose(lambda value: None), "HOP_VALID")
        self.assertEqual(diagnose(lambda value: 2048.0), "HOP_VALID")
        for diagnosis, bad in (
            ("HOP_INPUT", None),
            ("HOP_KEYS", dict(geometry, extra=1)),
            ("HOP_TYPES", dict(geometry, targetBytes=True)),
            ("HOP_BOUNDS", dict(geometry, minimumBytes=0)),
            ("HOP_ALIGNMENT", dict(geometry, alignmentBytes=768)),
        ):
            with self.subTest(diagnosis=diagnosis):
                def unexpected(value):
                    if value == bad:
                        raise TypeError("private exception text")
                    return passing(value)

                def wrongly_accepted(value):
                    return 0 if value == bad else passing(value)

                self.assertEqual(diagnose(unexpected), diagnosis)
                self.assertEqual(diagnose(wrongly_accepted), diagnosis)

    def test_hop_diagnostic_markers_cannot_grant_acceptance(self):
        import gaslux_functional_contracts as functional

        row = functional.SPECS["hop-shrink-integration"]
        mint = functional.SPECS["mint-live-installer-integration"]
        for diagnosis in functional.HOP_FEEDBACK:
            marker = ("GASLUX_HOP_RED_" + diagnosis + "\n").encode()
            self.assertEqual(functional.classify_oracle_result(row, 43, b"", marker), diagnosis)
            for spec, code, stdout, stderr in (
                (row, 0, b"", marker),
                (row, 43, b"private text", marker),
                (row, 43, b"", marker + b"private text"),
                (mint, 43, b"", marker),
                (row, 42, b"", marker),
            ):
                result = functional.classify_oracle_result(spec, code, stdout, stderr)
                self.assertNotIn(result, functional.HOP_FEEDBACK)
                self.assertNotEqual(result, "PASS")
        self.assertNotEqual(functional.classify_oracle_result(
            row, 43, b"GASLUX_FUNCTIONAL_CONTRACT_PASS\n", b""), "PASS")
        self.assertEqual(functional.classify_oracle_result(
            row, 0, b"GASLUX_FUNCTIONAL_CONTRACT_PASS\n", b""), "PASS")
        self.assertTrue(functional.program(row).endswith(functional.ORACLE))
        self.assertNotIn("hop_helper_diagnosis", functional.program(mint))

    def test_hop_feedback_is_specific_and_admitted_by_existing_cache(self):
        import gaslux_functional_contracts as functional

        row = functional.SPECS["hop-shrink-integration"]
        task = dict(self.task(), id=row["task"], target=row["consumer"], test=row["test"],
                    editable=sorted(functional.paths(row)), instructions=functional.instructions(row))
        stage = native.local_stages(task)[0]
        self.assertTrue(set(functional.HOP_FEEDBACK) <= generator.feedback_codes(task, stage))
        for diagnosis, hint in functional.HOP_FEEDBACK.items():
            prompt = native.prompt_for(dict(stage, correction=diagnosis), True)
            self.assertIn(hint, prompt)
        self.assertIn("reject missing or extra keys before accessing them", native.prompt_for(stage, True))

    def test_fixed_q4os_diagnostics_do_not_accept_arbitrary_stdout(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for code, out, expected in ((43, b"GASLUX_Q4OS_RED_DUPLICATE\n", "RED_DUPLICATE"),
                                        (43, b"private text\n", "RED"),
                                        (0, b"GASLUX_Q4OS_RED_DUPLICATE\n", "RED"),
                                        (0, b"GASLUX_Q4OS_CONTRACT_PASS\n", "PASS"),
                                        (42, b"", "MISSING_CONTRACT")):
                with patch.object(native.boundary, "sandbox_base", return_value=[]), \
                     patch.object(native.trial, "bounded_process", return_value=(code, out, b"")):
                    self.assertEqual(native.q4os_check(root, root, helper_only=True), expected)

    def test_rejected_unittest_observations_do_not_claim_zero_cases_or_pass(self):
        for code, stderr, outcome, reported in (
            (1, b"FAIL: test_one\nRan 5 tests in 0.001s\nFAILED (failures=1)\n",
             "CLASSIFIED_FAILURE", 5),
            (0, b"Ran 5 tests in 0.001s\nOK (skipped=1)\n", "REPORT_NOT_ACCEPTED", 5),
            (1, b"unclassified error\n", "UNCLASSIFIED_FAILURE", None),
            (-9, b"Ran 5 tests in 0.001s\n", "PROCESS_INTERRUPTED", 5),
            (1, b"Ran 0 tests in 0.001s\n", "CLASSIFIED_FAILURE", 0),
            (1, b"Ran 5 tests in 0.001s\nRan 6 tests in 0.001s\n",
             "UNCLASSIFIED_FAILURE", None),
        ):
            with self.subTest(outcome=outcome, reported=reported):
                self.assertEqual(generator.rejected_test_observation(code, stderr),
                                 {"outcome": outcome, "reported_cases": reported})

    def test_unittest_rejection_categories_are_fixed_and_never_grant_pass(self):
        for code, stderr, expected in (
            (1, b"ImportError: private text\n", "TEST_IMPORT"),
            (1, b"ModuleNotFoundError: private text\n", "TEST_IMPORT"),
            (1, b"IndentationError: private text\n", "TEST_SYNTAX"),
            (1, b"SyntaxError: private text\n", "TEST_SYNTAX"),
            (1, b"FAIL: test_fixture\nAssertionError: private text\n", "TEST_ASSERTION"),
            (1, b"ERROR: test_fixture\nTypeError: private text\n", "TEST_RUNTIME"),
            (0, b"Ran 0 tests in 0.000s\n\nOK\n", "TEST_DISCOVERY"),
            (1, b"arbitrary untrusted text\n", "TEST_UNCLASSIFIED"),
            (-9, b"ImportError: private text\n", None),
        ):
            with self.subTest(expected=expected):
                self.assertEqual(generator.test_repair_diagnosis(code, stderr), expected)

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "source"
            source.mkdir()
            test = "auto_tests/tests/test_fixture.py"
            task = {"test": test, "editable": [test]}
            with patch.object(generator.resolver, "_validate_merged_bytes"), \
                 patch.object(generator.boundary, "sandbox_base", return_value=[]), \
                 patch.object(generator.trial, "bounded_process",
                              return_value=(1, b"PASS", b"ImportError: private text\n")):
                red = generator.candidate_tests({test: "x = 1\n"}, task, source, root)
            self.assertEqual(red["status"], "RED")
            self.assertEqual(red["cases"], 0)
            self.assertEqual(red["repair_diagnosis"], "TEST_IMPORT")
            self.assertEqual(red["observation"], {"outcome": "CLASSIFIED_FAILURE", "reported_cases": None})
            with patch.object(generator.resolver, "_validate_merged_bytes"), \
                 patch.object(generator.boundary, "sandbox_base", return_value=[]), \
                 patch.object(generator.trial, "bounded_process",
                              return_value=(0, b"", b"Ran 5 tests in 0.001s\n\nOK\n")):
                green = generator.candidate_tests({test: "x = 1\n"}, task, source, root)
            self.assertEqual(green["status"], "PASS")
            self.assertEqual(green["cases"], 5)

    def test_backlog_investigation_revalidates_product_and_only_regenerates_test(self):
        import gaslux_functional_contracts as functional

        row = functional.SPECS["cachyos-archiso-integration"]
        task = dict(self.task(), id=row["task"], base="a" * 40,
                    target=row["consumer"], test=row["test"],
                    editable=sorted(functional.paths(row)))
        seeds = {row["adapter"]: "x = 1\n", row["consumer"]: "x = 2\n"}
        bundle = {"task": task, "references": {},
                  "investigation": {"seeds": seeds, "diagnosis": "TEST_UNCLASSIFIED"}}
        tests = {row["test"]: "x = 3\n"}
        route = providers.routes("local")[0]
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "source"
            source.mkdir()
            for approved in (True, False):
                session = root / ("green" if approved else "red")
                session.mkdir()
                result = {}
                with (
                    patch.object(native, "run_native", return_value=tests) as run,
                    patch.object(generator, "registered_checkpoint",
                                 return_value="PASS" if approved else "AST_NODE_SCOPE") as check,
                    patch.object(generator, "candidate_tests", return_value={
                        "status": "PASS", "diagnosis": "BEHAVIORAL_TESTS_PASSED", "cases": 5}),
                    patch.object(generator, "checkpoint_file") as cache,
                ):
                    if approved:
                        actual = generator.staged_native(None, None, route, bundle, source, session, 120, result)
                        self.assertEqual(actual, {**seeds, **tests})
                        self.assertEqual(check.call_count, 2)
                        run.assert_called_once()
                        self.assertEqual(run.call_args.args[3]["task"]["correction"], "TEST_UNCLASSIFIED")
                        self.assertEqual(run.call_args.args[3]["task"]["editable"], [row["test"]])
                    else:
                        with self.assertRaisesRegex(ValueError, "NATIVE_STAGE_CONTRACT"):
                            generator.staged_native(None, None, route, bundle, source, session, 120, result)
                        run.assert_not_called()
                    cache.assert_not_called()

    def test_compatible_checkpoint_proposal_requires_current_source_context(self):
        import gaslux_functional_contracts as functional

        row = functional.SPECS["cachyos-archiso-integration"]
        task = dict(self.task(), id=row["task"], base="a" * 40,
                    target=row["consumer"], test=row["test"],
                    editable=sorted(functional.paths(row)),
                    upstream={"file": "pinned", "license": "MIT"})
        bundle = {"task": task, "references": {"pinned": "verified upstream",
                                               row["consumer"]: "current source"}}
        stage = native.local_stages(task)[0]
        route = providers.routes("local")[0]
        binding = generator.checkpoint_binding(bundle, stage, route, {})
        old = dict(binding, base="b" * 40, controller="c" * 64)
        edits = {row["adapter"]: "x = 1\n"}
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "checkpoint.json"
            generator.save_checkpoint(path, old, edits)
            self.assertIsNone(generator.load_checkpoint(path, binding))
            self.assertEqual(generator.load_compatible_checkpoint_proposal(path, binding),
                             (edits, old))
            for changed in ({"reference_digest": "d" * 64}, {"prefix": "e" * 64},
                            {"contract": "f" * 64}, {"stage": 3},
                            {"model_digest": "0" * 64}, {"task": "other"}):
                self.assertIsNone(generator.load_compatible_checkpoint_proposal(
                    path, dict(binding, **changed)))
            generator.save_checkpoint(path, {key: value for key, value in old.items()
                                             if key != "reference_digest"}, edits)
            self.assertIsNone(generator.load_compatible_checkpoint_proposal(path, binding))

    def test_syntax_rejection_retries_from_last_accepted_prefix(self):
        import gaslux_functional_contracts as functional

        row = functional.SPECS["cachyos-archiso-integration"]
        task = dict(self.task(), id=row["task"], base="a" * 40,
                    target=row["consumer"], test=row["test"],
                    editable=sorted(functional.paths(row)),
                    upstream={"file": "pinned", "license": "MIT"})
        bundle = {"task": task, "references": {"pinned": "verified upstream"}}
        route = providers.routes("local")[0]
        first = {row["adapter"]: "x = 1\n"}
        second = {row["consumer"]: "x = 2\n"}
        tests = {row["test"]: "x = 3\n"}
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "source"
            source.mkdir()
            session = root / "session"
            session.mkdir()
            with patch.dict(os.environ, {"GASLUX_CHECKPOINT_DIR": str(root / "cache")}):
                result = {}
                with patch.object(native, "run_native", side_effect=[
                    {row["adapter"]: "x = (\n"}, first, second, tests]) as run, \
                     patch.object(generator, "registered_checkpoint", return_value="PASS") as check, \
                     patch.object(generator, "candidate_tests", return_value={
                         "status": "PASS", "diagnosis": "BEHAVIORAL_TESTS_PASSED", "cases": 5}):
                    actual = generator.staged_native(None, None, route, bundle, source, session, 120, result)
                self.assertEqual(actual, {**first, **second, **tests})
                self.assertEqual(check.call_count, 2)
                self.assertEqual(run.call_args_list[1].args[3]["task"]["correction"], "STAGE_SYNTAX")
                self.assertEqual(result["stages"][0]["attempts"][0]["diagnosis"], "STAGE_SYNTAX")
                self.assertFalse(result["stages"][0]["attempts"][0]["accepted"])

    def test_metadata_controller_transition_keeps_all_other_bindings_and_final_test_fence(self):
        import gaslux_functional_contracts as functional

        row = functional.SPECS["cachyos-archiso-integration"]
        task = dict(self.task(), id=row["task"], base="a" * 40,
                    target=row["consumer"], test=row["test"],
                    editable=sorted(functional.paths(row)),
                    upstream={"file": "pinned", "license": "MIT"})
        bundle = {"task": task, "references": {"pinned": "verified upstream"}}
        route = providers.routes("local")[0]
        stages = native.local_stages(task)
        first = {row["adapter"]: "x = 1\n"}
        second = {row["consumer"]: "x = 2\n"}
        test_updates = {row["test"]: "x = 3\n"}
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            cache = root / "cache"
            source = root / "source"
            source.mkdir()
            session = root / "session"
            session.mkdir()
            with patch.dict(os.environ, {"GASLUX_CHECKPOINT_DIR": str(cache)}):
                for stage, edits, prefix in ((stages[0], first, {}), (stages[1], second, first)):
                    file = generator.checkpoint_file(bundle, stage)
                    binding = generator.checkpoint_binding(bundle, stage, route, prefix)
                    old = dict(binding, controller=generator.PREVIOUS_METADATA_CONTROLLER)
                    generator.save_checkpoint(file, old, edits)
                    self.assertIsNone(generator.load_checkpoint(file, binding))
                    self.assertEqual(generator.load_metadata_transition(file, binding), edits)
                    for changed in ({"base": "b" * 40}, {"task": "other"}, {"stage": 3},
                                    {"prefix": "c" * 64}, {"contract": "d" * 64},
                                    {"model": "other"}, {"upstream_identity": "other"}):
                        self.assertIsNone(generator.load_metadata_transition(file, dict(binding, **changed)))
                result = {}
                with patch.object(native, "run_native", return_value=test_updates) as run, \
                     patch.object(generator, "registered_checkpoint", return_value="PASS") as check, \
                     patch.object(generator, "candidate_tests", side_effect=[
                         {"status": "RED", "diagnosis": "BEHAVIORAL_TESTS_FAILED", "cases": 0,
                          "repair_diagnosis": "TEST_UNCLASSIFIED"},
                         {"status": "PASS", "diagnosis": "BEHAVIORAL_TESTS_PASSED", "cases": 5}]):
                    actual = generator.staged_native(None, None, route, bundle, source, session, 120, result)
                self.assertEqual(actual, {**first, **second, **test_updates})
                self.assertEqual(check.call_count, 2)
                self.assertEqual(run.call_count, 2)
                self.assertEqual(run.call_args.args[3]["task"]["correction"], "TEST_UNCLASSIFIED")
                self.assertEqual(result["stages"][0]["attempts"][0]["previous_controller"],
                                 generator.PREVIOUS_METADATA_CONTROLLER)
                self.assertIn(native.TEST_FEEDBACK["TEST_UNCLASSIFIED"],
                              native.prompt_for(dict(stages[2], correction="TEST_UNCLASSIFIED"), True))

    def test_previous_hop_checkpoints_require_exact_binding_and_revalidation(self):
        import gaslux_functional_contracts as functional

        row = functional.SPECS["hop-shrink-integration"]
        task = dict(self.task(), id=row["task"], base=generator.HOP_PREVIOUS_BASE,
                    target=row["consumer"], test=row["test"],
                    editable=sorted(functional.paths(row)),
                    upstream={"file": "pinned", "license": "MIT"})
        bundle = {"task": task, "references": {"pinned": "verified upstream"}}
        route = providers.routes("local")[0]
        stages = native.local_stages(task)
        first = {row["adapter"]: "x = 1\n"}
        second = {row["consumer"]: "x = 2\n"}
        tests = {row["test"]: "x = 3\n"}
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            cache = root / "cache"
            source = root / "source"
            source.mkdir()
            session = root / "session"
            session.mkdir()
            with patch.dict(os.environ, {"GASLUX_CHECKPOINT_DIR": str(cache)}):
                for stage, edits, prefix in ((stages[0], first, {}), (stages[1], second, first)):
                    file = generator.checkpoint_file(bundle, stage)
                    binding = generator.checkpoint_binding(bundle, stage, route, prefix)
                    old = dict(binding, controller=generator.HOP_PREVIOUS_CONTROLLER)
                    generator.save_checkpoint(file, old, edits)
                    self.assertIsNone(generator.load_checkpoint(file, binding))
                    self.assertEqual(generator.load_reviewed_checkpoint(file, binding), edits)
                    for changed in ({"base": "b" * 40}, {"task": "other"}, {"stage": 3},
                                    {"prefix": "c" * 64}, {"contract": "d" * 64},
                                    {"model": "other"}, {"upstream_identity": "other"}):
                        self.assertIsNone(generator.load_reviewed_checkpoint(
                            file, dict(binding, **changed)))
                result = {}
                with patch.object(native, "run_native", return_value=tests) as run, \
                     patch.object(generator, "registered_checkpoint", return_value="PASS") as check, \
                     patch.object(generator, "candidate_tests", side_effect=[
                         {"status": "RED", "diagnosis": "BEHAVIORAL_TESTS_FAILED", "cases": 0,
                          "repair_diagnosis": "TEST_IMPORT"},
                         {"status": "PASS", "diagnosis": "BEHAVIORAL_TESTS_PASSED", "cases": 5}]):
                    actual = generator.staged_native(None, None, route, bundle, source, session, 120, result)
                self.assertEqual(actual, {**first, **second, **tests})
                self.assertEqual(check.call_count, 2)
                self.assertEqual(run.call_count, 2)
                self.assertEqual(run.call_args.args[3]["task"]["correction"], "TEST_IMPORT")
                self.assertEqual(run.call_args.args[3]["task"]["correction_history"], ("TEST_IMPORT",))
                self.assertEqual(result["stages"][2]["attempts"][1]["repair_strategy"], "targeted")
                self.assertIn("TEST_IMPORT", generator.feedback_codes(task, stages[2]))
                self.assertIn(native.TEST_FEEDBACK["TEST_IMPORT"],
                              native.prompt_for(dict(stages[2], correction="TEST_IMPORT"), True))
                for stage, edits, prefix in ((stages[0], first, {}), (stages[1], second, first)):
                    file = generator.checkpoint_file(bundle, stage)
                    binding = generator.checkpoint_binding(bundle, stage, route, prefix)
                    self.assertEqual(generator.load_checkpoint(file, binding), edits)
                    self.assertEqual(result["stages"][stage["stage"] - 1]["attempts"][0]["origin"],
                                     "cache_revalidated")

                # A red current oracle must remove the old checkpoint, not bless it.
                first_file = generator.checkpoint_file(bundle, stages[0])
                first_binding = generator.checkpoint_binding(bundle, stages[0], route, {})
                generator.save_checkpoint(first_file,
                                          dict(first_binding, controller=generator.HOP_PREVIOUS_CONTROLLER), first)
                red_session = root / "red-session"
                red_session.mkdir()
                rejected = {}
                with patch.object(generator, "registered_checkpoint", return_value="HOP_BOUNDS"), \
                     patch.object(native, "run_native", side_effect=ValueError("NATIVE_STAGE_SCOPE")):
                    with self.assertRaisesRegex(ValueError, "NATIVE_STAGE_SCOPE"):
                        generator.staged_native(None, None, route, bundle, source, red_session, 120, rejected)
                self.assertFalse(first_file.exists())
                self.assertFalse(rejected["stages"][0]["accepted"])

    def test_controller_executes_test_checkpoint_and_rejects_red_or_insufficient_cases(self):
        test = "auto_tests/tests/test_q4os_calamares_adapter.py"
        task = dict(self.task(), id=native.Q4OS_TASK, target=native.Q4OS_CONSUMER,
                    test=test, editable=[test, native.Q4OS_CONSUMER, native.Q4OS_ADAPTER])
        route = providers.Route("ollama", providers.LOCAL_MODEL, "127.0.0.1",
                                "/v1/chat/completions", "", timeout=providers.LOCAL_CALL_TIMEOUT)
        edits = [{native.Q4OS_ADAPTER: "x = 1\n"}, {native.Q4OS_CONSUMER: "x = 2\n"},
                 {test: "x = 3\n"}]
        for verdict, cases in (("PASS", 5), ("PASS", 1), ("RED", 0)):
            with self.subTest(verdict=verdict, cases=cases), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                source = root / "source"
                source.mkdir()
                result = {}
                retry = verdict == "PASS" and cases < 5
                responses = edits + [edits[-1]] if retry else edits
                with patch.object(native, "run_native", side_effect=responses) as run, \
                     patch.object(generator.resolver, "_validate_merged_bytes"), \
                     patch.object(native, "q4os_check", return_value="PASS"), \
                     patch.object(generator, "candidate_tests", return_value={
                         "status": verdict, "diagnosis": "fixture", "cases": cases}) as check:
                    if verdict == "PASS" and cases == 5:
                        actual = generator.staged_native(None, None, route, {"task": task},
                                                         source, root, 120, result)
                        self.assertEqual(set(actual), set(task["editable"]))
                    else:
                        with self.assertRaisesRegex(ValueError, "NATIVE_TEST_REJECTED"):
                            generator.staged_native(None, None, route, {"task": task},
                                                    source, root, 120, result)
                self.assertEqual(result["stages"][-1]["accepted"], verdict == "PASS" and cases == 5)
                self.assertEqual(check.call_count, 2 if retry else 1)
                self.assertEqual(run.call_count, 4 if retry else 3)
                if retry:
                    self.assertEqual(run.call_args.args[3]["task"]["correction"], "BEHAVIORAL_TESTS_FAILED")
                self.assertEqual(set(check.call_args.args[0]), set(task["editable"]))
                self.assertFalse((source / test).exists())

    def test_controller_test_stage_requires_write_and_rejects_shell(self):
        test = "auto_tests/tests/test_q4os_calamares_adapter.py"
        task = dict(self.task(), id=native.Q4OS_TASK, target=native.Q4OS_CONSUMER,
                    test=test, editable=[test, native.Q4OS_CONSUMER, native.Q4OS_ADAPTER])
        stage = native.local_stages(task)[-1]
        skill = {"type": "tool_use", "part": {"tool": "skill", "state": {
            "status": "completed", "input": {"name": generator.trial.SKILL},
            "output": '<skill_content name="' + generator.trial.SKILL + '">'}}}
        write = {"type": "tool_use", "part": {"tool": "write", "state": {
            "status": "completed", "input": {"filePath": "/scratch/project/" + test}}}}
        bash = {"type": "tool_use", "part": {"tool": "bash", "state": {
            "status": "completed", "input": {"command": native.test_command(stage)}}}}
        raw = (json.dumps(skill) + "\n" + json.dumps(write) + "\n").encode()
        stderr = (b"GASLUX_REAL_NAMESPACE_ADMITTED\nGASLUX_NATIVE_SKILL_PREFLIGHT_PASS\n"
                  b"GASLUX_NATIVE_LANDLOCK_ADMITTED\n")
        self.assertEqual(native.native_events(raw, stage)[0], ["write"])
        with self.assertRaisesRegex(ValueError, "NATIVE_COMMAND_SCOPE"):
            native.native_events(raw + json.dumps(bash).encode(), stage)
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            baseline = native.snapshot(root)
            destination = root / test
            destination.parent.mkdir(parents=True)
            destination.write_text("import unittest\nclass TestRoot(unittest.TestCase):\n"
                                   + "".join("    def test_case_%d(self): pass\n" % i for i in range(5)))
            gate = native.CheckpointGate(stage, root, baseline)
            self.assertTrue(gate.review(raw, stderr))
            self.assertEqual(gate.terminal, {"write", "edit"})

    def test_general_stage_checkpoint_stops_after_valid_write_and_guides_prompt(self):
        target_file = "assets/live/gaslux_bazzite_rollback_adapter.py"
        stage = dict(
            self.task(),
            id="bazzite-rollback-integration",
            target="assets/live/gaslux_bazzite_adapter.py",
            test="auto_tests/tests/test_bazzite_rollback_adapter.py",
            editable=[target_file],
            stage=1,
            stage_goal="Create a read-only Bazzite rollback helper.",
            stage_test=False,
            controller_test=False,
        )
        prompt = native.prompt_for(stage, None)
        self.assertIn("call write directly without read/glob", prompt)
        skill = {"type": "tool_use", "part": {"tool": "skill", "state": {
            "status": "completed", "input": {"name": generator.trial.SKILL},
            "output": '<skill_content name="' + generator.trial.SKILL + '">'}}}
        write = {"type": "tool_use", "part": {"tool": "write", "state": {
            "status": "completed", "input": {"filePath": "/scratch/project/" + target_file}}}}
        raw = (json.dumps(skill) + "\n" + json.dumps(write) + "\n").encode()
        stderr = (b"GASLUX_REAL_NAMESPACE_ADMITTED\nGASLUX_NATIVE_SKILL_PREFLIGHT_PASS\n"
                  b"GASLUX_NATIVE_LANDLOCK_ADMITTED\n")
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            baseline = native.snapshot(root)
            dest = root / target_file
            dest.parent.mkdir(parents=True)
            dest.write_text("def check_rollback():\n    return False\n", encoding="utf-8")
            self.assertFalse(native.CheckpointGate(stage, root, baseline).review(raw, b""))
            self.assertTrue(native.CheckpointGate(stage, root, baseline).review(raw, stderr))
            dest.write_text("def broken(:\n", encoding="utf-8")
            self.assertFalse(native.CheckpointGate(stage, root, baseline).review(raw, stderr))

    def test_native_stage_profile_narrows_tools_without_changing_schema_or_history(self):
        test = "auto_tests/tests/test_q4os_calamares_adapter.py"
        task = dict(self.task(), id=native.Q4OS_TASK, target=native.Q4OS_CONSUMER,
                    test=test, editable=[test, native.Q4OS_CONSUMER, native.Q4OS_ADAPTER])
        stages = native.local_stages(task)
        schema = {"type": "object", "properties": {"filePath": {"type": "string"}},
                  "required": ["filePath"]}
        declarations = [{"type": "function", "function": {"name": name, "description": "verbose",
                                                          "parameters": schema}}
                        for name in sorted(native.NATIVE_TOOLS)]
        base = {"model": providers.CLIENT_MODEL, "messages": [{"role": "user", "content": "fixture"}],
                "tools": declarations, "max_tokens": native.OUTPUT}
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            baseline = native.snapshot(root)
            gate = native.CheckpointGate(stages[0], root, baseline)
            first = json.loads(gate.compact_request(json.dumps(base).encode()))
            self.assertEqual([x["function"]["name"] for x in first["tools"]], ["skill"])
            self.assertEqual(first["max_tokens"], native.SKILL_OUTPUT)
            messages = base["messages"] + [
                {"role": "assistant", "tool_calls": [{"id": "s", "function": {"name": "skill"}}]},
                {"role": "tool", "tool_call_id": "s", "content": "unaltered skill result"}]
            after = dict(base, messages=messages)
            for stage, names in zip(stages, ({"write"}, {"read", "edit", "write"},
                                               {"write"})):
                gate = native.CheckpointGate(stage, root, baseline)
                narrowed = json.loads(gate.compact_request(json.dumps(after).encode()))
                self.assertEqual({x["function"]["name"] for x in narrowed["tools"]}, names)
                self.assertEqual(narrowed["messages"], messages)
                self.assertEqual(narrowed["max_tokens"], native.OUTPUT)
                for tool in narrowed["tools"]:
                    self.assertEqual(tool["function"]["parameters"], schema)
            gate = native.CheckpointGate(stages[0], root, baseline)
            with self.assertRaisesRegex(ValueError, "NATIVE_STAGE_TOOL_PROFILE"):
                gate.compact_request(json.dumps(dict(after, tools=[declarations[0]])).encode())

    def test_checkpoint_fence_waits_for_actual_scoped_write(self):
        test = "auto_tests/tests/test_q4os_calamares_adapter.py"
        task = dict(self.task(), id=native.Q4OS_TASK, target=native.Q4OS_CONSUMER,
                    test=test, editable=[test, native.Q4OS_CONSUMER, native.Q4OS_ADAPTER])
        stage = native.local_stages(task)[0]
        path = stage["editable"][0]
        skill = {"type": "tool_use", "part": {"tool": "skill", "state": {
            "status": "completed", "input": {"name": generator.trial.SKILL},
            "output": '<skill_content name="' + generator.trial.SKILL + '">'}}}
        write = {"type": "tool_use", "part": {"tool": "write", "state": {
            "status": "completed", "input": {"filePath": "/scratch/project/" + path}}}}
        raw = (json.dumps(skill) + "\n" + json.dumps(write) + "\n").encode()
        stderr = (b"GASLUX_REAL_NAMESPACE_ADMITTED\nGASLUX_NATIVE_SKILL_PREFLIGHT_PASS\n"
                  b"GASLUX_NATIVE_LANDLOCK_ADMITTED\n")
        body = json.dumps({"messages": [
            {"role": "assistant", "tool_calls": [{"id": "w", "function": {"name": "write"}}]},
            {"role": "tool", "tool_call_id": "w"}]}).encode()
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            baseline = native.snapshot(root)
            gate = native.CheckpointGate(stage, root, baseline)
            destination = root / path
            destination.parent.mkdir(parents=True)
            destination.write_text("x = 1\n")
            self.assertFalse(gate.review(raw, stderr))
            destination.write_text("def root_uuid(partitions):\n    return None\n")
            # A second write is a distinct event and result. The first was
            # reviewed and did not authorize termination.
            raw += (json.dumps(write) + "\n").encode()
            self.assertFalse(gate.review(raw[:-1], stderr))
            messages = json.loads(body)["messages"]
            messages.extend([
                {"role": "assistant", "tool_calls": [{"id": "w2", "function": {"name": "write"}}]},
                {"role": "tool", "tool_call_id": "w2"}])
            next_body = json.dumps({"messages": messages}).encode()
            result = []
            worker = threading.Thread(target=lambda: result.append(
                gate.before_forward(next_body, native.time.monotonic() + 5)))
            worker.start()
            self.assertTrue(gate.review(raw, stderr))
            worker.join(6)
            self.assertEqual(result, ["cancel"])
            self.assertTrue(gate.stopped)
            # The stop is not a claim that the generated adapter passed its contract.
            self.assertFalse(native.checkpoint_proxy_complete(
                {"calls": 3, "forwarded": 3, "completed": 2, "denied": 0, "checkpoint_cancelled": 0}))
            self.assertTrue(native.checkpoint_proxy_complete(
                {"calls": 3, "forwarded": 2, "completed": 2, "denied": 0, "checkpoint_cancelled": 1}))
            self.assertFalse(native.checkpoint_proxy_complete(
                {"calls": 3, "forwarded": 2, "completed": 2, "denied": 1, "checkpoint_cancelled": 1}))
            self.assertFalse(native.checkpoint_proxy_complete(
                {"calls": 4, "forwarded": 2, "completed": 2, "denied": 0, "checkpoint_cancelled": 2}))
            bad = native.CheckpointGate(stage, root, baseline)
            self.assertFalse(bad.review(raw, b""))
            self.assertEqual(bad.before_forward(body, native.time.monotonic() + 1), "forward")
            (root / "unexpected.py").write_text("x = 1\n")
            bad = native.CheckpointGate(stage, root, baseline)
            self.assertFalse(bad.review(raw, stderr))

    def test_checkpoint_stop_is_not_a_successful_cli_exit_or_timeout(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            code, raw, _ = generator.trial.bounded_process(
                [sys.executable, "-c", "import time; print('ready', flush=True); time.sleep(20)"],
                root, {"PATH": os.defpath}, timeout=5,
                stop_when=lambda out, err: b"ready\n" in out)
            self.assertIsNone(code)
            self.assertEqual(raw, b"ready\n")
            with self.assertRaisesRegex(generator.trial.TrialFailure, "CLI_TIMEOUT"):
                generator.trial.bounded_process(
                    [sys.executable, "-c", "import time; time.sleep(10)"],
                    root, {"PATH": os.defpath}, timeout=1,
                    stop_when=lambda out, err: False)

    def test_native_timeout_observation_never_records_payload(self):
        row = {"type": "tool_use", "part": {"tool": "write", "state": {
            "status": "completed", "input": {"content": "private text"}}}}
        report = {}
        native.observe_native((json.dumps(row) + "\n" + '{"private":').encode(),
                              b"GASLUX_NATIVE_LANDLOCK_ADMITTED\n", report)
        self.assertEqual(report["tool_counts"], {"write:completed": 1})
        self.assertTrue(report["native_landlock_admitted"])
        self.assertNotIn("private", json.dumps(report))

    def test_local_warmup_measures_only_fixed_numeric_fields(self):
        keys = ("load_duration", "prompt_eval_count", "prompt_eval_duration",
                "eval_count", "eval_duration", "total_duration")
        response = dict.fromkeys(keys, 1)
        response.update(done=True, response="private text")
        from unittest.mock import MagicMock
        opener = MagicMock()
        opener.open.return_value.__enter__.return_value.read.return_value = json.dumps(response).encode()
        with patch.object(generator, "build_opener", return_value=opener), \
             patch.object(generator.trial, "model_snapshot", return_value={"context_length": providers.CONTEXT}):
            report = generator.warm_local_model(30)
        self.assertEqual(report["metrics"], dict.fromkeys(keys, 1))
        self.assertNotIn("private", json.dumps(report))
        request = opener.open.call_args.args[0]
        self.assertEqual(request.full_url, "http://127.0.0.1:11434/api/generate")
        self.assertEqual(json.loads(request.data)["options"]["num_predict"], 4)
        self.assertEqual(proxy.usage_counts({"usage": {"prompt_tokens": 2, "completion_tokens": 1},
                                            "timings": {"prompt_ms": 4.5, "predicted_ms": 8, "secret": "x"}}),
                         {"prompt_tokens": 2, "completion_tokens": 1, "prompt_ms": 4.5, "predicted_ms": 8})

    def test_native_boundary_diagnostics_are_fixed_and_fail_closed(self):
        flags = {"namespace_launcher_admitted": False, "native_skill_preflight": False,
                 "native_landlock_admitted": False}
        samples = [(b"bwrap: Operation not permitted: secret-path", "BWRAP_NAMESPACE_DENIED"),
                   (b"RuntimeError: SKILL_PREFLIGHT_PROCESS_FAILED", "SKILL_PREFLIGHT_PROCESS_FAILED"),
                   (b"RuntimeError: HOST_PATH_VISIBLE", "HOST_PATH_VISIBLE"),
                   (b"RuntimeError: NATIVE_TMP_POLICY_INVALID", "NATIVE_TMP_POLICY_INVALID"),
                   (b"arbitrary untrusted content", "NATIVE_PREFLIGHT_UNKNOWN")]
        for stderr, expected in samples:
            self.assertEqual(native.native_boundary_diagnostic(stderr, flags), expected)
        flags["native_skill_preflight"] = True
        self.assertEqual(native.native_boundary_diagnostic(b"unknown", flags), "NATIVE_BRIDGE_START_FAILED")
        flags["namespace_launcher_admitted"] = True
        self.assertEqual(native.native_boundary_diagnostic(b"NATIVE_TCP_EXPOSED", flags), "NATIVE_TCP_EXPOSED")
        self.assertEqual(native.native_boundary_diagnostic(b"secret", flags), "NATIVE_LANDLOCK_ADMISSION_FAILED")
        flags["native_landlock_admitted"] = True
        self.assertEqual(native.native_boundary_diagnostic(b"secret", flags), "NATIVE_CLI_OR_PROXY_FAILED")

    def test_native_diff_rejects_outside_changes_deletion_and_links(self):
        task = self.task()
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            before = self.fixture(root)
            for path in task["editable"]:
                (root / path).write_text("new\n")
            self.assertEqual(native.collect_updates(root, before, task),
                             {path: "new\n" for path in task["editable"]})
            (root / "untouched.py").write_text("changed\n")
            with self.assertRaisesRegex(ValueError, "NATIVE_DIFF_SCOPE"):
                native.collect_updates(root, before, task)
            (root / "untouched.py").write_text("old\n")
            (root / "untouched.py").unlink()
            with self.assertRaisesRegex(ValueError, "NATIVE_DELETION"):
                native.collect_updates(root, before, task)
            (root / "untouched.py").symlink_to(root / task["editable"][0])
            with self.assertRaisesRegex(ValueError, "NATIVE_TREE_SPECIAL"):
                native.collect_updates(root, before, task)

    def test_native_events_require_real_edit_and_exact_test_command(self):
        task = self.task()

        def event(name, inp, output="", status="completed"):
            return {"type": "tool_use", "part": {"tool": name,
                    "state": {"status": status, "input": inp, "output": output}}}

        rows = [event("skill", {"name": generator.trial.SKILL},
                      '<skill_content name="' + generator.trial.SKILL + '">'),
                event("read", {}), event("write", {}, status="error"),
                event("edit", {}), event("bash", {"command": native.test_command(task)})]

        def stream(items):
            return "\n".join(json.dumps(row) for row in items).encode()

        self.assertEqual(native.native_events(stream(rows), task),
                         (["read", "edit", "bash"], [generator.trial.SKILL], 1))
        denied_bash = {
            "type": "tool_use",
            "part": {
                "tool": "bash",
                "state": {
                    "status": "error",
                    "input": {"command": "ls"},
                    "error": "The user rejected permission to use this specific tool call",
                    "output": "",
                },
            },
        }
        self.assertEqual(native.native_events(stream(rows[:2] + [denied_bash] + rows[2:]), task),
                         (["read", "edit", "bash"], [generator.trial.SKILL], 2))
        for bad_bash in (
            event("bash", {"command": "ls"}, status="error"),
            # No-output post-execution POSIX permission failure must fail closed.
            {"type": "tool_use", "part": {"tool": "bash", "state": {
                "status": "error", "input": {"command": "cat /etc/shadow"},
                "error": "cat: /etc/shadow: Permission denied", "output": ""}}},
            # Generic 'permission denied' with no output must fail closed.
            {"type": "tool_use", "part": {"tool": "bash", "state": {
                "status": "error", "input": {"command": "ls"},
                "error": "permission denied", "output": ""}}},
            # Post-execution exit metadata must fail closed even with denial text.
            {"type": "tool_use", "part": {"tool": "bash", "state": {
                "status": "error", "input": {"command": "ls"},
                "error": "The user rejected permission to use this specific tool call",
                "output": "", "metadata": {"exit": 1}}}},
            # Malformed input/output types must fail closed.
            {"type": "tool_use", "part": {"tool": "bash", "state": {
                "status": "error", "input": {"command": 123},
                "error": "The user rejected permission to use this specific tool call",
                "output": ""}}},
            {"type": "tool_use", "part": {"tool": "bash", "state": {
                "status": "error", "input": {"command": "ls"},
                "error": "The user rejected permission to use this specific tool call",
                "output": None}}},
            {"type": "tool_use", "part": {"tool": "bash", "state": {
                "status": "error", "input": {"command": "ls"},
                "error": "command failed with exit code 1", "output": ""}}},
            {"type": "tool_use", "part": {"tool": "bash", "state": {
                "status": "error", "input": {"command": "ls"},
                "error": "The user rejected permission to use this specific tool call",
                "output": "file1\n"}}},
            event("bash", {"command": "ls"}),
        ):
            with self.assertRaisesRegex(ValueError, "NATIVE_COMMAND_SCOPE"):
                native.native_events(stream(rows[:-1] + [bad_bash]), task)
        with self.assertRaisesRegex(ValueError, "NATIVE_OPERATION_WITNESS"):
            native.native_events(stream(rows[:2] + rows[-1:]), task)
        with self.assertRaisesRegex(ValueError, "NATIVE_OPERATION_WITNESS"):
            native.native_events(stream(rows[1:]), task)
        with self.assertRaisesRegex(ValueError, "NATIVE_OPERATION_WITNESS"):
            native.native_events(stream(rows[:-1]), task)
        with self.assertRaisesRegex(ValueError, "NATIVE_TOOL_SCOPE"):
            native.native_events(stream(rows + [event("webfetch", {})]), task)


class FinalProviderValidation(unittest.TestCase):
    def test_cloud_acceptance_requires_formatted_bytes_and_trusted_contract(self):
        import gaslux_functional_contracts as functional

        row = functional.SPECS["mint-live-installer-integration"]
        task = {"id": row["task"], "editable": sorted(functional.paths(row)), "test": row["test"]}
        raw = {path: b"x=1\n" for path in task["editable"]}
        formatted = {path: "x = 1\n" for path in task["editable"]}
        route = providers.Route("gemini", "fixture", "example.invalid", "/v1", "fixture")
        for diagnosis, accepted in (("PASS", True), ("ORACLE_BEHAVIOR", False)):
            with self.subTest(diagnosis=diagnosis), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                source = root / "source"
                consumer = source / row["consumer"]
                consumer.parent.mkdir(parents=True)
                consumer.write_bytes(b"baseline\n")

                def contract(spec, product, sandbox):
                    self.assertEqual(spec, row)
                    for path, text in formatted.items():
                        self.assertEqual((product / path).read_text(), text)
                    return diagnosis

                with (
                    patch.object(generator.runtime, "run", return_value=(None, [], [])) as runtime_run,
                    patch.object(generator, "verify_journal", return_value=(raw, 5)),
                    patch.object(generator, "format_native_python", return_value=formatted) as formatter,
                    patch.object(generator, "candidate_tests", return_value={
                        "status": "PASS", "diagnosis": "BEHAVIORAL_TESTS_PASSED", "cases": 5}) as tests,
                    patch.object(functional, "scope", return_value=True),
                    patch.object(functional, "check_diagnosis", side_effect=contract),
                ):
                    updates, receipt = generator.attempt(
                        None, None, route, {"task": task, "references": {}}, source, root, 120)
                self.assertEqual(runtime_run.call_args.args[4], generator.REGISTERED_CLOUD_PROMPT)
                self.assertEqual(receipt["accepted"], accepted)
                self.assertEqual(receipt["independent_contract"], diagnosis)
                formatter.assert_called_once_with({p: b.decode() for p, b in raw.items()})
                tests.assert_called_once_with(formatted, task, source, root)
                if accepted:
                    self.assertEqual(updates, {p: text.encode() for p, text in formatted.items()})
                    self.assertEqual(receipt["tested_sha256"], workspace.revision(formatted))
                else:
                    self.assertIsNone(updates)

    def test_cloud_and_local_final_gate_rejects_insufficient_tests_and_scope(self):
        import gaslux_functional_contracts as functional

        row = functional.SPECS["mint-live-installer-integration"]
        task = {"id": row["task"], "editable": sorted(functional.paths(row)), "test": row["test"]}
        updates = {p: "x = 1\n" for p in task["editable"]}
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            consumer = root / row["consumer"]
            consumer.parent.mkdir(parents=True)
            consumer.write_bytes(b"baseline\n")
            for cases, scope, expected in ((4, True, "NATIVE_TEST_REJECTED"),
                                            (5, False, "NATIVE_CONTRACT_REJECTED")):
                with (
                    patch.object(generator, "format_native_python", return_value=updates),
                    patch.object(generator, "candidate_tests", return_value={
                        "status": "PASS", "diagnosis": "BEHAVIORAL_TESTS_PASSED", "cases": cases}),
                    patch.object(functional, "scope", return_value=scope),
                    patch.object(functional, "check_diagnosis") as oracle,
                    self.assertRaisesRegex(ValueError, expected),
                ):
                    generator.validate_final_candidate(updates, task, root, root, {})
                oracle.assert_not_called()


class DevWorkspace(unittest.TestCase):
    def test_capability_requires_adapter_consumer_and_behavioral_test(self):
        test = "auto_tests/tests/test_adapter.py"
        task = {"test": test, "editable": [test, "consumer.py", "adapter.py"]}
        verdict = generator.candidate_tests({test: "fixture"}, task, None, None)
        self.assertEqual(verdict["diagnosis"], "INCOMPLETE_TASK")
        self.assertEqual(verdict["files"], ["adapter.py", "consumer.py"])

    def test_existing_behavioral_tests_are_append_only(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            test = "test_fixture.py"
            (root / test).write_text("# existing checks\n", encoding="utf-8")
            verdict = generator.candidate_tests(
                {test: "# replacement"}, {"test": test, "editable": [test]}, root, root
            )
        self.assertEqual(verdict["diagnosis"], "APPEND_TO_EXISTING_TEST")

    def test_multi_file_edits_require_admitted_paths_and_matching_preimages(self):
        proof = dict.fromkeys(generator.iterative.PROOF_KEYS, True) | {"landlock_abi": 4}
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            task = {"editable": ["a.py", "b.py"]}
            state = workspace.DevWorkspace(
                root, task, {"a.py": "old\n", "upstream:ref": "look up"}, proof, None
            )
            self.assertIn("upstream:ref", state.call("inspect_task", {})["files"])
            self.assertEqual(
                state.call("search_source", {"query": "look"})["matches"][0]["path"], "upstream:ref"
            )
            with self.assertRaisesRegex(ValueError, "FILE_SCOPE"):
                state.call("read_candidate", {"path": "../../outside"})
            for path, before in (("a.py", "old\n"), ("b.py", "")):
                preimage = state.call("read_candidate", {"path": path})
                args = {
                    "path": path,
                    "before": before,
                    "after": "new\n",
                    "expected_sha256": preimage["sha256"],
                }
                state.call("replace_candidate", args)
                with self.assertRaisesRegex(ValueError, "STALE_OR_AMBIGUOUS_EDIT"):
                    state.call("replace_candidate", args)
            self.assertEqual(state.updates, {"a.py": "new\n", "b.py": "new\n"})

    def test_inspection_batches_complete_preimages_without_admitting_large_files(self):
        proof = dict.fromkeys(generator.iterative.PROOF_KEYS, True) | {"landlock_abi": 4}
        with tempfile.TemporaryDirectory() as temp:
            state = workspace.DevWorkspace(
                Path(temp), {"editable": ["a.py", "b.py", "large.py"]},
                {"a.py": "old\n", "large.py": "x" * (workspace.MAX_READ + 1)}, proof, None,
            )
            result = state.call("inspect_task", {})
            self.assertEqual(set(result["preimages"]), {"a.py", "b.py"})
            self.assertEqual(result["preimages"]["b.py"]["source"], "")
            for path in ("a.py", "b.py"):
                before = result["preimages"][path]
                state.call("replace_candidate", {
                    "path": path, "before": before["source"], "after": "new\n",
                    "expected_sha256": before["sha256"],
                })
            with self.assertRaisesRegex(ValueError, "EDIT_SCOPE"):
                state.call("replace_candidate", {
                    "path": "large.py", "before": "x", "after": "y",
                    "expected_sha256": workspace.digest("x" * (workspace.MAX_READ + 1)),
                })
            self.assertEqual(state.updates, {"a.py": "new\n", "b.py": "new\n"})

    def test_local_budgets_fit_session_and_transport(self):
        route = providers.routes("local")[0]
        client_timeout = generator.runtime.MODEL_CLIENT_TIMEOUT_MS / 1000
        self.assertGreater(client_timeout, route.timeout)
        self.assertLess(client_timeout, generator.runtime.MODEL_RELAY_TIMEOUT)
        with tempfile.TemporaryDirectory() as temp:
            config = generator.runtime.isolated_config(
                Path(temp), providers.CONTEXT, client_model=providers.CLIENT_MODEL, local_route=True,
            )
            options = config["provider"]["ollama"]["options"]
            self.assertEqual(config["agent"]["title"], {"disable": True})
            for key in ("headerTimeout", "chunkTimeout", "timeout"):
                self.assertEqual(options[key], generator.runtime.MODEL_CLIENT_TIMEOUT_MS)
        self.assertEqual(route.model, providers.LOCAL_MODEL)
        self.assertGreater(route.timeout, 466)
        self.assertLess(route.timeout, generator.runtime.MODEL_RELAY_TIMEOUT)
        self.assertEqual(generator.runtime.TIMEOUT, 1200)
        self.assertLessEqual(generator.MAX_LOCAL_SESSION, 660)
        self.assertLess(generator.MAX_LOCAL_FIRST_SESSION, 720)
        self.assertGreaterEqual(generator.MAX_LOCAL_CALL, 1536 / 3.28 + 53)
        self.assertLess(generator.MAX_LOCAL_CALL, generator.runtime.MODEL_RELAY_TIMEOUT)
        self.assertLessEqual(generator.MAX_LOCAL_CALL, generator.MAX_LOCAL_SESSION)
        self.assertGreaterEqual(generator.MAX_LOCAL_SECONDS,
                                generator.MAX_LOCAL_FIRST_SESSION + 2 * generator.MAX_LOCAL_SESSION)
        # Worst-case bounded install, pull, cloud and local plus one minute
        # for independent verification, before the hosted job's hard limit.
        self.assertLess(420 + 720 + generator.MAX_CLOUD_SECONDS +
                        generator.MAX_LOCAL_SECONDS + 60, 80 * 60)

    def test_partial_journal_telemetry_does_not_expose_arguments(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            allowed = {"sandbox", "inspect_task", "stage_file"}
            for index, name in enumerate(("sandbox", "inspect_task", "stage_file")):
                (root / f"event-{index:02}.json").write_text(json.dumps({
                    "event": name, "untrusted": "private source", "path": "hidden.py"}))
            self.assertEqual(generator.runtime.journal_progress(root, allowed, broker),
                             ["sandbox", "inspect_task", "stage_file"])
            (root / "event-02.json").write_text(json.dumps({"event": "untrusted instruction"}))
            self.assertEqual(generator.runtime.journal_progress(root, allowed, broker), [])

    def test_inspection_exposes_bounded_upstream_context_without_edit_scope(self):
        proof = dict.fromkeys(generator.iterative.PROOF_KEYS, True) | {"landlock_abi": 4}
        with tempfile.TemporaryDirectory() as temp:
            source = "x" * (workspace.MAX_INITIAL_UPSTREAM + 12)
            task = {"editable": ["a.py"], "upstream": {"file": "upstream:ref"}}
            state = workspace.DevWorkspace(Path(temp), task, {"upstream:ref": source}, proof, None)
            excerpt = state.call("inspect_task", {})["upstream_excerpt"]
            self.assertEqual(excerpt["source"], source[:workspace.MAX_INITIAL_UPSTREAM])
            self.assertEqual(excerpt["next_offset"], workspace.MAX_INITIAL_UPSTREAM)
            self.assertEqual(excerpt["sha256"], workspace.digest(source))
            with self.assertRaisesRegex(ValueError, "EDIT_SCOPE"):
                state.call("replace_candidate", {"path": "upstream:ref", "before": "x",
                    "after": "y", "expected_sha256": excerpt["sha256"]})

    def test_atomic_batch_refuses_stale_or_duplicate_paths_and_binds_final_bytes(self):
        proof = dict.fromkeys(generator.iterative.PROOF_KEYS, True) | {"landlock_abi": 4}
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            refs = {"a.py": "old\n", "b.py": "before\n"}
            state = workspace.DevWorkspace(root, {"editable": sorted(refs)}, refs, proof, None)
            context = state.call("inspect_task", {})["preimages"]
            changes = [{"path": p, "before": context[p]["source"], "after": "new\n",
                        "expected_sha256": context[p]["sha256"]} for p in sorted(refs)]
            with self.assertRaisesRegex(ValueError, "STALE_OR_AMBIGUOUS_EDIT"):
                state.call("replace_candidates", {"edits": [changes[0], dict(changes[1], expected_sha256="0" * 64)]})
            with self.assertRaisesRegex(ValueError, "DUPLICATE_EDIT_PATH"):
                state.call("replace_candidates", {"edits": [changes[0], changes[0]]})
            self.assertEqual(state.updates, {})
            self.assertEqual(state.edits, 0)
            empty = workspace.revision({})
            state.log({"event": "run_tests", "sha256": empty, "status": "RED"})
            state.call("replace_candidates", {"edits": changes})
            self.assertEqual(state.updates, {"a.py": "new\n", "b.py": "new\n"})
            self.assertEqual(state.edits, 2)
            final = workspace.revision(state.updates)
            state.log({"event": "run_tests", "sha256": final, "status": "PASS"})
            observed = [(empty, "RED"), (final, "PASS")]
            controller = SimpleNamespace(observed=observed, passing=(state.updates, 2))
            events = ["inspect_task", "run_tests", "replace_candidates", "run_tests"]
            self.assertEqual(generator.verify_journal(root, events, controller, refs),
                             ({"a.py": b"new\n", "b.py": b"new\n"}, 2))
            controller.passing = ({"a.py": "changed", "b.py": "new\n"}, 2)
            with self.assertRaisesRegex(ValueError, "DEV_TEST_BINDING"):
                generator.verify_journal(root, events, controller, refs)

    def test_compact_cycle_stages_short_edits_and_tests_only_complete_revisions(self):
        proof = dict.fromkeys(generator.iterative.PROOF_KEYS, True) | {"landlock_abi": 4}
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            refs = {"a.py": "old\n", "b.py": "before\n"}
            task = {"editable": sorted(refs), "compact_cycle": True}
            state = workspace.DevWorkspace(root, task, refs, proof, None)
            self.assertEqual(set(state.schemas), {"inspect_task", "read_candidate", "search_source", "stage_file"})
            observed = []

            def test_snapshot():
                rev = workspace.revision(state.updates)
                status = "PASS" if set(state.updates) == set(refs) else "RED"
                observed.append((rev, status))
                return {"sha256": rev, "status": status, "cases": 2 if status == "PASS" else 0}

            with patch.object(state, "test_snapshot", side_effect=test_snapshot) as tests:
                initial = state.call("inspect_task", {})
                self.assertEqual(initial["baseline"]["status"], "RED")
                changes = [{"file": initial["preimages"][p]["file"],
                            "version": initial["preimages"][p]["version"],
                            "before": initial["preimages"][p]["source"], "after": "new\n"}
                           for p in sorted(refs)]
                with self.assertRaisesRegex(ValueError, "EDIT_SCOPE"):
                    state.call("stage_file", dict(changes[0], file=999))
                with self.assertRaisesRegex(ValueError, "STALE_OR_AMBIGUOUS_EDIT"):
                    state.call("stage_file", dict(changes[0], version=1))
                self.assertEqual(state.updates, {})
                result = state.call("stage_file", changes[0])
                self.assertEqual(len(result["pending"]), 1)
                self.assertNotIn("test", result)
                self.assertEqual(tests.call_count, 1)
                with self.assertRaisesRegex(ValueError, "STALE_OR_AMBIGUOUS_EDIT"):
                    state.call("stage_file", changes[0])
                result = state.call("stage_file", changes[1])
                self.assertEqual(result["test"]["status"], "PASS")
                self.assertEqual(result["pending"], [])
                self.assertEqual(tests.call_count, 2)
            events = ["inspect_task", "stage_file", "stage_file"]
            controller = SimpleNamespace(observed=observed, passing=(state.updates, 2))
            self.assertEqual(generator.verify_journal(root, events, controller, refs),
                             ({"a.py": b"new\n", "b.py": b"new\n"}, 2))
            journal = root / "event-03.json"
            row = json.loads(journal.read_text())
            row["test"]["sha256"] = "0" * 64
            journal.write_text(json.dumps(row))
            with self.assertRaisesRegex(ValueError, "DEV_TEST_BINDING"):
                generator.verify_journal(root, events, controller, refs)

    def test_compact_route_disables_only_redundant_tools(self):
        names = workspace.schemas_for_task({"compact_cycle": True})
        required = tuple(generator.iterative.PREFIX + n for n in names)
        with tempfile.TemporaryDirectory() as temp:
            config = generator.runtime.isolated_config(
                Path(temp), providers.CONTEXT, required=required,
                client_model=providers.CLIENT_MODEL, local_route=True,
            )
            for name in required:
                self.assertEqual(config["permission"][name], "allow")
            self.assertNotIn(generator.iterative.PREFIX + "run_tests", config["permission"])
            self.assertNotIn(generator.iterative.PREFIX + "replace_candidate", config["permission"])
            self.assertNotIn(generator.iterative.PREFIX + "replace_candidates", config["permission"])
            self.assertIn(generator.iterative.PREFIX + "stage_file", config["permission"])
            self.assertEqual(config["permission"]["*"], "deny")
            self.assertIn("includes baseline", config["agent"]["gaslux-lab"]["prompt"])

    def test_journal_requires_exact_tested_bytes_and_native_events(self):
        proof = dict.fromkeys(generator.iterative.PROOF_KEYS, True) | {"landlock_abi": 4}
        updates = {"a.py": "new\n"}
        observed = [(workspace.revision({}), "RED"), (workspace.revision(updates), "PASS")]
        operations = ["run_tests", "replace_candidate", "run_tests"]
        rows = [
            {"event": "sandbox", "proof": proof},
            {"event": operations[0], "sha256": observed[0][0], "status": "RED"},
            {
                "event": operations[1],
                "path": "a.py",
                "before": workspace.digest(""),
                "sha256": workspace.digest("new\n"),
            },
            {"event": operations[2], "sha256": observed[1][0], "status": "PASS"},
        ]
        controller = SimpleNamespace(observed=observed, passing=(updates, 1))
        with tempfile.TemporaryDirectory() as temp:
            state = Path(temp)
            for index, row in enumerate(rows):
                broker.write_new(state / f"event-{index:02}.json", json.dumps(row).encode())
            self.assertEqual(
                generator.verify_journal(state, operations, controller, {}), ({"a.py": b"new\n"}, 1)
            )
            controller.passing = ({"a.py": "tampered\n"}, 1)
            with self.assertRaisesRegex(ValueError, "DEV_TEST_BINDING"):
                generator.verify_journal(state, operations, controller, {})




class OneShotDevelopment(unittest.TestCase):
    def test_missing_behavioral_test_prompt_uses_preselected_files_without_search(self):
        gap = {"id": "test-gap-demo", "kind": "missing_behavioral_test", "roles": ["q4os"],
               "target_path": "assets/live/gaslux_demo.py",
               "test_path": "auto_tests/tests/test_demo.py"}
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp)
            target = source / gap["target_path"]
            target.parent.mkdir(parents=True)
            target.write_text("def probe():\n    return True\n")
            related = source / "auto_tests/tests/test_demo_preflight.py"
            related.parent.mkdir(parents=True)
            related.write_text("class ExistingTests:\n    pass\n")
            bundle = generator.prepare_task(gap, "a" * 40, source, None)

        self.assertEqual(bundle["task"]["related_tests"], ["auto_tests/tests/test_demo_preflight.py"])
        stage = native.local_stages(bundle["task"])[0]
        prompt = native.prompt_for(stage, None)
        self.assertIn("/scratch/project/assets/live/gaslux_demo.py", prompt)
        self.assertIn("/scratch/project/auto_tests/tests/test_demo_preflight.py", prompt)
        self.assertIn("Do not search, glob, grep", prompt)
        self.assertIn("using the write tool", prompt)

    def test_missing_test_prompt_uses_bounded_static_index_when_available(self):
        gap = {"id": "test-gap-demo", "kind": "missing_behavioral_test", "roles": ["q4os"],
               "target_path": "assets/live/gaslux_demo.py",
               "test_path": "auto_tests/tests/test_demo.py"}
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp)
            target = source / gap["target_path"]
            target.parent.mkdir(parents=True)
            target.write_text("def probe():\n    return True\n")
            related = source / "auto_tests/tests/test_demo_preflight.py"
            related.parent.mkdir(parents=True)
            related.write_text('"""UNTRUSTED_BODY_SENTINEL"""\n'
                               'class ProbeTests:\n'
                               '    def test_accept(self): pass\n'
                               '    def test_reject(self): pass\n'
                               'def test_module_case(): pass\n')
            bundle = generator.prepare_task(gap, "a" * 40, source, None)

        stage = native.local_stages(bundle["task"], bundle["references"])[0]
        prompt = native.prompt_for(stage, None)
        self.assertTrue(stage["static_test_index_used"])
        self.assertIn("ProbeTests.test_accept", prompt)
        self.assertIn("ProbeTests.test_reject", prompt)
        self.assertIn("test_module_case", prompt)
        self.assertIn("not proof of coverage", prompt)
        self.assertIn("Read a listed test file only if needed", prompt)
        self.assertNotIn("UNTRUSTED_BODY_SENTINEL", prompt)
        self.assertIn("Run exactly:", prompt)

        for invalid in ("not python !", "x = 1\n",
                        "class ProbeTests:\n    def test_" + "x" * 100 + "(self): pass\n"):
            refs = dict(bundle["references"])
            refs["auto_tests/tests/test_demo_preflight.py"] = invalid
            fallback = native.local_stages(bundle["task"], refs)[0]
            self.assertFalse(fallback["static_test_index_used"])
            self.assertIn("Read only these preselected related tests",
                          native.prompt_for(fallback, None))

    def test_static_index_fails_closed_for_unavailable_or_oversized_evidence(self):
        path = "auto_tests/tests/test_demo_preflight.py"
        self.assertIsNone(native.static_test_index([path], {}))
        self.assertIsNone(native.static_test_index(
            ["auto_tests/tests/test_demo;inject.py"], {path: "def test_ok(): pass\n"}))
        self.assertIsNone(native.static_test_index(
            [path], {path: "".join(f"def test_{i}(): pass\n" for i in range(101))}))
        self.assertIsNone(native.static_test_index(
            [path], {path: "def test_é(): pass\n"}))

    def test_gap_read_telemetry_classifies_without_retaining_paths_or_content(self):
        task = {"kind": "missing_behavioral_test", "stage_test": True,
                "target": "assets/live/gaslux_demo.py",
                "related_tests": ["auto_tests/tests/test_demo_preflight.py"]}

        def event(path, status="completed"):
            return {"type": "tool_use", "part": {"tool": "read", "state": {
                "status": status, "input": {} if path is None else {"filePath": path},
                "output": "SECRET-CONTENT", "error": "SECRET-ERROR"}}}

        rows = [event("/scratch/project/" + task["target"]),
                event("project/" + task["related_tests"][0]),
                event("SECRET-PATH"), event(None),
                event(task["related_tests"][0], "error")]
        raw = ("\n".join(map(json.dumps, rows)) + "\n").encode() + b'{"incomplete":'
        report = {}
        native.observe_native(raw, b"", report, task)
        self.assertEqual(report["gap_completed_read_categories"],
                         {"target": 1, "related": 1, "other": 1, "unavailable": 1})
        self.assertNotIn("SECRET", json.dumps(report))
        self.assertNotIn(task["target"], json.dumps(report))
        self.assertNotIn(task["related_tests"][0], json.dumps(report))

    def test_import_statements_bind_direct_and_transitive_local_modules(self):
        gap = {"id": "test-gap-demo", "kind": "missing_behavioral_test", "roles": ["q4os"],
               "target_path": "assets/live/gaslux_demo.py",
               "test_path": "auto_tests/tests/test_demo.py"}
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp)
            live = source / "assets/live"
            live.mkdir(parents=True)
            (live / "gaslux_demo.py").write_text(
                "import json, gaslux_dependency as dep\n"
                "from pathlib import Path\n"
                "from urllib import request\n"
                "from urllib.request import Request\n"
            )
            (live / "gaslux_dependency.py").write_text(
                "value = 1\nimport gaslux_nested\n"
            )
            nested = live / "gaslux_nested.py"
            nested.write_text("from gaslux_dependency import value\nvalue = 1\n")
            bundle = generator.prepare_task(gap, "a" * 40, source, None)
            deps = bundle["task"]["contract"]["ready"]["dependencies"]
            self.assertEqual(
                deps["assets/live/gaslux_dependency.py"],
                workspace.digest((live / "gaslux_dependency.py").read_bytes().decode("utf-8")),
            )
            self.assertEqual(deps["assets/live/gaslux_nested.py"],
                             workspace.digest(nested.read_bytes().decode("utf-8")))
            self.assertNotIn("assets/live/json.py", deps)
            nested.write_text("value = 2\n")
            changed = generator.prepare_task(gap, "a" * 40, source, None)
            self.assertNotEqual(deps, changed["task"]["contract"]["ready"]["dependencies"])

    def test_import_statements_reject_unbound_and_unsupported_modules(self):
        gap = {"id": "test-gap-demo", "kind": "missing_behavioral_test", "roles": ["q4os"],
               "target_path": "assets/live/gaslux_demo.py",
               "test_path": "auto_tests/tests/test_demo.py"}
        for text in (
            "import gaslux_missing\n",
            "import gaslux_missing as alias\n",
            "from gaslux_missing import helper\n",
            "import gaslux_missing.submodule\n",
            "from gaslux_missing.submodule import helper\n",
            "import json.no_such_submodule\n",
            "from json import no_such_submodule\n",
            "from json import no_such_attribute\n",
            "from json import *\n",
            "from . import gaslux_missing\n",
            "import unavailable_third_party_package\n",
        ):
            with self.subTest(text=text), tempfile.TemporaryDirectory() as temp:
                source = Path(temp)
                target = source / gap["target_path"]
                target.parent.mkdir(parents=True)
                target.write_text(text)
                with self.assertRaisesRegex(ValueError, "TASK_DEPENDENCY_UNAVAILABLE"):
                    generator.prepare_task(gap, "a" * 40, source, None)

    def test_from_import_requires_verified_exports(self):
        with patch.dict(generator.sys.modules, {"reprlib": None}):
            self.assertTrue(
                generator._runtime_stdlib_module_exports_name("reprlib", "Repr")
            )
            self.assertFalse(
                generator._runtime_stdlib_module_exports_name("reprlib", "missing_name")
            )
        with patch.dict(generator.sys.modules, {"typing": None}):
            self.assertTrue(generator._runtime_stdlib_module_exports_name("typing", "Any"))
        gap = {
            "id": "test-gap-demo",
            "kind": "missing_behavioral_test",
            "roles": ["q4os"],
            "target_path": "assets/live/gaslux_demo.py",
            "test_path": "auto_tests/tests/test_demo.py",
        }
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp)
            live = source / "assets/live"
            live.mkdir(parents=True)
            target = live / "gaslux_demo.py"
            target.write_text("from gaslux_dependency import helper as imported\n")
            dependency = live / "gaslux_dependency.py"
            dependency.write_text("def helper():\n    return True\n")
            generator.prepare_task(gap, "a" * 40, source, None)
            target.write_text("from gaslux_dependency import missing\n")
            with self.assertRaisesRegex(ValueError, "TASK_DEPENDENCY_UNAVAILABLE"):
                generator.prepare_task(gap, "a" * 40, source, None)

    def test_import_statements_accept_stdlib_extension_locations(self):
        gap = {
            "id": "test-gap-demo",
            "kind": "missing_behavioral_test",
            "roles": ["q4os"],
            "target_path": "assets/live/gaslux_demo.py",
            "test_path": "auto_tests/tests/test_demo.py",
        }
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "source"
            destination = Path(temp) / "DLLs"
            destination.mkdir()
            target = source / gap["target_path"]
            target.parent.mkdir(parents=True)
            target.write_text("import select\n")
            origin = Path(destination) / "select.pyd"
            find_spec = generator.importlib.machinery.PathFinder.find_spec

            def extension_spec(name, path=None, target=None):
                if name == "select":
                    return SimpleNamespace(origin=str(origin))
                return find_spec(name, path, target)

            with (
                patch.object(generator.sysconfig, "get_config_var", return_value=str(destination)),
                patch.object(
                    generator.importlib.machinery.PathFinder,
                    "find_spec",
                    side_effect=extension_spec,
                ),
            ):
                bundle = generator.prepare_task(gap, "a" * 40, source, None)
        self.assertNotIn("assets/live/select.py",
                         bundle["task"]["contract"]["ready"]["dependencies"])

    def test_import_statements_reject_unavailable_standard_library_modules(self):
        gap = {
            "id": "test-gap-demo",
            "kind": "missing_behavioral_test",
            "roles": ["q4os"],
            "target_path": "assets/live/gaslux_demo.py",
            "test_path": "auto_tests/tests/test_demo.py",
        }
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp)
            target = source / gap["target_path"]
            target.parent.mkdir(parents=True)
            target.write_text("import json\n")
            with (
                patch.object(generator.importlib.machinery.PathFinder, "find_spec", return_value=None),
                self.assertRaisesRegex(ValueError, "TASK_DEPENDENCY_UNAVAILABLE"),
            ):
                generator.prepare_task(gap, "a" * 40, source, None)
            with tempfile.TemporaryDirectory() as outside_temp:
                outside = Path(outside_temp) / "json.py"
                outside.write_text("pass\n")
                with (
                    patch.object(
                        generator.importlib.machinery.PathFinder,
                        "find_spec",
                        return_value=SimpleNamespace(origin=str(outside)),
                    ),
                    self.assertRaisesRegex(ValueError, "TASK_DEPENDENCY_UNAVAILABLE"),
                ):
                    generator.prepare_task(gap, "a" * 40, source, None)

    def test_import_statements_reject_host_unavailable_platform_module(self):
        if (
            "posix" not in sys.stdlib_module_names
            or generator._runtime_stdlib_module_available("posix")
        ):
            self.skipTest("posix is available in this runtime")
        gap = {
            "id": "test-gap-demo",
            "kind": "missing_behavioral_test",
            "roles": ["q4os"],
            "target_path": "assets/live/gaslux_demo.py",
            "test_path": "auto_tests/tests/test_demo.py",
        }
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp)
            target = source / gap["target_path"]
            target.parent.mkdir(parents=True)
            target.write_text("import posix\n")
            with self.assertRaisesRegex(ValueError, "TASK_DEPENDENCY_UNAVAILABLE"):
                generator.prepare_task(gap, "a" * 40, source, None)

    def test_stdlib_lookup_does_not_execute_untrusted_parent_packages(self):
        gap = {
            "id": "test-gap-demo",
            "kind": "missing_behavioral_test",
            "roles": ["q4os"],
            "target_path": "assets/live/gaslux_demo.py",
            "test_path": "auto_tests/tests/test_demo.py",
        }
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "source"
            target = source / gap["target_path"]
            target.parent.mkdir(parents=True)
            target.write_text("import urllib.request\n")
            untrusted = Path(temp) / "untrusted"
            package = untrusted / "urllib"
            package.mkdir(parents=True)
            marker = Path(temp) / "parent-executed"
            (package / "__init__.py").write_text(
                "from pathlib import Path\n"
                f"Path({str(marker)!r}).write_text('executed')\n"
            )
            with (
                patch.object(generator.sys, "path", [str(untrusted), *sys.path]),
                self.assertRaisesRegex(ValueError, "TASK_DEPENDENCY_UNAVAILABLE"),
            ):
                generator.prepare_task(gap, "a" * 40, source, None)
            self.assertFalse(marker.exists())

    def test_import_statements_reject_unbound_transitive_or_ambiguous_modules(self):
        gap = {"id": "test-gap-demo", "kind": "missing_behavioral_test", "roles": ["q4os"],
               "target_path": "assets/live/gaslux_demo.py",
               "test_path": "auto_tests/tests/test_demo.py"}
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp)
            live = source / "assets/live"
            live.mkdir(parents=True)
            (live / "gaslux_demo.py").write_text("import gaslux_dependency\n")
            dependency = live / "gaslux_dependency.py"
            dependency.write_text("import gaslux_missing\n")
            with self.assertRaisesRegex(ValueError, "TASK_DEPENDENCY_UNAVAILABLE"):
                generator.prepare_task(gap, "a" * 40, source, None)
            dependency.write_text("import json\n")
            (source / "gaslux_dependency.py").write_text("pass\n")
            with self.assertRaisesRegex(ValueError, "TASK_DEPENDENCY_UNAVAILABLE"):
                generator.prepare_task(gap, "a" * 40, source, None)
            (source / "gaslux_dependency.py").unlink()
            shadow = live / "json.py"
            shadow.write_text("import gaslux_missing\n")
            with self.assertRaisesRegex(ValueError, "TASK_DEPENDENCY_UNAVAILABLE"):
                generator.prepare_task(gap, "a" * 40, source, None)

    def test_editable_import_must_already_be_bound(self):
        gap = {"id": "test-gap-demo", "kind": "missing_distro_capability", "roles": ["q4os"],
               "target_path": "assets/live/gaslux_demo.py",
               "expected_module": "assets/live/gaslux_new.py",
               "test_path": "auto_tests/tests/test_demo.py"}
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp)
            target = source / gap["target_path"]
            target.parent.mkdir(parents=True)
            target.write_text("import gaslux_new\n")
            with self.assertRaisesRegex(ValueError, "TASK_DEPENDENCY_UNAVAILABLE"):
                generator.prepare_task(gap, "a" * 40, source, None)

    def test_mission_ready_binds_exact_dependencies_and_stays_outside_edit_scope(self):
        gap = {"id": "test-gap-demo", "kind": "missing_behavioral_test", "roles": ["q4os"],
               "target_path": "assets/live/gaslux_demo.py",
               "test_path": "auto_tests/tests/test_demo.py"}
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp)
            target = source / gap["target_path"]
            target.parent.mkdir(parents=True)
            target.write_text("from gaslux_dependency import helper\n")
            with self.assertRaisesRegex(ValueError, "TASK_DEPENDENCY_UNAVAILABLE"):
                generator.prepare_task(gap, "a" * 40, source, None)
            dependency = target.with_name("gaslux_dependency.py")
            dependency.write_text("def helper():\n    return False\n")
            bundle = generator.prepare_task(gap, "a" * 40, source, None)
            contract = bundle["task"]["contract"]
            self.assertEqual(contract["ready"]["editable"], [gap["test_path"]])
            self.assertEqual(contract["ready"]["dependencies"]["assets/live/gaslux_dependency.py"],
                             workspace.digest(dependency.read_bytes().decode("utf-8")))
            self.assertEqual(contract["acceptance"]["minimum_cases"], 1)
            dependency.write_text("def helper():\n    return True\n")
            changed = generator.prepare_task(gap, "a" * 40, source, None)
            self.assertNotEqual(contract, changed["task"]["contract"])
            self.assertNotIn("contract", bundle["task"]["editable"])

    def test_adaptive_budget_uses_speed_and_stage_complexity_with_hard_caps(self):
        import gaslux_functional_contracts as functional

        row = functional.SPECS["mint-live-installer-integration"]
        task = {"id": row["task"], "target": row["consumer"], "test": row["test"],
                "editable": sorted(functional.paths(row))}
        stages = native.local_stages(task)
        fast = [{"completion_tokens": 100, "predicted_ms": 1000}]
        medium = [{"completion_tokens": 100, "predicted_ms": 20000}]
        slow = [{"completion_tokens": 100, "predicted_ms": 100000}]
        budget = generator.local_session_budget
        self.assertLess(budget(stages[0], 2000, fast)["session_seconds"],
                        budget(stages[0], 2000, slow)["session_seconds"])
        self.assertLess(budget(stages[1], 2000, medium)["session_seconds"],
                        budget(stages[0], 2000, medium)["session_seconds"])
        self.assertEqual(budget(stages[2], 2000, slow)["session_seconds"],
                         generator.MAX_REGISTERED_TEST_SESSION)
        self.assertEqual(budget(stages[2], 40, slow)["call_seconds"], 40)
        prefill = [dict(fast[0], prompt_ms=500000)]
        self.assertGreater(budget(stages[1], 2000, prefill)["session_seconds"],
                           budget(stages[1], 2000, fast)["session_seconds"])
        for usage in ([], [None], [{"completion_tokens": True, "predicted_ms": 1}],
                      [{"completion_tokens": 10, "predicted_ms": float("nan")}],
                      [{"completion_tokens": 10, "predicted_ms": float("inf")}]):
            self.assertEqual(budget(stages[0], 2000, usage)["basis"], "bounded_default")

    def test_metrics_keep_missing_usage_unknown_and_checkpoint_distinct_from_completion(self):
        report = {"accepted": False, "validation_seconds": 7.5, "stages": [{"attempts": [
            {"origin": "cache_revalidated", "accepted": True},
            {"origin": "native", "accepted": False, "proxy_diagnostics": {
                "inference_seconds": [10, 5], "token_usage": [
                    {"prompt_tokens": 100, "completion_tokens": 10}, None]}},
            {"origin": "blocked", "accepted": False},
        ]}]}
        metrics = generator.execution_metrics(report)
        self.assertEqual(metrics["revalidated_checkpoints"], 1)
        self.assertEqual(metrics["model_sessions"], 1)
        self.assertEqual(metrics["inference_seconds"], 15)
        self.assertEqual(metrics["validation_seconds"], 7.5)
        self.assertIsNone(metrics["completion_tokens"])
        self.assertFalse(metrics["functional_completion"])

    def test_metrics_do_not_sum_partial_session_usage(self):
        complete = {"origin": "native", "proxy": {"forwarded": 1},
                    "proxy_diagnostics": {"token_usage": [
                        {"prompt_tokens": 100, "completion_tokens": 10}]}}
        for interrupted in (
            {"origin": "native"},
            {"origin": "native", "proxy": {"forwarded": 1},
             "proxy_diagnostics": {"token_usage": []}},
            {"origin": "native", "proxy": {"forwarded": True},
             "proxy_diagnostics": {"token_usage": []}},
        ):
            with self.subTest(interrupted=interrupted):
                report = {"stages": [{"attempts": [complete, interrupted]}]}
                metrics = generator.execution_metrics(report)
                self.assertIsNone(metrics["prompt_tokens"])
                self.assertIsNone(metrics["completion_tokens"])
        idle = {"origin": "native", "proxy": {"forwarded": 0},
                "proxy_diagnostics": {"token_usage": []}}
        metrics = generator.execution_metrics({"stages": [{"attempts": [complete, idle]}]})
        self.assertEqual(metrics["prompt_tokens"], 100)
        self.assertEqual(metrics["completion_tokens"], 10)
        incomplete = {"origin": "native", "proxy": {"forwarded": 1},
                      "proxy_diagnostics": {"token_usage": [
                          {"prompt_tokens": 20, "completion_tokens": None}]}}
        metrics = generator.execution_metrics({"stages": [{"attempts": [complete, incomplete]}]})
        self.assertEqual(metrics["prompt_tokens"], 120)
        self.assertIsNone(metrics["completion_tokens"])

    def test_metrics_consume_complete_request_component_receipts(self):
        categories = ("system", "developer", "user", "assistant", "tool",
                      "tools", "other", "total")
        validated = dict.fromkeys(categories, 0)
        validated.update(system=12, user=8, other=3, total=23)
        forwarded = dict.fromkeys(categories, 0)
        forwarded.update(system=12, user=4, other=3, total=19)
        attempt = {
            "origin": "native",
            "proxy": {"forwarded": 1},
            "proxy_diagnostics": {"request_components": [{
                "validated": validated, "forwarded": forwarded,
            }]},
        }
        metrics = generator.execution_metrics({"stages": [{"attempts": [attempt]}]})
        self.assertEqual(metrics["request_component_bytes"], {
            "measured_requests": 1,
            "complete": True,
            "validated": validated,
            "forwarded": forwarded,
        })

    def test_component_byte_metrics_keep_missing_or_invalid_receipts_unknown(self):
        categories = ("system", "developer", "user", "assistant", "tool",
                      "tools", "other", "total")
        sizes = dict.fromkeys(categories, 0)
        sizes.update(user=5, total=5)
        valid_row = {"validated": sizes, "forwarded": sizes}
        attempts = (
            {"origin": "native", "proxy": {"forwarded": 1},
             "proxy_diagnostics": {}},
            {"origin": "native", "proxy": {"forwarded": 2},
             "proxy_diagnostics": {"request_components": [valid_row]}},
            {"origin": "native", "proxy": {"forwarded": 1},
             "proxy_diagnostics": {"request_components": [{
                 "validated": {**sizes, "total": True}, "forwarded": sizes,
             }]}},
        )
        for attempt in attempts:
            with self.subTest(attempt=attempt):
                metrics = generator.execution_metrics({
                    "stages": [{"attempts": [attempt]}]})["request_component_bytes"]
                self.assertFalse(metrics["complete"])
                self.assertIsNone(metrics["validated"])
                self.assertIsNone(metrics["forwarded"])
        idle = {"origin": "native", "proxy": {"forwarded": 0},
                "proxy_diagnostics": {"request_components": []}}
        self.assertEqual(generator.execution_metrics({
            "stages": [{"attempts": [idle]}]})["request_component_bytes"], {
                "measured_requests": 0,
                "complete": True,
                "validated": dict.fromkeys(categories, 0),
                "forwarded": dict.fromkeys(categories, 0),
            })

    def test_failed_validation_time_is_retained(self):
        report = {}
        with patch.object(generator.time, "monotonic", side_effect=[10, 12.5]), \
             self.assertRaisesRegex(ValueError, "failure"):
            generator.measured(report, "validation_seconds", lambda: (_ for _ in ()).throw(
                ValueError("failure")))
        self.assertEqual(report, {"validation_seconds": 2.5})

    def test_missing_isolation_never_warms_or_invokes_local_model(self):
        result = {"accepted": False}
        with tempfile.TemporaryDirectory() as temp, \
             patch.object(generator.boundary, "namespace_preflight"), \
             patch.object(generator.broker, "landlock_abi",
                          side_effect=ValueError("LANDLOCK_UNAVAILABLE")), \
             patch.object(generator, "warm_local_model") as warm, \
             patch.object(native, "run_native") as run:
            candidate, report = generator.native_attempt(
                None, None, providers.routes("local")[0], {"task": {"id": "test-gap"}},
                Path(temp), Path(temp), 120, result, generator.time.monotonic())
        self.assertIsNone(candidate)
        self.assertEqual(report["failure_stage"], "isolation_preflight")
        self.assertEqual(report["metrics"]["model_sessions"], 0)
        warm.assert_not_called()
        run.assert_not_called()

    def test_repeated_reconstruction_failure_blocks_next_cycle_on_exact_binding(self):
        import gaslux_functional_contracts as functional

        row = functional.SPECS["mint-live-installer-integration"]
        task = {"id": row["task"], "base": "a" * 40, "target": row["consumer"],
                "test": row["test"], "editable": sorted(functional.paths(row)),
                "upstream": {"file": "pinned", "license": "MIT"}}
        bundle = {"task": task, "references": {"pinned": "verified upstream"}}
        route = providers.routes("local")[0]
        stage = native.local_stages(task)[0]
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "source"
            source.mkdir()
            with patch.dict(os.environ, {"GASLUX_CHECKPOINT_DIR": str(root / "cache")}):
                feedback = generator.feedback_file(bundle, stage)
                binding = generator.checkpoint_binding(bundle, stage, route, {})
                allowed = generator.feedback_codes(task, stage)
                for _ in range(3):
                    generator.save_feedback(feedback, binding, "METADATA_KEYS", allowed)
                session = root / "session"
                session.mkdir()
                with patch.object(native, "run_native") as run:
                    result = {}
                    with self.assertRaisesRegex(ValueError, "NATIVE_REPEATED_FAILURE"):
                        generator.staged_native(
                            None, None, route, bundle, source, session, 120, result)
                    run.assert_not_called()
                self.assertEqual(result["stages"][0]["attempts"][0]["origin"], "blocked")
                self.assertEqual(generator.load_feedback_history(feedback, binding, allowed),
                                 ("METADATA_KEYS",) * 3)
                self.assertEqual(generator.load_feedback_history(
                    feedback, dict(binding, base="b" * 40), allowed), ())


if __name__ == "__main__":
    unittest.main()
