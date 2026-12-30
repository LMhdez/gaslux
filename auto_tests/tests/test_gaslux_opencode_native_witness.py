"""Opt-in real native tools in a test-owned, unprivileged network/root jail."""
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))


@unittest.skipUnless(os.environ.get("GASLUX_NATIVE_WITNESS_BIN"), "opt-in jailed OpenCode")
class NativeWitnessTests(unittest.TestCase):
    def test_real_skill_read_edit_events_satisfy_unchanged_witness(self):
        import gaslux_opencode_native_dev as native

        self.assertNotEqual(os.geteuid(), 0)
        self.assertEqual(Path("/gaslux-test-owned-sandbox").read_text(), "native-witness-v1\n")
        self.assertEqual(Path("/proc/1/root").resolve(), Path("/"))
        self.assertEqual(len(Path("/proc/net/route").read_text().splitlines()), 1)
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as directory:
            scratch = Path(directory)
            project = scratch / "project"
            project.mkdir()
            target = project / "candidate.py"
            before = b"VALUE = 1\n"
            after = b"VALUE = 2\n"
            target.write_bytes(before)
            task = {"id": "synthetic-native-witness", "editable": ["candidate.py"],
                    "stage_test": False}
            baseline = native.snapshot(project)
            skills = scratch / "skills" / native.trial.SKILL
            skills.mkdir(parents=True)
            (skills / "SKILL.md").write_text(
                "---\nname: " + native.trial.SKILL + "\ndescription: Test-owned native witness fixture.\n"
                "---\n\nRead and edit only the provided synthetic candidate.\n", encoding="utf-8")
            replies = [
                ("skill", {"name": native.trial.SKILL}),
                ("read", {"filePath": str(target)}),
                ("edit", {"filePath": str(target), "oldString": "VALUE = 1",
                          "newString": "VALUE = 2"}),
            ]
            observed = []

            class SyntheticModel(BaseHTTPRequestHandler):
                def log_message(self, *_):
                    pass

                def do_POST(self):
                    length = int(self.headers["Content-Length"])
                    if not 0 < length <= 512 * 1024 or self.path != "/v1/chat/completions":
                        self.send_error(400)
                        return
                    request = json.loads(self.rfile.read(length))
                    index = len(observed)
                    declared = {tool["function"]["name"] for tool in request.get("tools", [])}
                    if index < len(replies):
                        name, arguments = replies[index]
                        if name not in declared:
                            self.send_error(422)
                            return
                        message = {"role": "assistant", "content": None, "tool_calls": [{
                            "id": f"fixture-{index}", "type": "function",
                            "function": {"name": name, "arguments": json.dumps(arguments)}}]}
                        finish = "tool_calls"
                    else:
                        message = {"role": "assistant", "content": "Synthetic sequence complete."}
                        finish = "stop"
                    observed.append(index)
                    row = {
                        "id": f"fixture-{index}", "object": "chat.completion", "created": 1,
                        "model": "fixture", "choices": [{
                            "index": 0, "message": message, "finish_reason": finish}],
                        "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
                    }
                    if request.get("stream"):
                        delta = dict(message)
                        if "tool_calls" in delta:
                            delta["tool_calls"] = [{"index": 0, **delta["tool_calls"][0]}]
                        chunk = {**row, "object": "chat.completion.chunk", "choices": [{
                            "index": 0, "delta": delta, "finish_reason": None}]}
                        terminal = {**chunk, "choices": [{
                            "index": 0, "delta": {}, "finish_reason": finish}]}
                        body = (b"data: " + json.dumps(chunk).encode() + b"\n\n"
                                + b"data: " + json.dumps(terminal).encode() + b"\n\n"
                                + b"data: [DONE]\n\n")
                        content_type = "text/event-stream"
                    else:
                        body = json.dumps(row).encode()
                        content_type = "application/json"
                    self.send_response(200)
                    self.send_header("Content-Type", content_type)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

            with HTTPServer(("127.0.0.1", 0), SyntheticModel) as server:
                thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02})
                thread.start()
                paths = {path: "allow" for path in
                         ("candidate.py", str(target), str(target).removeprefix("/"))}
                permissions = {"*": "deny", "skill": {"*": "deny", native.trial.SKILL: "allow"},
                               "read": {"*": "deny", **paths},
                               "edit": {"*": "deny", **paths}, "external_directory": "deny"}
                config = {
                    "$schema": "https://opencode.ai/config.json", "model": "fixture/fixture",
                    "enabled_providers": ["fixture"], "autoupdate": False, "share": "disabled",
                    "plugin": [], "mcp": {}, "snapshot": False, "lsp": False,
                    "skills": {"paths": [str(skills.parent)], "urls": []},
                    "permission": permissions,
                    "provider": {"fixture": {"npm": "@ai-sdk/openai-compatible",
                        "options": {"baseURL": f"http://127.0.0.1:{server.server_port}/v1"},
                        "models": {"fixture": {"name": "fixture", "tool_call": True,
                            "limit": {"context": 16384, "output": 256}}}}},
                    "agent": {"fixture": {"mode": "primary", "permission": permissions,
                                         "steps": 4}, "title": {"disable": True}},
                }
                config_path = scratch / "opencode.json"
                config_path.write_text(json.dumps(config), encoding="utf-8")
                env = {
                    "PATH": "/usr/bin:/bin", "HOME": str(scratch / "home"),
                    "XDG_CONFIG_HOME": str(scratch / "config"),
                    "XDG_DATA_HOME": str(scratch / "data"),
                    "XDG_CACHE_HOME": str(scratch / "cache"),
                    "TMPDIR": str(scratch), "OPENCODE_CONFIG": str(config_path),
                    "OPENCODE_DISABLE_AUTOUPDATE": "true",
                    "OPENCODE_DISABLE_DEFAULT_PLUGINS": "true",
                    "OPENCODE_DISABLE_EXTERNAL_SKILLS": "true",
                    "OPENCODE_DISABLE_CLAUDE_CODE": "true",
                    "OPENCODE_DISABLE_MODELS_FETCH": "true",
                    "OPENCODE_EXPERIMENTAL_DISABLE_FILEWATCHER": "true", "CI": "true", "TERM": "dumb",
                }
                try:
                    result = subprocess.run([
                        os.environ["GASLUX_NATIVE_WITNESS_BIN"], "run", "--format", "json",
                        "--agent", "fixture", "--model", "fixture/fixture",
                        "Load the fixture skill, read candidate.py and change VALUE from 1 to 2."],
                        cwd=project, env=env, capture_output=True, timeout=45)
                finally:
                    server.shutdown()
                    thread.join(3)
            self.assertEqual(result.returncode, 0, result.stderr[-1000:])
            self.assertEqual(observed, [0, 1, 2, 3])
            operations, loaded, errors = native.native_events(result.stdout, task)
            self.assertEqual((operations, loaded, errors), (["read", "edit"], [native.trial.SKILL], 0))
            self.assertEqual(native.collect_updates(project, baseline, task), {"candidate.py": after.decode()})
            self.assertEqual(target.read_bytes(), after)
            self.assertNotEqual(hashlib.sha256(before).digest(), hashlib.sha256(after).digest())
            rows = [json.loads(line) for line in result.stdout.splitlines() if line.strip()]
            for missing in ("skill", "edit"):
                stripped = b"\n".join(json.dumps(row).encode() for row in rows
                                     if not (row["type"] == "tool_use"
                                             and row["part"]["tool"] == missing))
                with self.assertRaisesRegex(ValueError, "NATIVE_OPERATION_WITNESS"):
                    native.native_events(stripped, task)
            with self.assertRaisesRegex(ValueError, "NATIVE_OPERATION_WITNESS"):
                native.native_events(result.stdout, {**task, "stage_test": True,
                    "test": "auto_tests/tests/test_fixture.py",
                    "editable": ["candidate.py", "auto_tests/tests/test_fixture.py"]})
            print(json.dumps({"evidence": "synthetic-native-tools-only",
                              "operations": operations, "skills": loaded, "errors": errors,
                              "before_sha256": hashlib.sha256(before).hexdigest(),
                              "after_sha256": hashlib.sha256(after).hexdigest()}))


if __name__ == "__main__":
    unittest.main()
