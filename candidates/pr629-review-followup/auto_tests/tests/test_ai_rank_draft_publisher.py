#!/usr/bin/env python3
"""Adversarial no-network tests for the privileged Draft PR publisher."""

from __future__ import annotations

import base64
import contextlib
import importlib.util
import io
import json
import os
import shutil
import subprocess
import textwrap
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "auto_tests/tools/ai_rank_draft_publisher.py"
SPEC = importlib.util.spec_from_file_location("ai_rank_draft_publisher", SCRIPT)
assert SPEC and SPEC.loader
publisher = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(publisher)


def dev_workflow_run():
    workflow = (ROOT / ".github/workflows/gaslux-dev-autonomy-ci.yml").read_text(encoding="utf-8")
    step = workflow.split("      - name: Verify experimental backend and recovery contracts\n", 1)[
        1
    ]
    return textwrap.dedent(step.split("        run: |\n", 1)[1])


def find_bash():
    git_bash = Path(os.environ.get("PROGRAMFILES", "C:\\Program Files")) / "Git/bin/bash.exe"
    return str(git_bash) if os.name == "nt" and git_bash.is_file() else shutil.which("bash")


def require_bash():
    bash = find_bash()
    if not bash:
        raise RuntimeError("bash is required for workflow regression tests")
    return bash


class DraftPublisherTests(unittest.TestCase):
    def setUp(self):
        original = (ROOT / publisher.TARGET).read_bytes()
        self.assertEqual(original.count(publisher.FIXED.encode()), 1)
        self.good = original
        self.bad = original.replace(publisher.FIXED.encode(), publisher.FAULT.encode(), 1)
        self.head = "a" * 40
        self.report = {
            "model": "qwen3.5:9b",
            "target": publisher.TARGET,
            "source_sha256": publisher.sha256(self.bad),
            "candidate_sha256": publisher.sha256(self.good),
            "simulated": False,
            "passed": True,
            "status": "candidate_green",
            "baseline_red": True,
            "attempts": [{"attempt": 1, "passed": True}],
        }

    def test_exact_known_safe_change_accepted(self):
        publisher.validate_patch(self.bad, self.good)

    def test_noop_rejected(self):
        with self.assertRaises(ValueError):
            publisher.validate_patch(self.bad, self.bad)

    def test_arbitrary_code_rejected(self):
        attack = self.bad.replace(
            publisher.FAULT.encode(), b'return __import__("os").system("id")', 1
        )
        with self.assertRaises(ValueError):
            publisher.validate_patch(self.bad, attack)

    def test_outside_function_change_rejected(self):
        self.assertEqual(self.good.count(b"import argparse"), 1)
        extra = self.good.replace(b"import argparse", b"import argparse; import os", 1)
        self.assertEqual(len(extra.splitlines()), len(self.good.splitlines()))
        with self.assertRaisesRegex(ValueError, "single allowed correction"):
            publisher.validate_patch(self.bad, extra)

    def test_allowed_line_outside_ranked_changes_rejected_by_ast(self):
        before = (
            "def ranked_changes(changes):\n"
            "    return sorted(changes)\n"
            "def other(changes):\n"
            f"    {publisher.FAULT}\n"
        ).encode()
        after = before.replace(publisher.FAULT.encode(), publisher.FIXED.encode(), 1)
        with self.assertRaisesRegex(ValueError, "Changed line is not exact ranking return"):
            publisher.validate_patch(before, after)

    def test_simulated_evidence_rejected(self):
        self.report["simulated"] = True
        with self.assertRaises(ValueError):
            publisher.validate_evidence(self.report, self.good, self.head)

    def test_unverified_red_green_rejected(self):
        self.report["baseline_red"] = False
        with self.assertRaises(ValueError):
            publisher.validate_evidence(self.report, self.good, self.head)

    def test_wrong_model_rejected(self):
        self.report["model"] = "qwen2.5-coder:1.5b"
        with self.assertRaises(ValueError):
            publisher.validate_evidence(self.report, self.good, self.head)

    def test_sha256_mismatch_rejected(self):
        self.report["candidate_sha256"] = "f" * 64
        with self.assertRaises(ValueError):
            publisher.validate_evidence(self.report, self.good, self.head)

    def test_short_source_digest_rejected(self):
        self.report["source_sha256"] = "e" * 40
        with self.assertRaises(ValueError):
            publisher.validate_evidence(self.report, self.good, self.head)

    def test_invalid_trigger_rejected_before_any_network(self):
        with (
            patch.dict(
                os.environ,
                {
                    "GITHUB_EVENT_NAME": "pull_request",
                    "GITHUB_REF": "refs/pull/123/merge",
                    "GITHUB_REPOSITORY": publisher.REPO,
                },
            ),
            patch.object(publisher, "request_json") as remote,
        ):
            with self.assertRaisesRegex(RuntimeError, "trusted dev"):
                publisher.main()
            remote.assert_not_called()

    def run_mock_publish(
        self,
        current_sha=None,
        source=None,
        ref_error=None,
        post_error=None,
        put_error=None,
        malformed_response=False,
        retry=False,
    ):
        current_sha = current_sha or self.head
        source = source or self.bad
        calls = []
        branch_present = False

        def fake_api(method, route, payload=None, allow_missing=False):
            nonlocal branch_present, post_error
            calls.append((method, route, payload))
            if method == "GET" and route == "/git/ref/heads/dev":
                return {"object": {"sha": current_sha}}
            if method == "GET" and route == (f"/contents/{publisher.TARGET}?ref={self.head}"):
                # Actual GitHub base64 content is line-wrapped.
                encoded = base64.b64encode(source).decode("ascii")
                wrapped = "\n".join(encoded[i : i + 60] for i in range(0, len(encoded), 60))
                return {"content": wrapped, "sha": "blob-sha"}
            if method == "GET" and route.startswith("/git/ref/heads/bot/"):
                return {"object": {"sha": "b" * 40}} if branch_present else None
            if method == "POST" and route == "/git/refs":
                branch_present = True
                if ref_error:
                    raise ref_error
                return {"ok": True}
            if method == "POST" and route == "/pulls":
                if post_error:
                    error, post_error = post_error, None
                    raise error
                if malformed_response:
                    return {}
                return {"html_url": "https://github.com/LMhdez/gaslux/pull/999"}
            if method == "PUT":
                if put_error:
                    raise put_error
                return {"commit": {"sha": "b" * 40}}
            if method == "DELETE":
                branch_present = False
                return {"ok": True}
            raise AssertionError((method, route))

        report = Mock(spec=Path)
        report.read_text.return_value = json.dumps(self.report)
        candidate = Mock(spec=Path)
        candidate.read_bytes.return_value = self.good
        with (
            patch.object(publisher, "REPORT", report),
            patch.object(publisher, "CANDIDATE", candidate),
            patch.object(publisher, "request_json", side_effect=fake_api),
            patch.dict(
                os.environ,
                {
                    "GITHUB_EVENT_NAME": "push",
                    "GITHUB_REF": "refs/heads/dev",
                    "GITHUB_REPOSITORY": publisher.REPO,
                    "GITHUB_SHA": self.head,
                    "GH_TOKEN": "fake-token-not-used",
                },
            ),
        ):
            if (
                current_sha != self.head
                or source != self.bad
                or ref_error
                or post_error
                or put_error
                or malformed_response
            ):
                expected_error = (
                    type(ref_error or post_error or put_error)
                    if ref_error or post_error or put_error
                    else KeyError
                    if malformed_response
                    else (ValueError, RuntimeError)
                )
                with self.assertRaises(expected_error):
                    publisher.main()
            else:
                publisher.main()
            if retry:
                with self.assertRaisesRegex(RuntimeError, "already exists.*inspect"):
                    publisher.main()
        return calls

    def test_dry_run_creates_only_one_draft_pr_and_allowed_file(self):
        calls = self.run_mock_publish()
        mutations = [(m, p, d) for m, p, d in calls if m in ("POST", "PUT")]
        self.assertEqual([m for m, _, _ in mutations], ["POST", "PUT", "POST"])
        self.assertEqual(mutations[0][1], "/git/refs")
        self.assertEqual(mutations[1][1], f"/contents/{publisher.TARGET}")
        self.assertEqual(mutations[2][1], "/pulls")
        self.assertTrue(mutations[2][2]["draft"])
        self.assertEqual(mutations[2][2]["base"], "dev")

    def test_rejection_and_ambiguous_errors_keep_branch_and_retry_fails(self):
        for error in (
            RuntimeError("GitHub POST /pulls returned HTTP 403"),
            TimeoutError("response lost after creation"),
            urllib.error.URLError("connection reset"),
            json.JSONDecodeError("invalid response", "", 0),
            RuntimeError("GitHub POST /pulls returned HTTP 500"),
            RuntimeError("GitHub POST /pulls returned HTTP 422"),
        ):
            with self.subTest(error=error):
                calls = self.run_mock_publish(post_error=error, retry=True)
                self.assertFalse(any(m == "DELETE" for m, _, _ in calls))
                self.assertEqual(sum(m == "POST" and p == "/pulls" for m, p, _ in calls), 1)
                self.assertEqual(sum(m == "POST" and p == "/git/refs" for m, p, _ in calls), 1)

    def test_missing_pr_url_keeps_branch_and_retry_fails(self):
        calls = self.run_mock_publish(malformed_response=True, retry=True)
        mutations = [(m, p) for m, p, _ in calls if m in ("POST", "PUT", "DELETE")]
        self.assertEqual([m for m, _ in mutations], ["POST", "PUT", "POST"])

    def test_ambiguous_ref_creation_reports_branch_and_retry_fails(self):
        with patch("builtins.print") as output:
            calls = self.run_mock_publish(ref_error=TimeoutError("response lost"), retry=True)
        output.assert_any_call(
            "Branch creation failed or was uncertain; inspect proposal branch "
            f"bot/ai-rank-repair-{self.head[:12]} manually"
        )
        mutations = [(m, p) for m, p, _ in calls if m in ("POST", "PUT", "DELETE")]
        self.assertEqual(mutations, [("POST", "/git/refs")])

    def test_ambiguous_put_keeps_branch_and_retry_fails(self):
        with patch("builtins.print") as output:
            calls = self.run_mock_publish(put_error=TimeoutError("PUT response lost"), retry=True)
        output.assert_any_call(
            "File update failed or was uncertain; inspect proposal branch "
            f"bot/ai-rank-repair-{self.head[:12]} manually"
        )
        mutations = [(m, p) for m, p, _ in calls if m in ("POST", "PUT", "DELETE")]
        self.assertEqual([m for m, _ in mutations], ["POST", "PUT"])

    def test_retry_after_success_requires_inspection(self):
        calls = self.run_mock_publish(retry=True)
        mutations = [(m, p) for m, p, _ in calls if m in ("POST", "PUT", "DELETE")]
        self.assertEqual([m for m, _ in mutations], ["POST", "PUT", "POST"])

    def test_http_permission_denial_is_reported(self):
        error = urllib.error.HTTPError(
            "https://example.invalid", 403, "Forbidden", {}, io.BytesIO()
        )
        with (
            patch.dict(os.environ, {"GH_TOKEN": "fake"}),
            patch.object(publisher.urllib.request, "urlopen", side_effect=error),
            self.assertRaisesRegex(RuntimeError, "POST /pulls returned HTTP 403"),
        ):
            publisher.request_json("POST", "/pulls", {})
        error.close()

    def test_changed_dev_base_blocks_all_mutations(self):
        calls = self.run_mock_publish(current_sha="b" * 40)
        self.assertFalse(any(m in ("POST", "PUT") for m, _, _ in calls))

    def test_mismatched_source_blocks_all_mutations(self):
        calls = self.run_mock_publish(source=self.good)
        self.assertFalse(any(m in ("POST", "PUT") for m, _, _ in calls))

    def test_dev_workflow_selects_publisher_tests_for_relevant_changes(self):
        workflow = (ROOT / ".github/workflows/gaslux-dev-autonomy-ci.yml").read_text(
            encoding="utf-8"
        )
        script = workflow.split("discovered_tests=$(python3 - <<'PY'\n", 1)[1].split(
            "\n          PY", 1
        )[0]
        selector = compile(textwrap.dedent(script), "workflow selector", "exec")
        test = "auto_tests/tests/test_ai_rank_draft_publisher.py"
        cases = (
            ("tool-only", "a" * 40, "", "auto_tests/tools/ai_rank_draft_publisher.py", True),
            ("tests-only", "a" * 40, "", test, True),
            ("unrelated", "a" * 40, "", "auto_tests/tools/rank_capture_changes.py", False),
            ("existing-push", "", "a" * 40, "auto_tests/tools/ai_rank_draft_publisher.py", True),
            ("push-tests-only", "", "a" * 40, test, True),
            ("push-unrelated", "", "a" * 40, "auto_tests/tools/rank_capture_changes.py", False),
            ("new-branch-push", "", "0" * 40, "", True),
            ("missing-base", "", "", "", True),
            ("invalid-base", "invalid", "", "", True),
            ("diff-failure", "a" * 40, "", subprocess.CalledProcessError(1, "git"), None),
            ("git-unavailable", "a" * 40, "", OSError("git unavailable"), None),
        )
        cwd = Path.cwd()
        try:
            os.chdir(ROOT)
            for name, pr_base, push_before, changed, expected in cases:
                with self.subTest(name=name):
                    output = io.StringIO()
                    diff = (
                        {"side_effect": changed}
                        if isinstance(changed, Exception)
                        else {"return_value": changed + "\n"}
                    )
                    with (
                        patch.dict(
                            os.environ,
                            {
                                "PR_BASE_SHA": pr_base,
                                "PUSH_BEFORE_SHA": push_before,
                            },
                        ),
                        patch("subprocess.check_output", **diff),
                        contextlib.redirect_stdout(output),
                    ):
                        if expected is None:
                            with self.assertRaises(type(changed)):
                                exec(selector, {})
                        else:
                            exec(selector, {})
                    paths = output.getvalue().splitlines()
                    if expected is not None:
                        self.assertEqual(test in paths, expected)
                        self.assertEqual(
                            "GASLUX_DIFF_BASE_UNAVAILABLE" in paths,
                            name in ("new-branch-push", "missing-base", "invalid-base"),
                        )
        finally:
            os.chdir(cwd)

    def test_shell_propagates_selector_failure(self):
        run = dev_workflow_run()
        assignment = (
            "discovered_tests=" + run.split("discovered_tests=", 1)[1].split("\n)\n", 1)[0] + "\n)"
        )
        bash = require_bash()
        script = (
            "set -euo pipefail\n"
            "python3() { return 73; }\n"
            f"{assignment}\n"
            "echo UNSAFE_CONTINUATION\n"
        )
        result = subprocess.run([bash, "-c", script], capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 73, result.stderr)
        self.assertNotIn("UNSAFE_CONTINUATION", result.stdout)

    def test_missing_baseline_runs_publisher_but_fails_job(self):
        tail = dev_workflow_run().split("selector_baseline_missing=0\n", 1)[1]
        tail = tail.replace(
            '"$RUNNER_TEMP/dev-test/bin/python" -m pytest -o addopts= -v "${tests[@]}"',
            'fake_pytest "${tests[@]}"',
        )
        bash = require_bash()
        test = "auto_tests/tests/test_ai_rank_draft_publisher.py"
        script = (
            "set -euo pipefail\n"
            "tests=()\n"
            "fake_pytest() { printf 'RAN:%s\\n' \"$@\"; }\n"
            f"discovered_tests=$'GASLUX_DIFF_BASE_UNAVAILABLE\\n{test}'\n"
            "selector_baseline_missing=0\n"
            f"{tail}"
        )
        result = subprocess.run([bash, "-c", script], capture_output=True, text=True, timeout=30)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(f"RAN:{test}", result.stdout)
        self.assertIn(f"GASLUX_TEST_PASSED:{test}", result.stdout)
        self.assertIn("missing or invalid diff baseline", result.stderr)

    def test_pytest_failure_does_not_emit_passed_markers(self):
        tail = dev_workflow_run().split("selector_baseline_missing=0\n", 1)[1]
        tail = tail.replace(
            '"$RUNNER_TEMP/dev-test/bin/python" -m pytest -o addopts= -v "${tests[@]}"',
            'fake_pytest "${tests[@]}"',
        )
        script = (
            "set -euo pipefail\n"
            "tests=()\n"
            "fake_pytest() { return 7; }\n"
            "discovered_tests='auto_tests/tests/test_ai_rank_draft_publisher.py'\n"
            "selector_baseline_missing=0\n"
            f"{tail}"
        )
        result = subprocess.run(
            [require_bash(), "-c", script], capture_output=True, text=True, timeout=30
        )
        self.assertEqual(result.returncode, 7)
        self.assertNotIn("GASLUX_TEST_PASSED:", result.stdout)

    def test_workflow_shell_tests_fail_when_bash_unavailable(self):
        with (
            patch(f"{__name__}.find_bash", return_value=None),
            self.assertRaisesRegex(RuntimeError, "bash is required"),
        ):
            require_bash()


if __name__ == "__main__":
    unittest.main()
