"""Tests for deterministic CI failure diagnosis and repair."""

from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import gaslux_ci_repair as repair  # noqa: E402


class CiRepairTests(unittest.TestCase):
    def test_repairs_behind_base_and_registers_missing_test(self):
        dev_ci = (
            b"          tests=(\n"
            b"            auto_tests/tests/test_distribution_capabilities.py\n"
            b"          )\n"
        )
        new_test = b"def test_ok():\n    assert True\n"
        result = repair.repair_candidate(
            pr_files={"auto_tests/tests/test_new_distro.py": new_test},
            base_files={"auto_tests/tests/test_new_distro.py": None},
            live_files={
                "auto_tests/tests/test_new_distro.py": None,
                repair.DEV_CI_WORKFLOW: dev_ci,
            },
            mergeable_state="behind",
            failed_jobs=["gaslux-dev-offline"],
            log_text="missing test",
        )
        self.assertTrue(result["repairable"])
        self.assertIn("auto_tests/tests/test_new_distro.py", result["updates"])
        self.assertIn(repair.DEV_CI_WORKFLOW, result["updates"])
        self.assertIn(b"test_new_distro.py", result["updates"][repair.DEV_CI_WORKFLOW])

    def test_repairs_ruff_trailing_whitespace_preserving_imports(self):
        dirty = b"import os\ndef ok():   \n    return 1  \n"
        result = repair.repair_candidate(
            pr_files={"assets/live/gaslux_q4os_preflight.py": dirty},
            base_files={"assets/live/gaslux_q4os_preflight.py": b""},
            live_files={"assets/live/gaslux_q4os_preflight.py": b""},
            failed_jobs=["read-only-contracts"],
            log_text="F401 `os` imported but unused\nW291 trailing whitespace\nWould reformat",
        )
        self.assertTrue(result["repairable"])
        cleaned = result["updates"]["assets/live/gaslux_q4os_preflight.py"].decode()
        self.assertEqual(cleaned, "import os\ndef ok():\n    return 1\n")

    def test_does_not_repeat_an_unchanged_lint_failure(self):
        result = repair.repair_candidate(
            pr_files={"auto_tests/tools/example.py": b"import os\n"},
            base_files={"auto_tests/tools/example.py": b""},
            live_files={"auto_tests/tools/example.py": b""},
            failed_jobs=["gaslux-dev-offline"],
            log_text="ruff check F401 `os` imported but unused",
        )
        self.assertFalse(result["repairable"])

    def test_unknown_assertion_failure_fails_closed(self):
        result = repair.repair_candidate(
            pr_files={"assets/live/gaslux_q4os_preflight.py": b"def ok():\n    return 1\n"},
            base_files={"assets/live/gaslux_q4os_preflight.py": b"def ok():\n    return 1\n"},
            live_files={"assets/live/gaslux_q4os_preflight.py": b"def ok():\n    return 1\n"},
            failed_jobs=["evidence-python"],
            log_text="AssertionError: expected False got True",
        )
        self.assertFalse(result["repairable"])
        self.assertEqual(result["reason"], "no_deterministic_repair")

    def test_protected_path_never_repaired(self):
        result = repair.repair_candidate(
            pr_files={"release-config.json": b"{}"},
            base_files={"release-config.json": b"{}"},
            live_files={"release-config.json": b"{}"},
            mergeable_state="behind",
        )
        self.assertFalse(result["repairable"])
        self.assertEqual(result["reason"], "protected_path_in_pr")

    def test_repairs_crlf_line_endings_in_shell_and_python(self):
        dirty_sh = b"#!/usr/bin/env bash\r\necho ok\r\n"
        result = repair.repair_candidate(
            pr_files={"assets/live/libertix-arch-family.sh": dirty_sh},
            base_files={"assets/live/libertix-arch-family.sh": b"#!/usr/bin/env bash\n"},
            live_files={"assets/live/libertix-arch-family.sh": b"#!/usr/bin/env bash\n"},
            failed_jobs=["gaslux-dev-offline"],
            log_text="bash -n failed: syntax error: unexpected end of file (CRLF)",
        )
        self.assertTrue(result["repairable"])
        self.assertIn("crlf_line_endings", result["applied"])
        self.assertEqual(
            result["updates"]["assets/live/libertix-arch-family.sh"],
            b"#!/usr/bin/env bash\necho ok\n",
        )

    def test_repairs_ruff_e302_e303_e305_blank_lines_with_ast_proof(self):
        dirty = b"import os\ndef a():\n    return 1\n\n\n\ndef b():\n    return 2\nx = 3\n"
        result = repair.repair_candidate(
            pr_files={"assets/live/gaslux_q4os_preflight.py": dirty},
            base_files={"assets/live/gaslux_q4os_preflight.py": b""},
            live_files={"assets/live/gaslux_q4os_preflight.py": b""},
            failed_jobs=["read-only-contracts"],
            log_text="E302 expected 2 blank lines, found 0\nE303 too many blank lines\nE305 expected 2 blank lines after function",
        )
        self.assertTrue(result["repairable"])
        self.assertIn("ruff_blank_lines", result["applied"])
        cleaned = result["updates"]["assets/live/gaslux_q4os_preflight.py"].decode()
        self.assertEqual(
            cleaned,
            "import os\n\n\ndef a():\n    return 1\n\n\ndef b():\n    return 2\n\n\nx = 3\n",
        )

    def test_fetch_failed_job_logs_ignores_skipped_and_neutral(self):
        def fake_api(_method, _path):
            return {
                "jobs": [
                    {"id": 1, "name": "ok-job", "conclusion": "success"},
                    {"id": 2, "name": "opt-job", "conclusion": "skipped"},
                    {"id": 3, "name": "info-job", "conclusion": "neutral"},
                    {"id": 4, "name": "real-fail", "conclusion": "failure"},
                ]
            }

        failed, log_text = repair.fetch_failed_job_logs(
            fake_api, 99, 1, fetch_raw=lambda path: f"log for {path}".encode()
        )
        self.assertEqual(failed, ["real-fail"])
        self.assertEqual(log_text, "log for /actions/jobs/4/logs")


if __name__ == "__main__":
    unittest.main()
