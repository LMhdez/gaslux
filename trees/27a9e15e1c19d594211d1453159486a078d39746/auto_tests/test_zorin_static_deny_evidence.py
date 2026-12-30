"""In-memory adversarial regressions; no ISO, subprocess, or device access."""

import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent / "tools"))

from zorin_static_deny_evidence import (  # noqa: E402
    MAX_CALLS,
    MAX_REFERENCES,
    MAX_SOURCE_BYTES,
    StaticEvidenceDenied,
    python_call_clues,
    shell_token_clues,
)


class StaticDenyEvidenceTests(unittest.TestCase):
    def test_ast_clues_do_not_establish_execution(self):
        report = python_call_clues(
            b"def run(mode):\n"
            b"    if mode:\n"
            b"        subprocess.run(['mount', 'device'])\n"
            b"    else:\n"
            b"        self.write_line('commit')\n"
        )
        self.assertEqual([x["ifBranches"][0]["branch"] for x in report["calls"]], ["if", "else"])
        self.assertEqual(report["calls"][0]["status"], "STATIC_CALLSITE_NOT_EXECUTION")
        self.assertFalse(report["sourceAuthenticated"])
        self.assertFalse(report["firstPersistentWriteVerified"])
        self.assertEqual(report["authorization"], "DENY_NO_WRITER")
        loop_report = python_call_clues(b"for x in values:\n    mount(x)\n")
        self.assertEqual(loop_report["calls"][0]["ifBranches"], [])
        self.assertEqual(
            loop_report["ifBranchesCoverage"], "IF_ELSE_ONLY_OTHER_CONTROL_FLOW_UNTRACKED"
        )

    def test_shell_tokens_and_dependencies_are_not_execution(self):
        result = shell_token_clues(b"# mkfs.ext4\n. /some/other.sh\n'mkfs.ext4' \"$device\"\n")
        self.assertEqual(result["sourceReferences"][0]["expression"], "/some/other.sh")
        self.assertEqual([x["token"] for x in result["effectCandidates"]], ["mkfs.ext4"])
        self.assertFalse(result["runtimeEffectsAuthenticated"])
        self.assertFalse(result["tokenListExhaustive"])
        self.assertEqual(result["authorization"], "DENY_NO_WRITER")

    def test_invalid_or_excessive_sources_fail_closed(self):
        for parser in (python_call_clues, shell_token_clues):
            for source in (b"", b"\xff", b"x" * (MAX_SOURCE_BYTES + 1), "not bytes"):
                with (
                    self.subTest(parser=parser.__name__, size=len(source)),
                    self.assertRaises(StaticEvidenceDenied),
                ):
                    parser(source)
        with self.assertRaises(StaticEvidenceDenied):
            python_call_clues(b"def broken(:\n")
        with self.assertRaises(StaticEvidenceDenied):
            python_call_clues(b"print(1)\x00")
        with (
            patch("zorin_static_deny_evidence.ast.parse", side_effect=ValueError("null")),
            self.assertRaises(StaticEvidenceDenied),
        ):
            python_call_clues(b"print(1)\x00")

    def test_empty_clues_do_not_exclude_dynamic_effects(self):
        python = python_call_clues(b"getattr(obj, 'm' + 'ount')()\n")
        shell = shell_token_clues(b'"$command" "$device"\n')
        self.assertEqual(python["calls"], [])
        self.assertEqual(shell["effectCandidates"], [])
        for result in (python, shell):
            self.assertEqual(result["coverage"], "PARTIAL_LEXICAL_CLUES_ONLY")
            self.assertFalse(result["emptyCluesProveAbsence"])
            self.assertTrue(result["dynamicCallsMayBeOmitted"])
            self.assertEqual(result["authorization"], "DENY_NO_WRITER")

    def test_clue_limits_refuse_instead_of_silent_truncation(self):
        self.assertEqual(len(python_call_clues(b"mount()\n" * MAX_CALLS)["calls"]), MAX_CALLS)
        self.assertEqual(
            len(shell_token_clues(b"mount\n" * MAX_REFERENCES)["effectCandidates"]),
            MAX_REFERENCES,
        )
        self.assertEqual(
            len(shell_token_clues(b". dependency\n" * MAX_REFERENCES)["sourceReferences"]),
            MAX_REFERENCES,
        )
        with self.assertRaises(StaticEvidenceDenied):
            python_call_clues(b"mount()\n" * (MAX_CALLS + 1))
        with self.assertRaises(StaticEvidenceDenied):
            shell_token_clues(b"mount\n" * (MAX_REFERENCES + 1))
        with self.assertRaises(StaticEvidenceDenied):
            shell_token_clues(b". dependency\n" * (MAX_REFERENCES + 1))

    def test_truncated_guard_and_arguments_are_marked_incomplete(self):
        source = b"".join(b" " * i + b"if flag:\n" for i in range(7))
        source += b" " * 7 + b"mount(1, 2, 3, 4, 5)\n"
        clue = python_call_clues(source)["calls"][0]
        self.assertTrue(clue["guardsTruncated"])
        self.assertTrue(clue["argumentsMayBeIncomplete"])
        self.assertEqual(len(clue["ifBranches"]), 6)
        self.assertEqual(len(clue["arguments"]), 4)

    def test_analysis_never_opens_files_or_launches_processes(self):
        with (
            patch("builtins.open", side_effect=AssertionError("file access")),
            patch("os.open", side_effect=AssertionError("file access")),
            patch("subprocess.Popen", side_effect=AssertionError("process launch")),
        ):
            python_call_clues(b"subprocess.run(['mount'])\n")
            shell_token_clues(b". /other\nmkfs.ext4 /dev/example\n")


if __name__ == "__main__":
    unittest.main()
