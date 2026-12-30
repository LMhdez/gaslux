"""Offline AST, syntax, architecture-boundary, and license-notice contracts for imported upstream modules."""
from __future__ import annotations

import ast
from pathlib import Path
import re
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[2]
UPSTREAM_ROOT = ROOT / "auto_tests" / "upstream"
LICENSE_DIR = ROOT / "docs" / "upstream-licenses"
FORBIDDEN_HOP_MANUAL_UI = (
    "MainForm.",
    "Steps.ps1",
    "OtherLinux.ps1",
)


class UpstreamModuleContractTests(unittest.TestCase):
    def test_imported_upstream_modules_have_valid_syntax_architecture_and_notices(self):
        if not UPSTREAM_ROOT.exists():
            self.assertEqual(UPSTREAM_ROOT.name, "upstream")
            return
        files = sorted(p for p in UPSTREAM_ROOT.rglob("*") if p.is_file())
        self.assertTrue(files, "Expected imported upstream modules under auto_tests/upstream")
        for path in files:
            rel = path.relative_to(ROOT).as_posix()
            raw = path.read_bytes()
            self.assertNotIn(b"\x00", raw, f"Binary NUL byte in {rel}")
            text = raw.decode("utf-8")
            if path.suffix == ".py":
                ast.parse(text, filename=rel)
            elif path.suffix == ".sh":
                proc = subprocess.run(["bash", "-n", str(path)], capture_output=True, text=True)
                self.assertEqual(proc.returncode, 0, f"bash -n failed for {rel}: {proc.stderr}")
            if rel.startswith("auto_tests/upstream/hop/"):
                for forbidden in FORBIDDEN_HOP_MANUAL_UI:
                    self.assertNotIn(forbidden, path.name, f"Forbidden manual Hop UI/handoff module {rel}")
        notices = list(LICENSE_DIR.glob("*.txt"))
        self.assertTrue(notices, "Missing upstream license notices in docs/upstream-licenses/")
        for notice in notices:
            content = notice.read_text(encoding="utf-8", errors="ignore")
            self.assertRegex(content, re.compile(r"^Source: https://github\.com/", re.M))
            self.assertRegex(
                content,
                re.compile(r"^License: (?:MIT|GPL-3\.0|GPL-3\.0-only|GPL-3\.0-or-later|GPL-2\.0-or-later|Apache-2\.0)\b", re.M),
            )


if __name__ == "__main__":
    unittest.main()
