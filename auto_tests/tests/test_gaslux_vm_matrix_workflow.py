#!/usr/bin/env python3
"""Offline contract tests for .github/workflows/gaslux-vm-matrix.yml."""
from __future__ import annotations

from pathlib import Path
import unittest

WORKFLOW = Path(__file__).resolve().parents[2] / ".github/workflows/gaslux-vm-matrix.yml"


class VmMatrixWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.text = WORKFLOW.read_text(encoding="utf-8")

    def test_opt_in_dispatch_only(self):
        self.assertIn("workflow_dispatch:", self.text)
        self.assertNotIn("schedule:", self.text)
        self.assertNotIn("pull_request:", self.text)
        self.assertNotIn("\n  push:", self.text)

    def test_safety_and_tailscale_contracts(self):
        self.assertIn("environment: gaslux-private-windows-media", self.text)
        self.assertIn("tailscale/github-action@v3", self.text)
        self.assertIn("args: --accept-dns=false", self.text)
        self.assertIn("timeout-minutes: 120", self.text)
        self.assertIn("--max-time 6600", self.text)
        self.assertIn("sha256sum -c -", self.text)
        self.assertIn("qemu-img create -f qcow2 -b", self.text)
        self.assertIn('"physical_disk_touched": False', self.text)
        self.assertIn('"boot_verified": False', self.text)
        self.assertIn('"release_eligible": False', self.text)

    def test_rejects_bazzite_bios_mbr(self):
        self.assertIn('if [[ "$DISTRO" == "bazzite" && "$FIRMWARE" == "bios-mbr" ]]; then', self.text)
        self.assertIn("REJECTED_UNSUPPORTED_COMBINATION", self.text)


if __name__ == "__main__":
    unittest.main()
