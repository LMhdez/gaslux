#!/usr/bin/env python3
"""Offline unit tests for auto_tests/tools/gaslux_vm_boot_harness.py."""
from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from auto_tests.tools import gaslux_vm_boot_harness as harness


class VmBootHarnessTests(unittest.TestCase):
    def test_rejects_bazzite_bios_mbr(self):
        with self.assertRaises(harness.HarnessError):
            harness.validate_compatibility("bazzite", "bios-mbr")

    def test_rejects_block_device_overlay(self):
        with self.assertRaises(harness.HarnessError):
            harness.validate_overlay_path(Path("/dev/sda"))

    def test_uefi_gpt_dry_run_command_and_honest_receipt(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            receipt_path = tmp_path / "boot-receipt.json"
            serial_path = tmp_path / "serial.log"
            rc = harness.main(
                [
                    "--overlay",
                    str(tmp_path / "overlay.qcow2"),
                    "--firmware",
                    "uefi-gpt",
                    "--distro",
                    "q4os",
                    "--serial-log",
                    str(serial_path),
                    "--receipt",
                    str(receipt_path),
                    "--force-tcg",
                    "--dry-run",
                ]
            )
            self.assertEqual(rc, 0)
            receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
            self.assertEqual(receipt["schema"], "gaslux-vm-boot-receipt-v1")
            self.assertEqual(receipt["status"], "dry_run_command_validated")
            self.assertFalse(receipt["qemu_invoked"])
            self.assertTrue(receipt["snapshot_enforced"])
            self.assertFalse(receipt["physical_disk_touched"])
            self.assertFalse(receipt["boot_verified"])
            self.assertFalse(receipt["release_eligible"])
            cmd = receipt["qemu_command"]
            self.assertIn("-snapshot", cmd)
            self.assertIn("q35", cmd)
            self.assertIn("tcg,thread=multi", cmd)
            cpu_idx = cmd.index("-cpu")
            self.assertEqual(cmd[cpu_idx + 1], "max")
            self.assertTrue(any("OVMF_CODE" in part and "readonly=on" in part for part in cmd))

    def test_screenshot_interval_flag_parsed(self):
        ns = harness.parse_args(
            [
                "--overlay",
                "o.qcow2",
                "--firmware",
                "uefi-gpt",
                "--distro",
                "q4os",
                "--serial-log",
                "s.log",
                "--receipt",
                "r.json",
                "--screenshot-interval",
                "15",
            ]
        )
        self.assertEqual(ns.screenshot_interval, 15)

    def test_bios_mbr_dry_run_uses_pc_machine_without_ovmf(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            receipt_path = tmp_path / "boot-receipt.json"
            serial_path = tmp_path / "serial.log"
            rc = harness.main(
                [
                    "--overlay",
                    str(tmp_path / "overlay.qcow2"),
                    "--firmware",
                    "bios-mbr",
                    "--distro",
                    "mint",
                    "--serial-log",
                    str(serial_path),
                    "--receipt",
                    str(receipt_path),
                    "--force-tcg",
                    "--dry-run",
                ]
            )
            self.assertEqual(rc, 0)
            receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
            cmd = receipt["qemu_command"]
            self.assertIn("pc", cmd)
            self.assertFalse(any("OVMF" in part for part in cmd))

    def test_bazzite_bios_mbr_cli_returns_nonzero(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            rc = harness.main(
                [
                    "--overlay",
                    str(tmp_path / "overlay.qcow2"),
                    "--firmware",
                    "bios-mbr",
                    "--distro",
                    "bazzite",
                    "--serial-log",
                    str(tmp_path / "serial.log"),
                    "--receipt",
                    str(tmp_path / "boot-receipt.json"),
                    "--dry-run",
                ]
            )
            self.assertEqual(rc, 2)


if __name__ == "__main__":
    unittest.main()
