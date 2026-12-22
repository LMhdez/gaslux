#!/usr/bin/env python3
"""Offline unit tests for auto_tests/tools/gaslux_vm_lifecycle_runner.py."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from auto_tests.tools import gaslux_vm_lifecycle_runner as runner


class VmLifecycleRunnerTests(unittest.TestCase):
    def test_rejects_bazzite_bios_mbr(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            rc = runner.main(
                [
                    "--overlay",
                    str(tmp_path / "overlay.qcow2"),
                    "--firmware",
                    "bios-mbr",
                    "--distro",
                    "bazzite",
                    "--evidence-dir",
                    str(tmp_path / "ev"),
                    "--receipt",
                    str(tmp_path / "receipt.json"),
                    "--dry-run",
                ]
            )
            self.assertEqual(rc, 2)

    def test_rejects_block_devices_for_overlay_iso_and_seed(self):
        with self.assertRaises(runner.HarnessError):
            runner.validate_regular_file_path(Path("/dev/nvme0n1"), "overlay", must_exist=False)
        with self.assertRaises(runner.HarnessError):
            runner.validate_regular_file_path(Path("/dev/sr0"), "iso", must_exist=False)
        with self.assertRaises(runner.HarnessError):
            runner.validate_regular_file_path(Path("/dev/vda"), "seed_disk", must_exist=False)

    def test_dry_run_builds_all_six_phases_and_stays_unverified(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            receipt_path = tmp_path / "receipt.json"
            rc = runner.main(
                [
                    "--overlay",
                    str(tmp_path / "overlay.qcow2"),
                    "--firmware",
                    "uefi-gpt",
                    "--distro",
                    "q4os",
                    "--iso",
                    str(tmp_path / "q4os.iso"),
                    "--seed-disk",
                    str(tmp_path / "seed.img"),
                    "--evidence-dir",
                    str(tmp_path / "ev"),
                    "--receipt",
                    str(receipt_path),
                    "--persist-overlay",
                    "--force-tcg",
                    "--dry-run",
                ]
            )
            self.assertEqual(rc, 0)
            receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
            self.assertEqual(receipt["schema"], "gaslux-vm-lifecycle-receipt-v1")
            self.assertEqual(receipt["status"], "dry_run_validated")
            self.assertFalse(receipt["full_lifecycle_verified"])
            self.assertFalse(receipt["physical_disk_touched"])
            self.assertFalse(receipt["release_eligible"])
            phases = {row["phase"]: row for row in receipt["phases"]}
            self.assertEqual(
                list(phases),
                [
                    "base_windows_boot",
                    "linux_install_handoff",
                    "installed_linux_boot",
                    "windows_return_boot",
                    "update_and_reboot",
                    "uninstall_and_rollback",
                ],
            )
            self.assertTrue(all(not row["verified"] for row in receipt["phases"]))
            handoff_cmd = phases["linux_install_handoff"]["qemu_command"]
            self.assertNotIn("-snapshot", handoff_cmd)
            self.assertNotIn("-no-reboot", handoff_cmd)
            self.assertIn("max", handoff_cmd)
            self.assertEqual(receipt["qemu_cpu_model"], "max")
            self.assertEqual(
                receipt["windows_integrity_verified"],
                {"esp": False, "bcd": False, "winre": False, "windows_data": False},
            )
            self.assertTrue(any("media=cdrom,readonly=on" in part for part in handoff_cmd))
            self.assertTrue(any("bootindex=1" in part for part in handoff_cmd))
            self.assertTrue(any("ide-hd,drive=seeddisk,bus=ide.2" in part for part in handoff_cmd))
            self.assertFalse(any("if=virtio" in part for part in handoff_cmd))

    def test_candidate_head_and_base_sha_binding(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            receipt_path = tmp_path / "receipt.json"
            head = "a" * 40
            base = "b" * 40
            rc = runner.main(
                [
                    "--overlay",
                    str(tmp_path / "overlay.qcow2"),
                    "--firmware",
                    "uefi-gpt",
                    "--distro",
                    "mint",
                    "--candidate-head",
                    head,
                    "--base-sha",
                    base,
                    "--evidence-dir",
                    str(tmp_path / "ev"),
                    "--receipt",
                    str(receipt_path),
                    "--dry-run",
                ]
            )
            self.assertEqual(rc, 0)
            receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
            self.assertEqual(receipt["candidate_head"], head)
            self.assertEqual(receipt["base_sha"], base)

            bad_rc = runner.main(
                [
                    "--overlay",
                    str(tmp_path / "overlay.qcow2"),
                    "--firmware",
                    "uefi-gpt",
                    "--distro",
                    "mint",
                    "--candidate-head",
                    "not-a-sha",
                    "--evidence-dir",
                    str(tmp_path / "ev"),
                    "--receipt",
                    str(receipt_path),
                    "--dry-run",
                ]
            )
            self.assertEqual(bad_rc, 2)

    def test_verify_iso_sha256_accepts_exact_and_rejects_mismatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            iso = Path(tmp) / "test.iso"
            iso.write_bytes(b"gaslux-iso-fixture")
            digest = hashlib.sha256(b"gaslux-iso-fixture").hexdigest()
            self.assertEqual(runner.verify_iso_sha256(iso, digest), digest)
            with self.assertRaises(runner.HarnessError):
                runner.verify_iso_sha256(iso, "0" * 64)

    def test_wait_for_serial_markers_requires_all_markers(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "serial.log"
            log.write_text("booting...\nGASLUX_WIN_READY\n", encoding="utf-8")
            ok, matched, missing = runner.wait_for_serial_markers(
                log, ("GASLUX_WIN_READY",), timeout_seconds=0.05
            )
            self.assertTrue(ok)
            self.assertEqual(matched, ["GASLUX_WIN_READY"])
            self.assertEqual(missing, [])

            ok2, matched2, missing2 = runner.wait_for_serial_markers(
                log, ("GASLUX_WIN_READY", "GASLUX_INSTALL_OK"), timeout_seconds=0.05
            )
            self.assertFalse(ok2)
            self.assertEqual(matched2, ["GASLUX_WIN_READY"])
            self.assertEqual(missing2, ["GASLUX_INSTALL_OK"])

    def test_format_vm_marker_requires_full_verification(self):
        with self.assertRaises(runner.HarnessError):
            runner.format_vm_marker(
                distro="q4os",
                platform="windows10-uefi-gpt",
                head="a" * 40,
                base="b" * 40,
                run_id=123,
                artifact_id=456,
                sha256_digest="c" * 64,
                full_lifecycle_verified=False,
            )
        marker = runner.format_vm_marker(
            distro="q4os",
            platform="windows10-uefi-gpt",
            head="a" * 40,
            base="b" * 40,
            run_id=123,
            artifact_id=456,
            sha256_digest="c" * 64,
            full_lifecycle_verified=True,
        )
        self.assertTrue(marker.startswith("GASLUX-VM-V1 distro=q4os platform=windows10-uefi-gpt "))

    def test_lifecycle_workflow_p0_contracts(self):
        import re

        wf_path = Path(__file__).resolve().parents[2] / ".github" / "workflows" / "gaslux-agent-lifecycle-research.yml"
        text = wf_path.read_text(encoding="utf-8")
        lines = [line.strip() for line in text.splitlines()]
        self.assertFalse(
            any(re.match(r"^if:\s.*secrets\.", line) for line in lines),
            "secrets context is invalid in GitHub Actions if: conditions",
        )
        lifecycle_section = text.split("\n  full-installed-lifecycle:\n", 1)[1]
        self.assertIn("ref: main", lifecycle_section)
        self.assertNotIn("github.event.pull_request.head.sha", lifecycle_section)
        self.assertIn("steps.probe.outputs.use_tailscale == 'true'", lifecycle_section)
        self.assertIn("--iso ", lifecycle_section)
        self.assertIn("--iso-sha256 ", lifecycle_section)
        self.assertIn("release-config.json", lifecycle_section)
        # Ensure the runner invocation step itself does not receive media or R2 secrets.
        runner_step = lifecycle_section.split(
            "      - name: Download pinned Linux ISO and run disposable QEMU 6-phase lifecycle harness (no media secrets)\n",
            1,
        )[1].split("      - name: Clean up disposable VM workspace\n", 1)[0]
        self.assertNotIn("secrets.", runner_step)


if __name__ == "__main__":
    unittest.main()
