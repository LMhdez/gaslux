#!/usr/bin/env python3
"""Unit tests for real VM guest instrumentation seed and serial integrity verifier."""
from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from auto_tests.tools import gaslux_vm_guest_seed as seed


def _make_log(esp: str, bcd: str, winre: str, data: str, extra: str = "") -> str:
    return (
        "booting...\n"
        "GASLUX_WINRE_LOCATION=0/4/Recovery\\WindowsRE\n"
        f"GASLUX_INTEGRITY_ESP={esp}\n"
        f"GASLUX_INTEGRITY_BCD={bcd}\n"
        f"GASLUX_INTEGRITY_WINRE={winre}\n"
        f"GASLUX_INTEGRITY_DATA={data}\n"
        f"{extra}\n"
    )


class VmGuestSeedTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("pwsh"), "pwsh is required to execute the Windows telemetry probe")
    def test_windows_product_telemetry_observes_only_bound_progress(self):
        # Evaluate the real collector functions without running Windows setup.
        helpers = seed.WINDOWS_COLLECTOR_PS1.split("function Update-GasluxProductProgress", 1)[1]
        helpers = "function Update-GasluxProductProgress" + helpers.split("function Start-GasluxProduct", 1)[0]
        fixture = r"""
$ErrorActionPreference = 'Stop'
function Send-Serial([string]$Line) { $Line }
function Capture-Progress([string]$Label) {
  $Label
  Update-GasluxProductProgress $txn $progress 'installation-started'
}
function Set-Ledger([int]$Revision, [string]$PlanId = $txn) {
  @{
    schemaVersion = 1; planId = $PlanId; revision = $Revision
    progress = @{ stage = 'live-iso-download'; overallPercent = 25 }
  } | ConvertTo-Json -Compress | Set-Content -LiteralPath $ledgerPath
}

$env:SystemDrive = $PSScriptRoot
$env:ProgramData = Join-Path $PSScriptRoot 'ProgramData'
$txn = 'a' * 32
$other = 'b' * 32
$txnDir = Join-Path $env:ProgramData "Libertix\UefiRecovery\$txn"
$mediaDir = Join-Path $env:ProgramData "Libertix\Downloads\$txn\live-media"
$otherMediaDir = Join-Path $env:ProgramData "Libertix\Downloads\$other\live-media"
[IO.Directory]::CreateDirectory($txnDir) | Out-Null
[IO.Directory]::CreateDirectory($mediaDir) | Out-Null
[IO.Directory]::CreateDirectory($otherMediaDir) | Out-Null
$ledgerPath = Join-Path $txnDir 'installation-state.json'
$planPath = Join-Path $txnDir 'installation-plan.json'
$isoName = 'gaslux-installer-uefi.iso'
$iso = Join-Path $mediaDir $isoName
function Set-Plan([string]$Url, [string]$Directory, [string]$Id) {
  @{
    schemaVersion = 4; planId = $Id; runtime = @{ recoveryRunId = $Id }
    distribution = @{ liveIsoUrl = $Url }
  } | ConvertTo-Json -Compress -Depth 5 | Set-Content -LiteralPath (Join-Path $Directory 'installation-plan.json')
}
$progress = @{ Revision = -1; Bytes = [int64]0; LedgerStage = '' }
Set-Ledger 2
[IO.File]::WriteAllBytes($iso, [byte[]]::new(10))
Capture-Progress 'missing-plan'
foreach ($badPlan in @(
  @{ schemaVersion = 4; planId = $other; runtime = @{ recoveryRunId = $txn } },
  @{ schemaVersion = 4; planId = $txn; runtime = @{ recoveryRunId = $other } },
  @{ schemaVersion = 4; planId = $txn; recoveryRunId = $txn },
  @{ schemaVersion = 4; runtime = @{ recoveryRunId = $txn } },
  @{ schemaVersion = 99; planId = $txn; runtime = @{ recoveryRunId = $txn } }
)) {
  $badPlan | ConvertTo-Json -Compress | Set-Content -LiteralPath $planPath
  Capture-Progress 'invalid-plan'
}

Set-Plan 'https://example.test/filepool/gaslux-installer-uefi.iso' $txnDir $txn
Capture-Progress 'bound'
[IO.File]::WriteAllBytes((Join-Path $mediaDir "$isoName.partial"), [byte[]]::new(50))
[IO.File]::WriteAllBytes((Join-Path $otherMediaDir $isoName), [byte[]]::new(50))
[IO.File]::WriteAllBytes((Join-Path $mediaDir 'libertix-installer-uefi.iso'), [byte[]]::new(40))
Capture-Progress 'unrelated-growth-and-duplicate'
Set-Ledger 3 $other
Capture-Progress 'wrong-ledger'
[IO.File]::WriteAllBytes($iso, [byte[]]::new(15))
Set-Ledger 3
Capture-Progress 'growth'
[IO.File]::WriteAllBytes($iso, [byte[]]::new(2))
Set-Ledger 2
Capture-Progress 'stale'
if ($IsLinux) {
  $stream = [IO.File]::OpenWrite($iso)
  try { $stream.SetLength(2GB + 1) } finally { $stream.Dispose() }
  Capture-Progress 'oversized'
}
[IO.File]::WriteAllBytes((Join-Path $mediaDir 'other-installer-uefi.iso'), [byte[]]::new(25))
Set-Plan 'https://example.test/filepool/other-installer-uefi.iso' $txnDir $txn
Capture-Progress 'unknown-name'
$legacyTxn = 'c' * 32
$legacyDir = Join-Path $env:ProgramData "Libertix\UefiRecovery\$legacyTxn"
$legacyMediaDir = Join-Path $env:ProgramData "Libertix\Downloads\$legacyTxn\live-media"
[IO.Directory]::CreateDirectory($legacyDir) | Out-Null
[IO.Directory]::CreateDirectory($legacyMediaDir) | Out-Null
[IO.File]::WriteAllBytes((Join-Path $legacyMediaDir $isoName), [byte[]]::new(30))
[IO.File]::WriteAllBytes((Join-Path $legacyMediaDir 'libertix-installer-uefi.iso'), [byte[]]::new(99))
@{ schemaVersion = 1; planId = $legacyTxn; revision = 1
   progress = @{ stage = 'live-iso-download'; overallPercent = 25 } } |
  ConvertTo-Json -Compress -Depth 5 | Set-Content -LiteralPath (Join-Path $legacyDir 'installation-state.json')
Set-Plan 'https://example.test/filepool/libertix-installer-uefi.iso' $legacyDir $legacyTxn
'legacy-source-url'
$legacyProgress = @{ Revision = -1; Bytes = [int64]0; LedgerStage = '' }
Update-GasluxProductProgress $legacyTxn $legacyProgress 'installation-started'

$ackPath = Join-Path $txnDir 'stage-ack.json'
"missing-ack=$(Test-InstallationStartAcknowledged $ackPath 8 $txn)"
@{ schemaVersion = 1; sequence = 8; transactionId = $other } |
  ConvertTo-Json -Compress | Set-Content -LiteralPath $ackPath
"wrong-txn-ack=$(Test-InstallationStartAcknowledged $ackPath 8 $txn)"
@{ schemaVersion = 1; sequence = 8; transactionId = $txn } |
  ConvertTo-Json -Compress | Set-Content -LiteralPath $ackPath
"wrong-sequence-ack=$(Test-InstallationStartAcknowledged $ackPath 7 $txn)"
"matching-ack=$(Test-InstallationStartAcknowledged $ackPath 8 $txn)"
"""
        with tempfile.TemporaryDirectory(dir=".") as tmp:
            path = Path(tmp) / "exercise-collector.ps1"
            path.write_text(helpers + fixture, encoding="utf-8")
            proc = subprocess.run(["pwsh", "-NoProfile", "-File", str(path.resolve())],
                                  text=True, capture_output=True, timeout=30)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout.splitlines(), [
            "missing-plan", *["invalid-plan"] * 5, "bound",
            "GASLUX_PRODUCT_LEDGER=rev=2;stage=live-iso-download;pct=25",
            "GASLUX_PRODUCT_BYTES=bytes=10;delta=10;stage=live-iso-download",
            "unrelated-growth-and-duplicate", "wrong-ledger", "growth",
            "GASLUX_PRODUCT_LEDGER=rev=3;stage=live-iso-download;pct=25",
            "GASLUX_PRODUCT_BYTES=bytes=15;delta=5;stage=live-iso-download",
            "stale", *(["oversized"] if sys.platform == "linux" else []),
            "unknown-name", "legacy-source-url",
            "GASLUX_PRODUCT_LEDGER=rev=1;stage=live-iso-download;pct=25",
            "GASLUX_PRODUCT_BYTES=bytes=30;delta=30;stage=live-iso-download",
            "missing-ack=False", "wrong-txn-ack=False",
            "wrong-sequence-ack=False", "matching-ack=True",
        ])

    def test_collector_destination_matches_installer_iso_name_contract(self):
        root = Path(__file__).resolve().parents[2]
        installer = (root / "Scripts/libertix-uefi-install.ps1").read_text(encoding="utf-8")
        staging = (root / "Scripts/uefi/Libertix.Uefi.Staging.ps1").read_text(encoding="utf-8")
        self.assertIn('$InstallerIsoName = "gaslux-installer-uefi.iso"', installer)
        self.assertIn('$isoPath = Join-Path $tmpDir $InstallerIsoName', staging)
        self.assertIn(
            '"ProgramData\\Libertix\\Downloads\\$Txn\\live-media\\gaslux-installer-uefi.iso"',
            seed.WINDOWS_COLLECTOR_PS1,
        )

    def test_verify_windows_integrity_pair_matches_only_identical_64hex(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp) / "base.log"
            ret = Path(tmp) / "ret.log"
            h_esp, h_bcd, h_winre, h_data = "1" * 64, "2" * 64, "3" * 64, "4" * 64
            base.write_text(_make_log(h_esp, h_bcd, h_winre, h_data, "GASLUX_WIN_READY"), encoding="utf-8")
            ret.write_text(_make_log(h_esp, h_bcd, h_winre, h_data, "GASLUX_WINDOWS_RETURN_OK"), encoding="utf-8")
            self.assertFalse(seed.verify_windows_integrity_pair(base, ret)[0]["bcd"])
            verified, b_map, r_map = seed.verify_windows_integrity_pair(
                base, ret, baseline_bcd=h_bcd, return_bcd=h_bcd)
            self.assertEqual(verified, {"esp": True, "bcd": True, "winre": True, "windows_data": True})
            self.assertEqual(b_map, r_map)
            ret.write_text(ret.read_text().replace("0/4/", "0/5/"))
            self.assertFalse(seed.verify_windows_integrity_pair(base, ret)[0]["winre"])

    def test_verify_windows_integrity_pair_fails_closed_on_tamper_or_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp) / "base.log"
            ret = Path(tmp) / "ret.log"
            h_esp, h_bcd, h_winre, h_data = "a" * 64, "b" * 64, "c" * 64, "d" * 64
            base.write_text(_make_log(h_esp, h_bcd, h_winre, h_data), encoding="utf-8")
            ret.write_text(_make_log(h_esp, "e" * 64, h_winre, h_data), encoding="utf-8")
            verified, _, _ = seed.verify_windows_integrity_pair(base, ret, baseline_bcd=h_bcd, return_bcd="e" * 64)
            self.assertEqual(verified, {"esp": True, "bcd": False, "winre": True, "windows_data": True})

            missing = Path(tmp) / "missing.log"
            verified_missing, _, _ = seed.verify_windows_integrity_pair(base, missing)
            self.assertFalse(any(verified_missing.values()))

    def test_write_guest_seed_bundle_records_sha256_and_no_simulated_markers(self):
        with tempfile.TemporaryDirectory() as tmp:
            manifest = seed.write_guest_seed_bundle(
                Path(tmp),
                distro="zorin",
                firmware="uefi-gpt",
                candidate_head="f" * 40,
            )
            self.assertEqual(manifest["schema"], "gaslux-vm-guest-seed-v1")
            self.assertEqual(manifest["distro"], "zorin")
            self.assertEqual(manifest["candidate_head"], "f" * 40)
            self.assertFalse(manifest["simulated_markers"])
            self.assertIn("collect-windows-integrity.ps1", manifest["files"])
            self.assertIn("collect-linux-evidence.sh", manifest["files"])
            self.assertTrue((Path(tmp) / "seed-manifest.json").exists())

    def test_linux_collector_requires_real_state_transitions(self):
        import os
        import subprocess
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            script = root / "collect-linux-evidence.sh"
            script.write_text(seed.LINUX_COLLECTOR_SH, encoding="utf-8")
            script.chmod(0o755)
            serial = root / "serial.log"
            os_release = root / "os-release"
            os_release.write_text("ID=zorin\n", encoding="utf-8")
            fstab = root / "fstab"
            fstab.write_text("UUID=1234 / ext4 defaults 0 1\n", encoding="utf-8")
            boot_dir = root / "boot"
            boot_dir.mkdir()
            (boot_dir / "vmlinuz-6.8.0").write_bytes(b"kernel-bytes")
            boot_id = root / "boot_id"
            boot_id.write_text("new-boot-id\n", encoding="utf-8")

            def run_phase(phase: str, extra: dict[str, str]):
                serial.write_text("", encoding="utf-8")
                env = dict(
                    os.environ,
                    GASLUX_SERIAL_DEV=str(serial),
                    GASLUX_OS_RELEASE=str(os_release),
                    GASLUX_FSTAB_PATH=str(fstab),
                    GASLUX_BOOT_DIR=str(boot_dir),
                    GASLUX_KERNEL_RELEASE_OVERRIDE="6.8.0",
                    GASLUX_BOOT_ID_PATH=str(boot_id),
                    **extra,
                )
                proc = subprocess.run(["sh", str(script), phase, "zorin"], env=env, check=False)
                return proc.returncode, serial.read_text(encoding="utf-8")

            # Live overlay root must never emit OK markers.
            rc, out = run_phase("install_handoff", {"GASLUX_ROOT_DEV_OVERRIDE": "/dev/loop0", "GASLUX_ROOT_FSTYPE_OVERRIDE": "overlay"})
            self.assertEqual(rc, 3)
            self.assertIn("GASLUX_UNVERIFIED_PHASE=install_handoff", out)
            self.assertNotIn("GASLUX_INSTALL_OK", out)

            # Same boot_id must not certify update_reboot.
            rc, out = run_phase("update_reboot", {"GASLUX_ROOT_DEV_OVERRIDE": "/dev/vda5", "GASLUX_ROOT_FSTYPE_OVERRIDE": "ext4", "GASLUX_PREV_BOOT_ID": "new-boot-id"})
            self.assertEqual(rc, 3)
            self.assertNotIn("GASLUX_UPDATE_REBOOT_OK", out)

            # Rollback must never self-certify from Linux shell.
            rc, out = run_phase("rollback", {"GASLUX_ROOT_DEV_OVERRIDE": "/dev/vda5", "GASLUX_ROOT_FSTYPE_OVERRIDE": "ext4"})
            self.assertEqual(rc, 3)
            self.assertIn("GASLUX_UNVERIFIED_PHASE=rollback", out)
            self.assertNotIn("GASLUX_ROLLBACK_OK", out)

            # Persistent root + fstab + kernel + changed boot_id pass their respective phases.
            rc, out = run_phase("install_handoff", {"GASLUX_ROOT_DEV_OVERRIDE": "/dev/vda5", "GASLUX_ROOT_FSTYPE_OVERRIDE": "ext4"})
            self.assertEqual(rc, 0)
            self.assertIn("GASLUX_INSTALL_OK", out)
            rc, out = run_phase("update_reboot", {"GASLUX_ROOT_DEV_OVERRIDE": "/dev/vda5", "GASLUX_ROOT_FSTYPE_OVERRIDE": "ext4", "GASLUX_PREV_BOOT_ID": "old-boot-id"})
            self.assertEqual(rc, 0)
            self.assertIn("GASLUX_UPDATE_REBOOT_OK", out)

    def test_expected_os_release_id_mapping(self):
        self.assertEqual(seed.expected_os_release_id("mint"), "linuxmint")
        self.assertEqual(seed.expected_os_release_id("zorin"), "zorin")
        self.assertEqual(seed.expected_os_release_id("nobara"), "nobara")
        self.assertEqual(seed.expected_os_release_id("popos"), "pop")
        self.assertEqual(seed.expected_os_release_id("q4os"), "debian")
        self.assertEqual(seed.expected_os_release_id("cachyos"), "cachyos")
        self.assertEqual(seed.expected_os_release_id("bazzite"), "bazzite")

    def test_parse_kv_markers_rejects_echo_conflict_and_replay(self):
        text = (
            "root@vm:~# GASLUX_LINUX_ID=wrong\n"
            "echo GASLUX_ROOT_FSTYPE=ext4\n"
            "printf GASLUX_RUN_ID=stale\n"
            "GASLUX_RUN_ID=run-123\n"
            "GASLUX_LINUX_ID=linuxmint\n"
            "GASLUX_ROOT_FSTYPE=ext4\n"
        )
        kv, errs = seed.parse_kv_markers(text, run_id="run-123")
        self.assertEqual(errs, [])
        self.assertEqual(kv["GASLUX_LINUX_ID"], "linuxmint")
        self.assertEqual(kv["GASLUX_ROOT_FSTYPE"], "ext4")

        # Replay from prior run rejected.
        _, replay_errs = seed.parse_kv_markers(text, run_id="run-999")
        self.assertTrue(any("run_id_mismatch" in e for e in replay_errs))

        # Missing run_id rejected when expected.
        _, missing_errs = seed.parse_kv_markers("GASLUX_LINUX_ID=linuxmint\n", run_id="run-123")
        self.assertIn("missing_run_id", missing_errs)

        # Conflicting duplicate key rejected and omitted.
        dup_kv, dup_errs = seed.parse_kv_markers(
            "GASLUX_ROOT_UUID=aaaa-bbbb\nGASLUX_ROOT_UUID=cccc-dddd\n"
        )
        self.assertNotIn("GASLUX_ROOT_UUID", dup_kv)
        self.assertIn("duplicate_conflicting_marker:GASLUX_ROOT_UUID", dup_errs)

    def test_progress_markers_do_not_conflict_with_kv_markers(self):
        text = (
            "GASLUX_RUN_ID=r1\n"
            "GASLUX_COLLECTOR_READ=baseline/ESP\n"
            "GASLUX_COLLECTOR_READ=baseline/WINRE\n"
            "GASLUX_COLLECTOR_READ=baseline/DATA\n"
            "GASLUX_WINRE_STATE=baseline/disabled staged=True\n"
            "GASLUX_WINRE_STATE=baseline/enable-requested\n"
            "GASLUX_COLLECTOR_DETAIL=baseline/ESP type code message\n"
            "GASLUX_COLLECTOR_DETAIL=baseline/WINRE other code message\n"
            "GASLUX_DISK_ID=GPT:abc:disk:100\n"
            "GASLUX_RUN_ID=r1\n"
        )
        kv, errs = seed.parse_kv_markers(text, run_id="r1")
        self.assertEqual(errs, [])
        self.assertEqual(kv["GASLUX_DISK_ID"], "GPT:abc:disk:100")
        for key in seed.PROGRESS_MARKER_KEYS:
            self.assertNotIn(key, kv)

    def test_verify_linux_boot_evidence_positive_and_negative(self):
        ksha = "a" * 64
        valid = (
            "GASLUX_RUN_ID=r1\n"
            "GASLUX_LINUX_ID=linuxmint\n"
            "GASLUX_ROOT_DEV=/dev/sda5\n"
            "GASLUX_ROOT_FSTYPE=ext4\n"
            "GASLUX_ROOT_UUID=12345678-1234-1234-1234-1234567890ab\n"
            f"GASLUX_KERNEL_SHA256={ksha}\n"
            "GASLUX_BOOT_ID=boot-1\n"
            "GASLUX_BOOTLOADER_OK=1\n"
            "GASLUX_ACCOUNT_OK=1\n"
            "GASLUX_LINUX_BOOT_OK\n"
        )
        ok, kv, errs = seed.verify_linux_boot_evidence(
            valid,
            expected_distro="mint",
            expected_root_uuid="12345678-1234-1234-1234-1234567890ab",
            run_id="r1",
        )
        self.assertTrue(ok, errs)
        self.assertEqual(kv["GASLUX_LINUX_ID"], "linuxmint")

        # Negative matrix: wrong distro, live roots, wrong UUID, bootloader/account fail, replay.
        for label, bad_text in (
            ("wrong_distro", valid.replace("linuxmint", "mint")),
            ("live_overlay", valid.replace("ext4", "overlay")),
            ("live_squashfs", valid.replace("ext4", "squashfs")),
            ("live_tmpfs", valid.replace("ext4", "tmpfs")),
            ("wrong_uuid", valid.replace("12345678-", "99999999-")),
            ("no_kernel_sha", valid.replace(ksha, "not-a-sha")),
            ("bootloader_fail", valid.replace("GASLUX_BOOTLOADER_OK=1", "GASLUX_BOOTLOADER_OK=0")),
            ("account_fail", valid.replace("GASLUX_ACCOUNT_OK=1", "GASLUX_ACCOUNT_OK=0")),
            ("replayed_run", valid.replace("GASLUX_RUN_ID=r1", "GASLUX_RUN_ID=old")),
            ("collector_err", valid + "GASLUX_ERROR=distro_mismatch\n"),
        ):
            with self.subTest(label=label):
                ok_bad, _, _ = seed.verify_linux_boot_evidence(
                    bad_text,
                    expected_distro="mint",
                    expected_root_uuid="12345678-1234-1234-1234-1234567890ab",
                    run_id="r1",
                )
                self.assertFalse(ok_bad)

    def test_verify_update_reboot_evidence_positive_and_negative(self):
        ksha = "b" * 64
        valid = (
            "GASLUX_RUN_ID=r2\n"
            "GASLUX_LINUX_ID=linuxmint\n"
            "GASLUX_ROOT_FSTYPE=ext4\n"
            "GASLUX_ROOT_UUID=11111111-2222-3333-4444-555555555555\n"
            f"GASLUX_KERNEL_SHA256={ksha}\n"
            "GASLUX_BOOT_ID=boot-2\n"
            "GASLUX_PKG_BEFORE=1.0.0\n"
            "GASLUX_PKG_AFTER=1.0.1\n"
            "GASLUX_PKG_NAME=base-files\n"
            "GASLUX_PKG_INSTALLED=1.0.1\n"
            "GASLUX_UPDATE_REBOOT_OK\n"
        )
        ok, _, errs = seed.verify_update_reboot_evidence(
            valid,
            expected_distro="mint",
            expected_root_uuid="11111111-2222-3333-4444-555555555555",
            previous_boot_id="boot-1",
            run_id="r2",
        )
        self.assertTrue(ok, errs)

        for label, bad_text in (
            ("same_boot_id", valid.replace("boot-2", "boot-1")),
            ("no_version_change", valid.replace("1.0.1", "1.0.0")),
            ("missing_version", valid.replace("GASLUX_PKG_AFTER=1.0.1\n", "")),
            ("missing_installed_version", valid.replace("GASLUX_PKG_INSTALLED=1.0.1\n", "")),
            ("installed_version_mismatch", valid.replace("GASLUX_PKG_INSTALLED=1.0.1", "GASLUX_PKG_INSTALLED=9.9.9")),
            ("installed_equals_before", valid.replace("GASLUX_PKG_INSTALLED=1.0.1", "GASLUX_PKG_INSTALLED=1.0.0")),
            ("wrong_uuid", valid.replace("11111111-", "aaaaaaaa-")),
            ("live_root", valid.replace("ext4", "squashfs")),
            ("replayed_run", valid.replace("r2", "r0")),
        ):
            with self.subTest(label=label):
                ok_bad, _, _ = seed.verify_update_reboot_evidence(
                    bad_text,
                    expected_distro="mint",
                    expected_root_uuid="11111111-2222-3333-4444-555555555555",
                    previous_boot_id="boot-1",
                    run_id="r2",
                )
                self.assertFalse(ok_bad)

    def test_verify_windows_geometry(self):
        base = "GASLUX_DISK_ID=GPT:abc:disk0:100\nGASLUX_PART_GEOMETRY=1:2048:100:esp;2:4096:500:win\n"
        ok_legacy, _ = seed.verify_windows_geometry(base, base)
        self.assertFalse(ok_legacy)
        malformed = "GASLUX_DISK_ID=x\nGASLUX_PART_GEOMETRY=garbage\n"
        self.assertFalse(seed.verify_windows_geometry(malformed, malformed)[0])
        ok_disk, errs_disk = seed.verify_windows_geometry(base, base.replace("abc", "xyz"))
        self.assertFalse(ok_disk)
        self.assertTrue(any("disk_id_mismatch" in e for e in errs_disk))
        ok_geom, errs_geom = seed.verify_windows_geometry(base, base.replace("500", "400"))
        self.assertFalse(ok_geom)
        self.assertIn("part_geometry_mismatch", errs_geom)
        ok_miss, errs_miss = seed.verify_windows_geometry(base, "")
        self.assertFalse(ok_miss)
        self.assertIn("missing_disk_id", errs_miss)
        self.assertIn("missing_part_geometry", errs_miss)

    def test_geometry_denies_guest_snapshot_without_host_transaction_binding(self):
        disk_guid = "11111111-2222-3333-4444-555555555555"
        windows_partition_guid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
        windows_type_guid = "ebd0a0a2-b9e5-4433-87c0-68b6b72699c7"

        def guest_log(phase: str) -> str:
            observation = None
            if phase != "baseline":
                observation = {
                    "recoveryRunId": "0123456789abcdef0123456789abcdef",
                    "transactionSha256": "a" * 64,
                    "planSha256": "b" * 64,
                    "ledgerSha256": "c" * 64,
                    "baselineSha256": "d" * 64,
                }
            snapshot = {
                "schemaVersion": 1,
                "phase": phase,
                "runId": "run-1",
                "windowsDiskNumber": 0,
                "windowsPartitionGuid": windows_partition_guid,
                "transactionObservation": observation,
                "disks": [{
                    "number": 0,
                    "uniqueId": "guest-reported-disk",
                    "guid": disk_guid,
                    "signature": 0,
                    "sizeBytes": 8 * 1024 * 1024,
                    "partitionStyle": "GPT",
                    "logicalSectorSizeBytes": 512,
                    "physicalSectorSizeBytes": 4096,
                    "partitions": [{
                        "number": 1,
                        "offsetBytes": 1024 * 1024,
                        "sizeBytes": 4 * 1024 * 1024,
                        "guid": windows_partition_guid,
                        "gptType": windows_type_guid,
                        "mbrType": 0,
                        "isActive": False,
                        "isHidden": False,
                        "isReadOnly": False,
                        "noDefaultDriveLetter": False,
                    }],
                }],
            }
            encoded = base64.b64encode(json.dumps(snapshot).encode("utf-8")).decode("ascii")
            return (
                "GASLUX_RUN_ID=run-1\n"
                f"GASLUX_DISK_ID=GPT:{disk_guid}:guest-reported-disk:8388608\n"
                f"GASLUX_PART_GEOMETRY=1:1048576:4194304:{windows_type_guid}\n"
                f"GASLUX_STORAGE_SNAPSHOT_V1={encoded}\n"
            )

        baseline = guest_log("baseline")
        returned = guest_log("return")
        parsed_base, base_errors = seed.parse_windows_storage_snapshot(
            baseline, phase="baseline", run_id="run-1"
        )
        parsed_return, return_errors = seed.parse_windows_storage_snapshot(
            returned, phase="return", run_id="run-1"
        )
        self.assertEqual(base_errors, [])
        self.assertEqual(return_errors, [])
        self.assertIsNotNone(parsed_base)
        self.assertIsNotNone(parsed_return)

        verified, errors = seed.verify_windows_geometry(
            baseline, returned, run_id="run-1", phase="return"
        )
        self.assertFalse(verified)
        self.assertIn("trusted_transaction_binding_unavailable", errors)
        self.assertNotIn("invalid_storage_snapshot", errors)

    def test_geometry_allows_linux_partition_on_return_and_requires_full_restore_after_uninstall(self):
        disk_guid = "11111111-2222-3333-4444-555555555555"
        esp_guid = "aaaaaaaa-0000-4000-8000-000000000001"
        msr_guid = "aaaaaaaa-0000-4000-8000-000000000002"
        win_guid = "aaaaaaaa-0000-4000-8000-000000000003"
        rec_guid = "aaaaaaaa-0000-4000-8000-000000000004"
        linux_guid = "aaaaaaaa-0000-4000-8000-000000000005"
        esp_type = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"
        msr_type = "e3c9e316-0b5c-4db8-817d-f92df00215ae"
        win_type = "ebd0a0a2-b9e5-4433-87c0-68b6b72699c7"
        rec_type = "de94bba4-06d1-4d40-a16a-bfd50179d6ac"
        linux_type = "0fc63daf-8483-4772-8e79-3d69d8477de4"
        observation = {
            "recoveryRunId": "0123456789abcdef0123456789abcdef",
            "transactionSha256": "a" * 64,
            "planSha256": "b" * 64,
            "ledgerSha256": "c" * 64,
            "baselineSha256": "d" * 64,
        }

        def part(number, offset_mb, size_mb, guid, gpt_type):
            return {
                "number": number, "offsetBytes": offset_mb * 1024 * 1024,
                "sizeBytes": size_mb * 1024 * 1024, "guid": guid,
                "gptType": gpt_type, "mbrType": 0, "isActive": False,
                "isHidden": False, "isReadOnly": False, "noDefaultDriveLetter": False,
            }

        protected = [
            part(1, 1, 1, esp_guid, esp_type),
            part(2, 2, 1, msr_guid, msr_type),
            part(3, 4, 10, win_guid, win_type),
            part(4, 20, 2, rec_guid, rec_type),
        ]
        linux_part = part(5, 30, 10, linux_guid, linux_type)

        def guest_log(phase, partitions, observed=observation):
            snapshot = {
                "schemaVersion": 1, "phase": phase, "runId": "run-1",
                "windowsDiskNumber": 0, "windowsPartitionGuid": win_guid,
                "transactionObservation": observed,
                "disks": [{
                    "number": 0, "uniqueId": "disk-unique-1", "guid": disk_guid,
                    "signature": 0, "sizeBytes": 100 * 1024 * 1024,
                    "partitionStyle": "GPT", "logicalSectorSizeBytes": 512,
                    "physicalSectorSizeBytes": 4096, "partitions": partitions,
                }],
            }
            encoded = base64.b64encode(json.dumps(snapshot).encode("utf-8")).decode("ascii")
            geometry = ";".join(
                f"{p['number']}:{p['offsetBytes']}:{p['sizeBytes']}:{p['gptType']}"
                for p in partitions
            )
            return (
                "GASLUX_RUN_ID=run-1\n"
                f"GASLUX_DISK_ID=GPT:{disk_guid}:disk-unique-1:{100 * 1024 * 1024}\n"
                f"GASLUX_PART_GEOMETRY={geometry}\n"
                f"GASLUX_STORAGE_SNAPSHOT_V1={encoded}\n"
            )

        baseline = guest_log("baseline", protected)
        dual_boot = guest_log("return", protected + [linux_part])
        binding = seed.require_transaction_binding(baseline, dual_boot, run_id="run-1")
        ok, errs = seed.verify_windows_geometry(
            baseline, dual_boot, run_id="run-1", phase="return", binding=binding
        )
        self.assertTrue(ok, errs)

        # Return cannot move or resize a protected Windows partition.
        moved = [dict(protected[0], sizeBytes=protected[0]["sizeBytes"] - 512)]
        bad_return = guest_log("return", moved + protected[1:] + [linux_part])
        bad_binding = seed.require_transaction_binding(baseline, bad_return, run_id="run-1")
        ok_moved, moved_errs = seed.verify_windows_geometry(
            baseline, bad_return, run_id="run-1", phase="return", binding=bad_binding
        )
        self.assertFalse(ok_moved)
        self.assertIn("part_geometry_mismatch", moved_errs)

        # Post-uninstall must restore the complete baseline layout; a leftover
        # Linux partition is rejected even when every protected partition matches.
        leftover = guest_log("post_uninstall", protected + [linux_part])
        leftover_binding = seed.require_transaction_binding(
            baseline, leftover, run_id="run-1", phase="post_uninstall"
        )
        ok_leftover, leftover_errs = seed.verify_windows_geometry(
            baseline, leftover, run_id="run-1", phase="post_uninstall", binding=leftover_binding
        )
        self.assertFalse(ok_leftover)
        self.assertIn("partitions_not_restored", leftover_errs)

        restored = guest_log("post_uninstall", protected)
        restored_binding = seed.require_transaction_binding(
            baseline, restored, run_id="run-1", phase="post_uninstall"
        )
        ok_restored, restored_errs = seed.verify_windows_geometry(
            baseline, restored, run_id="run-1", phase="post_uninstall", binding=restored_binding
        )
        self.assertTrue(ok_restored, restored_errs)

    def test_transaction_binding_requires_identical_two_phase_observation(self):
        disk_guid = "11111111-2222-3333-4444-555555555555"
        windows_partition_guid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
        windows_type_guid = "ebd0a0a2-b9e5-4433-87c0-68b6b72699c7"
        observation = {
            "recoveryRunId": "0123456789abcdef0123456789abcdef",
            "transactionSha256": "a" * 64,
            "planSha256": "b" * 64,
            "ledgerSha256": "c" * 64,
            "baselineSha256": "d" * 64,
        }

        def guest_log(phase: str, observed=observation) -> str:
            snapshot = {
                "schemaVersion": 1,
                "phase": phase,
                "runId": "run-1",
                "windowsDiskNumber": 0,
                "windowsPartitionGuid": windows_partition_guid,
                "transactionObservation": observed,
                "disks": [{
                    "number": 0,
                    "uniqueId": "guest-reported-disk",
                    "guid": disk_guid,
                    "signature": 0,
                    "sizeBytes": 8 * 1024 * 1024,
                    "partitionStyle": "GPT",
                    "logicalSectorSizeBytes": 512,
                    "physicalSectorSizeBytes": 4096,
                    "partitions": [{
                        "number": 1,
                        "offsetBytes": 1024 * 1024,
                        "sizeBytes": 4 * 1024 * 1024,
                        "guid": windows_partition_guid,
                        "gptType": windows_type_guid,
                        "mbrType": 0,
                        "isActive": False,
                        "isHidden": False,
                        "isReadOnly": False,
                        "noDefaultDriveLetter": False,
                    }],
                }],
            }
            encoded = base64.b64encode(json.dumps(snapshot).encode("utf-8")).decode("ascii")
            return (
                "GASLUX_RUN_ID=run-1\n"
                f"GASLUX_DISK_ID=GPT:{disk_guid}:guest-reported-disk:8388608\n"
                f"GASLUX_PART_GEOMETRY=1:1048576:4194304:{windows_type_guid}\n"
                f"GASLUX_STORAGE_SNAPSHOT_V1={encoded}\n"
            )

        baseline = guest_log("baseline")
        returned = guest_log("return")
        binding = seed.require_transaction_binding(baseline, returned, run_id="run-1")
        self.assertEqual(binding.recovery_run_id, observation["recoveryRunId"])
        self.assertEqual(len(binding.digest), 64)
        self.assertFalse(binding.receipt()["guest_authenticated"])

        verified, errors = seed.verify_windows_geometry(
            baseline, returned, run_id="run-1", phase="return", binding=binding
        )
        self.assertTrue(verified, errors)
        self.assertEqual(errors, [])

        for label, expected, other in (
            ("wrong_run", "trusted_transaction_binding_mismatch",
             seed.require_transaction_binding(baseline, returned, run_id="run-1")),
            ("missing", "trusted_transaction_binding_unavailable", None),
            ("wrong_phase", "trusted_transaction_binding_mismatch", seed.TransactionBinding(
                run_id="run-1", baseline_phase="baseline", compared_phase="post_uninstall",
                recovery_run_id=binding.recovery_run_id,
                transaction_sha256=binding.transaction_sha256, plan_sha256=binding.plan_sha256,
                ledger_sha256=binding.ledger_sha256, baseline_sha256=binding.baseline_sha256,
            )),
        ):
            with self.subTest(label=label):
                ok, errs = seed.verify_windows_geometry(
                    baseline, returned, run_id="other-run", phase="return", binding=other
                )
                self.assertFalse(ok)
                self.assertIn(expected, errs)

        self.assertFalse(seed.verify_windows_geometry(
            baseline, returned, run_id="run-1", phase="return")[0])
        changed = dict(observation, transactionSha256="e" * 64)
        with self.assertRaises(ValueError):
            seed.require_transaction_binding(baseline, guest_log("return", changed), run_id="run-1")
        self.assertFalse(seed.verify_windows_geometry(
            baseline, guest_log("return", changed), run_id="run-1", phase="return",
            binding=binding,
        )[0])
        missing_observation = {
            "schemaVersion": 1, "phase": "return", "runId": "run-1", "windowsDiskNumber": 0,
            "windowsPartitionGuid": windows_partition_guid, "transactionObservation": None,
            "disks": [],
        }
        encoded = base64.b64encode(json.dumps(missing_observation).encode("utf-8")).decode("ascii")
        with self.assertRaises(ValueError):
            seed.require_transaction_binding(
                baseline, "GASLUX_STORAGE_SNAPSHOT_V1=" + encoded, run_id="run-1"
            )

    def test_linux_collector_strict_pkg_update_and_mint_os_release(self):
        import hashlib
        import os
        import subprocess
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            script = root / "collect-linux-evidence.sh"
            script.write_text(seed.LINUX_COLLECTOR_SH, encoding="utf-8")
            script.chmod(0o755)
            serial = root / "serial.log"
            os_release = root / "os-release"
            os_release.write_text("ID=linuxmint\n", encoding="utf-8")
            boot_dir = root / "boot"
            boot_dir.mkdir()
            (boot_dir / "vmlinuz-6.8.0").write_bytes(b"running-kernel-bytes")
            (boot_dir / "vmlinuz-9.99.0").write_bytes(b"unrelated-later-kernel")
            boot_id = root / "boot_id"
            boot_id.write_text("boot-new\n", encoding="utf-8")
            # Native package query stand-in: proves the collector reads the
            # installed version instead of echoing a supplied value.
            fake_bin = root / "bin"
            fake_bin.mkdir()
            installed_file = root / "installed-version"
            dpkg_query = fake_bin / "dpkg-query"
            dpkg_query.write_text(
                "#!/bin/sh\ncat \"$FAKE_INSTALLED_FILE\"\n", encoding="utf-8"
            )
            dpkg_query.chmod(0o755)

            def run(expected_distro: str, extra: dict[str, str], installed: str = "1.1"):
                serial.write_text("", encoding="utf-8")
                installed_file.write_text(installed, encoding="utf-8")
                env = dict(
                    os.environ,
                    GASLUX_SERIAL_DEV=str(serial),
                    GASLUX_OS_RELEASE=str(os_release),
                    # Backslashes cause GNU sha256sum to escape the filename and prefix its output.
                    GASLUX_BOOT_DIR=boot_dir.as_posix(),
                    GASLUX_BOOT_ID_PATH=str(boot_id),
                    GASLUX_KERNEL_RELEASE_OVERRIDE="6.8.0",
                    GASLUX_ROOT_DEV_OVERRIDE="/dev/sda5",
                    GASLUX_ROOT_FSTYPE_OVERRIDE="ext4",
                    GASLUX_PREV_BOOT_ID="boot-old",
                    GASLUX_REQUIRE_PKG_UPDATE="1",
                    GASLUX_PKG_NAME="base-files",
                    FAKE_INSTALLED_FILE=str(installed_file),
                    PATH=f"{fake_bin}:{os.environ.get('PATH', '')}",
                )
                env.pop("OS_ID", None)
                env.update(extra)
                proc = subprocess.run(["sh", str(script), "update_reboot", expected_distro], env=env, check=False)
                return proc.returncode, serial.read_text(encoding="utf-8")

            rc_bad_id, out_bad_id = run("mint", {"GASLUX_PKG_BEFORE": "1.0", "GASLUX_PKG_AFTER": "1.1"})
            self.assertEqual(rc_bad_id, 1)
            self.assertIn("distro_mismatch:linuxmint!=mint", out_bad_id)

            rc_same, out_same = run("linuxmint", {"GASLUX_PKG_BEFORE": "1.0", "GASLUX_PKG_AFTER": "1.0"})
            self.assertEqual(rc_same, 3)
            self.assertIn("GASLUX_ERROR=update_no_version_change", out_same)
            self.assertNotIn("GASLUX_UPDATE_REBOOT_OK", out_same)

            rc_mismatch, out_mismatch = run(
                "linuxmint", {"GASLUX_PKG_BEFORE": "1.0", "GASLUX_PKG_AFTER": "1.1"}, installed="1.0"
            )
            self.assertEqual(rc_mismatch, 3)
            self.assertIn("GASLUX_ERROR=update_pkg_version_mismatch", out_mismatch)
            self.assertNotIn("GASLUX_UPDATE_REBOOT_OK", out_mismatch)

            rc_missing, out_missing = run(
                "linuxmint", {"GASLUX_PKG_BEFORE": "1.0", "GASLUX_PKG_AFTER": "1.1"}, installed=""
            )
            self.assertEqual(rc_missing, 3)
            self.assertIn("GASLUX_ERROR=update_pkg_query_failed", out_missing)

            rc_ok, out_ok = run("linuxmint", {"GASLUX_PKG_BEFORE": "1.0", "GASLUX_PKG_AFTER": "1.1"})
            self.assertEqual(rc_ok, 0)
            self.assertIn("GASLUX_UPDATE_REBOOT_OK", out_ok)
            self.assertIn("GASLUX_PKG_AFTER=1.1", out_ok)
            self.assertIn("GASLUX_PKG_INSTALLED=1.1", out_ok)
            rc_stale_os_id, out_stale_os_id = run(
                "linuxmint", {"OS_ID": "bazzite", "GASLUX_PKG_BEFORE": "1.0", "GASLUX_PKG_AFTER": "1.1"}
            )
            self.assertEqual(rc_stale_os_id, 0)
            self.assertIn("GASLUX_PKG_INSTALLED=1.1", out_stale_os_id)
            self.assertNotIn("GASLUX_BOOTED_DEPLOYMENT_ID=", out_stale_os_id)
            running_sha = hashlib.sha256(b"running-kernel-bytes").hexdigest()
            self.assertIn(f"GASLUX_KERNEL_SHA256={running_sha}", out_ok)
            self.assertIn("GASLUX_KERNEL_RELEASE=6.8.0", out_ok)
            self.assertNotEqual(
                running_sha, hashlib.sha256(b"unrelated-later-kernel").hexdigest()
            )

    def test_write_guest_seed_bundle_includes_os_release_and_run_id(self):
        with tempfile.TemporaryDirectory() as tmp:
            manifest = seed.write_guest_seed_bundle(
                Path(tmp),
                distro="mint",
                firmware="uefi-gpt",
                candidate_head="c" * 40,
                run_id="run-42",
            )
            self.assertEqual(manifest["os_release_id"], "linuxmint")
            self.assertEqual(manifest["run_id"], "run-42")


_GIB = 1024 ** 3


def _product_log(
    *,
    run_id: str = "1234-1",
    transaction_id: str = "a" * 32,
    exe_sha256: str = "b" * 64,
    stages: tuple[str, ...] = ("compatibility-running", "reboot-ready"),
    sequence: int | None = None,
    ack_extra: dict | None = None,
    duplicate_ack: bool = False,
    observation_run_id: str | None = None,
    product_exit_code: int = 0,
    ack_consumed: bool = True,
    omit_exit_markers: bool = False,
) -> str:
    sequence = len(stages) if sequence is None else sequence
    observation = {
        "schemaVersion": 1,
        "phase": "baseline",
        "runId": observation_run_id or run_id,
        "recoveryRunId": transaction_id,
        "transactionSha256": "1" * 64,
        "planSha256": "2" * 64,
        "ledgerSha256": "3" * 64,
        "baselineSha256": "4" * 64,
        "mediaLogSha256": "6" * 64,
        "exeSha256": exe_sha256,
        "sequence": sequence,
        "productExitCode": product_exit_code,
        "ackConsumed": ack_consumed,
    }
    ack = {
        "schemaVersion": 1,
        "sequence": sequence,
        "transactionId": transaction_id,
        **(ack_extra or {}),
    }
    encode = lambda value: base64.b64encode(
        json.dumps(value, separators=(",", ":")).encode("utf-8")
    ).decode("ascii")
    lines = [
        f"GASLUX_PRODUCT_EXE_SHA256={exe_sha256}",
        "GASLUX_PRODUCT_STARTING=1",
        *(f"GASLUX_PRODUCT_STAGE={stage}" for stage in stages),
        f"GASLUX_PRODUCT_TXN={transaction_id}",
        f"GASLUX_PRODUCT_SEQUENCE={sequence}",
        f"GASLUX_PRODUCT_ACK_V1={encode(ack)}",
    ]
    if not omit_exit_markers:
        lines.extend((
            "GASLUX_PRODUCT_EXIT_CODE=0",
            "GASLUX_PRODUCT_ACK_CONSUMED=1",
        ))
    lines.extend((
        f"GASLUX_PRODUCT_OBSERVATION_V1={encode(observation)}",
        "GASLUX_PRODUCT_READY=1",
    ))
    if duplicate_ack:
        lines.append(lines[6])
    return "\n".join(lines) + "\n"


def _valid_plan() -> dict:
    return {
        "schemaVersion": 5,
        "planId": "a" * 32,
        "firmware": "uefi",
        "distribution": {"id": "mint"},
        "runtime": {"recoveryRunId": "a" * 32},
        "disk": {
            "number": 0,
            "sizeBytes": 100 * _GIB,
            "logicalSectorSizeBytes": 512,
            "partitionStyle": "GPT",
            "windows": {"number": 3, "offsetBytes": 1 * 1024 * 1024, "sizeBytes": 60 * _GIB},
            "boot": {"number": 1, "offsetBytes": 60 * _GIB + 1024 * 1024, "sizeBytes": 100 * 1024 * 1024},
            "recovery": {"number": 4, "offsetBytes": 61 * _GIB, "sizeBytes": 1 * _GIB},
            "installer": {
                "finalOffsetBytes": 62 * _GIB,
                "finalSizeBytes": 32 * _GIB,
                "stagingSizeBytes": 34 * _GIB,
                "resizeMode": "windows-online",
            },
        },
        "allocation": {"sizeBytes": 100 * _GIB},
    }


class ProductRunTests(unittest.TestCase):
    def test_parse_product_run_binds_stage_sequence_ack_and_digests(self):
        parsed, errors = seed.parse_product_run(_product_log(), run_id="1234-1")
        self.assertEqual(errors, [])
        self.assertTrue(parsed["executed"])
        self.assertEqual(parsed["transaction_id"], "a" * 32)
        self.assertEqual(parsed["sequence"], 2)
        self.assertEqual(parsed["stages"], ["compatibility-running", "reboot-ready"])
        self.assertEqual(parsed["ack"], {
            "schemaVersion": 1, "sequence": 2, "transactionId": "a" * 32,
        })
        self.assertEqual(parsed["observation"]["planSha256"], "2" * 64)
        self.assertEqual(parsed["product_exit_code"], 0)
        self.assertTrue(parsed["ack_consumed"])
        raw = base64.b64decode(parsed["ack_raw_b64"], validate=True)
        self.assertEqual(parsed["ack_sha256"], hashlib.sha256(raw).hexdigest())
        self.assertEqual(len(parsed["ack_sha256"]), 64)

    def test_collector_sends_destructive_consent_only_for_the_warning_stage(self):
        script = seed.WINDOWS_COLLECTOR_PS1
        self.assertIn("function Get-SystemDiskConsentKey", script)
        self.assertIn("operation = 'destructive-install'", script)
        self.assertIn(
            "$consentDisk = if ($stageName -ceq 'warning-ready') { Get-SystemDiskConsentKey } else { $null }",
            script,
        )
        self.assertIn("Write-AckFile $ackPath $sequence $transaction $consentDisk", script)
        # The consent key must normalise the real SystemDrive form 'C:'.
        self.assertIn("ConvertTo-GasluxDriveLetter $env:SystemDrive", script)
        self.assertNotIn(".TrimEnd('\\')", script)
        # The plan stores the identity trimmed, so the consent key must too,
        # and a rejected identity may only expose its shape for diagnosis.
        self.assertIn("$uniqueId = ([string]$disk.UniqueId).Trim()", script)
        self.assertIn("if ([string]::IsNullOrWhiteSpace($uniqueId)) { $uniqueId = ([string]$disk.SerialNumber).Trim() }", script)
        self.assertIn("$shape = $uniqueId -creplace '[^A-Za-z0-9._:{}-]', '_'", script)
        self.assertIn("$productSha -cne $ExpectedProductSha256", script)

    def test_parse_product_run_rejects_replay_ambiguity_and_forged_ack(self):
        cases = {
            "duplicate_ack": (_product_log(duplicate_ack=True), "1234-1"),
            "checkpoint_in_ack": (
                _product_log(ack_extra={"checkpointId": "c" * 64}), "1234-1"
            ),
            "consent_in_reboot_ack": (
                _product_log(ack_extra={"consent": {
                    "transactionId": "a" * 32, "disk": "0:abc",
                    "operation": "destructive-install",
                }}), "1234-1"
            ),
            "sequence_skip": (
                _product_log(stages=("a", "reboot-ready"), sequence=5), "1234-1"
            ),
            "no_reboot_ready": (_product_log(stages=("a", "b")), "1234-1"),
            "run_mismatch": (_product_log(observation_run_id="other"), "1234-1"),
            # A written ACK is not an accepted ACK: the product must exit
            # normally and the log must say it consumed the ACK.
            "product_exit_failed": (_product_log(product_exit_code=1), "1234-1"),
            "ack_not_consumed": (_product_log(ack_consumed=False), "1234-1"),
            "exit_markers_missing": (_product_log(omit_exit_markers=True), "1234-1"),
        }
        for name, (text, run_id) in cases.items():
            with self.subTest(name=name):
                parsed, errors = seed.parse_product_run(text, run_id=run_id)
                self.assertIsNone(parsed)
                self.assertTrue(errors)

    def test_verify_plan_geometry_accepts_resize_only_when_it_fits(self):
        plan = _valid_plan()
        ok, errors = seed.verify_plan_geometry(plan, disk_size_bytes=100 * _GIB)
        self.assertTrue(ok, errors)
        ok, errors = seed.verify_plan_geometry(plan, disk_size_bytes=90 * _GIB)
        self.assertFalse(ok)
        self.assertIn("plan_disk_size_mismatch", errors)
        plan["disk"]["installer"]["finalSizeBytes"] = 40 * _GIB
        ok, errors = seed.verify_plan_geometry(plan, disk_size_bytes=100 * _GIB)
        self.assertFalse(ok)
        self.assertIn("plan_installer_overflows_disk", errors)
        plan = _valid_plan()
        plan["disk"]["installer"]["finalSizeBytes"] = 4 * _GIB
        ok, errors = seed.verify_plan_geometry(plan, disk_size_bytes=100 * _GIB)
        self.assertFalse(ok)
        self.assertIn("plan_linux_size_too_small", errors)


if __name__ == "__main__":
    unittest.main()
