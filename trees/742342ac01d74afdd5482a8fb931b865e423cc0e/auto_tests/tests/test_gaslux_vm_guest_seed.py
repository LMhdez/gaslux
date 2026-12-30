#!/usr/bin/env python3
"""Unit tests for real VM guest instrumentation seed and serial integrity verifier."""
from __future__ import annotations

from pathlib import Path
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


if __name__ == "__main__":
    unittest.main()
