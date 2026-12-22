#!/usr/bin/env python3
"""Unit tests for real VM guest instrumentation seed and serial integrity verifier."""
from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from auto_tests.tools import gaslux_vm_guest_seed as seed


def _make_log(esp: str, bcd: str, winre: str, data: str, extra: str = "") -> str:
    return (
        f"booting...\n"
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
            verified, b_map, r_map = seed.verify_windows_integrity_pair(base, ret)
            self.assertEqual(verified, {"esp": True, "bcd": True, "winre": True, "windows_data": True})
            self.assertEqual(b_map, r_map)

    def test_verify_windows_integrity_pair_fails_closed_on_tamper_or_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp) / "base.log"
            ret = Path(tmp) / "ret.log"
            h_esp, h_bcd, h_winre, h_data = "a" * 64, "b" * 64, "c" * 64, "d" * 64
            base.write_text(_make_log(h_esp, h_bcd, h_winre, h_data), encoding="utf-8")
            ret.write_text(_make_log(h_esp, "e" * 64, h_winre, h_data), encoding="utf-8")
            verified, _, _ = seed.verify_windows_integrity_pair(base, ret)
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


if __name__ == "__main__":
    unittest.main()
