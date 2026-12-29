#!/usr/bin/env python3
"""Execution-level tests for the recovered CachyOS native pacstrap backend."""

from __future__ import annotations

import importlib.util
import pathlib
import shutil
import subprocess
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
LIVE_DIR = REPO_ROOT / "assets" / "live"


def _load_cachyos_uefi_config():
    path = LIVE_DIR / "cachyos-uefi-config.py"
    spec = importlib.util.spec_from_file_location("cachyos_uefi_config", path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class CachyOSNativeExecutorTests(unittest.TestCase):
    def test_uefi_config_renders_shared_esp_and_blocks_secure_boot(self) -> None:
        mod = _load_cachyos_uefi_config()
        plan = {
            "version": 1,
            "firmware": "uefi",
            "secureBootEnabled": False,
            "runId": "gaslux-cachyos-0001",
            "rootUuid": "11111111-1111-1111-1111-111111111111",
            "espUuid": "ABCD-1234",
            "windowsBootUuid": "ABCD-1234",
            "windowsBootManagerSha256": "a" * 64,
            "linuxLabel": "CachyOS",
            "grubResolution": "1920x1080",
        }
        rendered = mod.render(plan)
        self.assertEqual(rendered["bootloaderId"], "Gaslux-CachyOS")
        self.assertIn("UUID=11111111-1111-1111-1111-111111111111 / ext4", rendered["fstab"])
        self.assertIn("chainloader /EFI/Microsoft/Boot/bootmgfw.efi", rendered["windowsGrubEntry"])

        bad = dict(plan, secureBootEnabled=True)
        with self.assertRaises(mod.PlanError):
            mod.render(bad)

        mismatch = dict(plan, windowsBootUuid="9999-8888")
        with self.assertRaises(mod.PlanError):
            mod.render(mismatch)

    def test_shell_scripts_syntax_and_no_live_root_copy(self) -> None:
        installer = (LIVE_DIR / "gaslux-cachyos-install.sh").read_text(encoding="utf-8")
        stage = (LIVE_DIR / "cachyos-stage-target.sh").read_text(encoding="utf-8")
        self.assertIn("pacstrap -K", stage)
        self.assertNotIn("unsquashfs", installer)
        self.assertIn("verify_cachyos_transaction_state_or_die", installer)
        self.assertIn("--bootloader-id=Gaslux-CachyOS", installer)

        bash_bin = shutil.which("bash")
        if bash_bin is not None:
            for name in ("gaslux-cachyos-install.sh", "cachyos-stage-target.sh"):
                proc = subprocess.run(
                    [bash_bin, "-n", str(LIVE_DIR / name)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, f"bash -n failed for {name}: {proc.stderr}")

    def test_packaged_in_build_iso_and_windows_admission_stays_closed(self) -> None:
        build_iso = (REPO_ROOT / "iso-tools" / "build-iso.sh").read_text(encoding="utf-8")
        for asset in (
            "gaslux-cachyos-install.sh",
            "cachyos-stage-target.sh",
            "cachyos-uefi-config.py",
        ):
            self.assertIn(asset, build_iso)

        cs_validator = (REPO_ROOT / "Installation" / "InstallationPlanValidator.cs").read_text(
            encoding="utf-8"
        )
        self.assertNotIn('"cachyos"', cs_validator)


if __name__ == "__main__":
    unittest.main()
