#!/usr/bin/env python3
"""Execution-level tests for the recovered CachyOS native pacstrap backend (CACHY-761-01..05)."""

from __future__ import annotations

import importlib.util
import json
import os
import pathlib
import shutil
import subprocess
import tempfile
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

        with self.assertRaises(mod.PlanError):
            mod.render(dict(plan, secureBootEnabled=True))

        with self.assertRaises(mod.PlanError):
            mod.render(dict(plan, windowsBootUuid="9999-8888"))

    def test_shell_scripts_syntax_and_cachy_761_guarantees(self) -> None:
        installer = (LIVE_DIR / "gaslux-cachyos-install.sh").read_text(encoding="utf-8")
        stage = (LIVE_DIR / "cachyos-stage-target.sh").read_text(encoding="utf-8")
        # CACHY-761-01: lab restriction preserved
        self.assertIn('GASLUX_DISPOSABLE_VM:-}" = "I_ACCEPT_DISPOSABLE_VM_ONLY"', installer)
        # CACHY-761-02: native Archiso host verified
        self.assertIn('ID="?cachyos"?', installer)
        self.assertIn('IMAGE_ID="?cachyos"?', installer)
        # CACHY-761-03: no pipe+heredoc stdin collision
        self.assertNotIn('"$CACHYOS_UEFI_CFG_PY" "$cfg_json" |', installer)
        self.assertIn('render_cachyos_uefi_configs_from_json_file', installer)
        # Mandatory signed handoff (never optional) + real hardware/plan ESP ownership
        self.assertIn("verify_cachyos_handoff_or_die", installer)
        self.assertNotIn("verify_cachyos_handoff_if_present_or_die", installer)
        self.assertIn("verify_cachyos_esp_ownership_and_writeset_or_die", installer)
        self.assertIn("disk.boot.offsetBytes mismatch against live ESP", installer)
        self.assertIn("from gaslux_cachyos_pacman_policy import assess_pacman_policy", installer)
        self.assertIn("from gaslux_cachyos_handoff_auth import verify_signed_handoff", installer)
        # CACHY-761-05: writeset check + EFI ownership + --no-nvram + NVRAM rollback + Windows hash check
        self.assertIn("from gaslux_cachyos_uefi_writeset import check_esp_write_proposal", installer)
        self.assertIn("libertix-uefi-bootentries.py", installer)
        self.assertIn(".gaslux-owner", installer)
        self.assertIn("--no-nvram", installer)
        self.assertIn("efibootmgr -b", installer)
        self.assertIn("rollback_cachyos_efi_or_die", installer)
        self.assertIn("win_sha_after", installer)
        # Native pacstrap, no squashfs copy
        self.assertIn("pacstrap -K", stage)
        self.assertNotIn("unsquashfs", installer)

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

    def test_uefi_config_file_renderer_avoids_stdin_collision(self) -> None:
        bash_bin = shutil.which("bash")
        if bash_bin is None or os.name == "nt":
            self.skipTest("POSIX bash execution test runs on Linux CI")

        installer = LIVE_DIR / "gaslux-cachyos-install.sh"
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            cfg_in = root / "plan.json"
            cfg_out = root / "out.json"
            target = root / "target"
            cfg_in.write_text(
                json.dumps(
                    {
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
                ),
                encoding="utf-8",
            )
            env = dict(os.environ, GASLUX_LIB_DIR=str(LIVE_DIR))
            proc = subprocess.run(
                [
                    bash_bin,
                    "-c",
                    f'. "{installer}"; render_cachyos_uefi_configs_from_json_file "{cfg_in}" "{cfg_out}" "{target}"',
                ],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("UUID=11111111-1111-1111-1111-111111111111 / ext4", (target / "etc" / "fstab").read_text(encoding="utf-8"))
            self.assertIn("GRUB_DISABLE_OS_PROBER=true", (target / "etc" / "default" / "grub").read_text(encoding="utf-8"))
            self.assertIn("chainloader /EFI/Microsoft/Boot/bootmgfw.efi", (target / "etc" / "grub.d" / "40_custom").read_text(encoding="utf-8"))

    def test_packaged_in_build_iso_and_windows_admission_stays_closed(self) -> None:
        build_iso = (REPO_ROOT / "iso-tools" / "build-iso.sh").read_text(encoding="utf-8")
        for asset in (
            "gaslux-cachyos-install.sh",
            "cachyos-stage-target.sh",
            "cachyos-uefi-config.py",
            "gaslux_cachyos_pacman_policy.py",
            "gaslux_cachyos_uefi_writeset.py",
        ):
            self.assertIn(asset, build_iso)

        cs_validator = (REPO_ROOT / "Installation" / "InstallationPlanValidator.cs").read_text(
            encoding="utf-8"
        )
        self.assertNotIn('"cachyos"', cs_validator)


if __name__ == "__main__":
    unittest.main()
