"""Contract and adversarial tests for BIOS-MBR-MULTIDISTRO-01.

Validates:
- Provisioning profiles for all 7 Gaslux distributions across bios/mbr and uefi/gpt.
- Fail-closed rejection of Bazzite and unverified Nobara on bios/mbr.
- Hard rejection of uefi/mbr, bios/gpt, and ESP declarations on bios/mbr.
- Shared gaslux-bios-mbr-common.sh helpers against disposable temp files only.
- Bash syntax checks for modified BIOS/MBR installer scripts.
"""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
LIVE_DIR = REPO_ROOT / "assets" / "live"
sys.path.insert(0, str(LIVE_DIR))

from gaslux_backend_provisioning import (  # noqa: E402
    ProvisioningContractError,
    plan_target_provisioning,
    resolve_backend_profile,
)
from gaslux_distribution_capabilities import (  # noqa: E402
    CapabilityError,
    validate_capabilities,
)
from gaslux_popos_distinst_adapter import select_popos_bootloader  # noqa: E402

SAMPLE_ROOT_UUID = "11111111-2222-4333-8444-555555555555"
SAMPLE_ESP_UUID = "1234-ABCD"
RUN_ID = "0123456789abcdef0123456789abcdef"


class TestBiosMbrProvisioningContracts(unittest.TestCase):
    def test_bios_mbr_admitted_profiles(self) -> None:
        expected = {
            "mint": ("linuxmint", "grub", ("update-grub",), True),
            "zorin": ("zorin", "grub", ("update-grub",), True),
            "cachyos": ("cachyos", "grub", ("grub-mkconfig", "-o", "/boot/grub/grub.cfg"), False),
            "popos": ("pop", "grub", ("update-grub",), False),
            "q4os": ("debian", "grub", ("update-grub",), False),
        }
        for distro, (os_id, loader, cmd, eligible) in expected.items():
            with self.subTest(distro=distro):
                profile = resolve_backend_profile(distro, "bios/mbr")
                self.assertEqual(profile["bootloader"], loader)
                self.assertEqual(profile["bootloaderRebuildCmd"], cmd)
                self.assertFalse(profile["requiresEspMount"])
                self.assertIsNone(profile["espMountpoint"])
                self.assertIsNone(profile["windowsLoaderRelpath"])
                self.assertEqual(profile["releaseChannelEligible"], eligible)
                self.assertFalse(profile["writeAuthorized"])

                plan = plan_target_provisioning(
                    distribution_id=distro,
                    firmware_layout="bios/mbr",
                    os_release_id=os_id,
                    secure_boot_enabled=False,
                    ram_mib=profile["minimumRamMiB"],
                    disk_gib=profile["minimumDiskGiB"],
                    root_uuid=SAMPLE_ROOT_UUID,
                    esp_uuid="none",
                )
                self.assertEqual(len(plan["fstabEntries"]), 1)
                self.assertIn(SAMPLE_ROOT_UUID, plan["fstabEntries"][0])
                self.assertNotIn("/boot/efi", plan["fstabEntries"][0])

    def test_bios_mbr_rejects_esp_uuid(self) -> None:
        for distro, os_id in (
            ("mint", "linuxmint"),
            ("zorin", "zorin"),
            ("cachyos", "cachyos"),
            ("popos", "pop"),
            ("q4os", "debian"),
        ):
            with self.subTest(distro=distro):
                with self.assertRaises(ProvisioningContractError):
                    plan_target_provisioning(
                        distribution_id=distro,
                        firmware_layout="bios/mbr",
                        os_release_id=os_id,
                        secure_boot_enabled=False,
                        ram_mib=4096,
                        disk_gib=40,
                        root_uuid=SAMPLE_ROOT_UUID,
                        esp_uuid=SAMPLE_ESP_UUID,
                    )

    def test_bazzite_and_nobara_reject_bios_mbr(self) -> None:
        for distro in ("bazzite", "nobara"):
            with self.subTest(distro=distro):
                with self.assertRaises(ProvisioningContractError):
                    resolve_backend_profile(distro, "bios/mbr")

    def test_invalid_mixed_firmware_layouts_fail_closed(self) -> None:
        for distro in ("mint", "zorin", "cachyos", "popos", "q4os", "nobara", "bazzite"):
            for layout in ("uefi/mbr", "bios/gpt", "unknown/mbr"):
                with self.subTest(distro=distro, layout=layout):
                    with self.assertRaises(ProvisioningContractError):
                        resolve_backend_profile(distro, layout)

    def test_popos_preserves_uefi_systemd_boot_and_bios_grub(self) -> None:
        uefi = select_popos_bootloader("uefi", "gpt", False)
        self.assertEqual(uefi["bootloader"], "systemd-boot")
        self.assertTrue(uefi["esp_required"])
        self.assertEqual(uefi["kernel_boot_tool"], "kernelstub")

        bios = select_popos_bootloader("bios", "mbr", False)
        self.assertEqual(bios["bootloader"], "grub")
        self.assertFalse(bios["esp_required"])
        self.assertEqual(bios["kernel_boot_tool"], "update-grub")

        with self.assertRaises(ValueError):
            select_popos_bootloader("bios", "mbr", True)

    def test_capabilities_keep_experimental_backends_unreleased(self) -> None:
        for distro, os_id, backend, source, sb, bios_bl, uefi_bl, layouts, min_disk in (
            ("cachyos", "cachyos", "archiso-cachyos", "archiso", "unsupported", "grub", "grub", ["bios/mbr", "uefi/gpt"], 20),
            ("popos", "pop", "system76", "pop-live", "unsupported", "grub", "systemd-boot", ["bios/mbr", "uefi/gpt"], 20),
            ("q4os", "q4os", "q4os-native", "q4os-native-iso", "unsupported", "grub", "grub", ["bios/mbr", "uefi/gpt"], 20),
            ("bazzite", "bazzite", "fedora-atomic", "fedora-atomic-iso", "manual-enrollment", "none", "grub", ["uefi/gpt"], 50),
            ("nobara", "nobara", "nobara-calamares", "fedora-dracut-iso", "unsupported", "none", "grub", ["uefi/gpt"], 32),
        ):
            cap = {
                "version": 1,
                "backend": backend,
                "source": source,
                "firmwareLayouts": layouts,
                "secureBoot": sb,
                "bootloader": {"bios": bios_bl, "uefi": uefi_bl},
                "status": "lab-only",
                "minimumRamMiB": 2048,
                "minimumDiskGiB": min_disk,
            }
            self.assertFalse(validate_capabilities(distro, os_id, cap))
            cap["status"] = "released"
            with self.assertRaises(CapabilityError):
                validate_capabilities(distro, os_id, cap)


class TestBiosMbrCommonShellHelpers(unittest.TestCase):
    def _run_helper(self, script: str, env_extra: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
        env = os.environ.copy()
        if env_extra:
            env.update(env_extra)
        full_script = f"set -Eeuo pipefail\nsource '{LIVE_DIR / 'gaslux-bios-mbr-common.sh'}'\n{script}\n"
        return subprocess.run(
            ["bash", "-c", full_script],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )

    def test_bash_syntax_all_bios_scripts(self) -> None:
        scripts = [
            "gaslux-bios-mbr-common.sh",
            "gaslux-cachyos-install.sh",
            "gaslux-popos-install.sh",
            "gaslux-q4os-install.sh",
            "libertix-bios-adapter.sh",
            "libertix-install-main.sh",
        ]
        for name in scripts:
            with self.subTest(script=name):
                res = subprocess.run(
                    ["bash", "-n", str(LIVE_DIR / name)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(res.returncode, 0, msg=res.stderr)

    def test_rejects_uefi_host_when_efivars_present(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            absent = Path(tmp) / "no-efivars"
            ok = self._run_helper(
                "gaslux_bios_verify_host_not_uefi_or_die",
                {"GASLUX_EFIVARS_PATH": str(absent)},
            )
            self.assertEqual(ok.returncode, 0, msg=ok.stderr)

            present = Path(tmp) / "efivars"
            present.mkdir()
            fail = self._run_helper(
                "gaslux_bios_verify_host_not_uefi_or_die",
                {"GASLUX_EFIVARS_PATH": str(present)},
            )
            self.assertNotEqual(fail.returncode, 0)
            self.assertIn("UEFI mode", fail.stderr)

    def test_grub_i386_pc_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "target"
            root.mkdir()
            fail = self._run_helper(f"gaslux_bios_verify_grub_i386_pc_or_die '{root}'")
            self.assertNotEqual(fail.returncode, 0)

            for lib_name in ("lib", "lib64"):
                moddir = root / "usr" / lib_name / "grub" / "i386-pc"
                moddir.mkdir(parents=True, exist_ok=True)
                modinfo = moddir / "modinfo.sh"
                modinfo.write_text("# modinfo\n", encoding="utf-8")
                ok = self._run_helper(f"gaslux_bios_verify_grub_i386_pc_or_die '{root}'")
                self.assertEqual(ok.returncode, 0, msg=ok.stderr)
                modinfo.unlink()

    def test_write_root_only_fstab_omits_esp(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            etc = Path(tmp) / "etc"
            etc.mkdir()
            ok = self._run_helper(
                f"gaslux_bios_write_root_only_fstab_or_die '{tmp}' '{SAMPLE_ROOT_UUID}' ext4"
            )
            self.assertEqual(ok.returncode, 0, msg=ok.stderr)
            content = (etc / "fstab").read_text(encoding="utf-8")
            self.assertEqual(content, f"UUID={SAMPLE_ROOT_UUID} / ext4 defaults 0 1\n")

    def test_mbr_restore_preserves_partition_table_and_fails_closed_on_tamper(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            disk = Path(tmp) / "disk.img"
            backup_dir = Path(tmp) / "backup"
            backup_dir.mkdir()

            orig_bootcode = b"W" * 446
            orig_parttable = b"P" * 64 + b"\x55\xaa"
            orig_mbr = orig_bootcode + orig_parttable
            # Write MBR image with modified bootcode and DIFFERENT partition table on "disk".
            new_bootcode = b"G" * 446
            current_parttable = b"Q" * 64 + b"\x55\xaa"
            disk.write_bytes(new_bootcode + current_parttable)

            mbr_bin = backup_dir / "mbr-before-grub.bin"
            mbr_bin.write_bytes(orig_mbr)
            import hashlib

            orig_sha = hashlib.sha256(orig_mbr).hexdigest()
            owner = backup_dir / ".gaslux-bios-owner"
            owner.write_text(f"{RUN_ID}\n{orig_sha}\n{disk}\n", encoding="utf-8")

            # Wrong run ID must fail closed.
            bad_run = self._run_helper(
                f"gaslux_bios_restore_mbr_bootcode_or_die '{disk}' '{backup_dir}' 'wrong-run'"
            )
            self.assertNotEqual(bad_run.returncode, 0)
            self.assertIn("run ID mismatch", bad_run.stderr)

            # Wrong disk path must fail closed.
            bad_disk = self._run_helper(
                f"gaslux_bios_restore_mbr_bootcode_or_die '/tmp/other.img' '{backup_dir}' '{RUN_ID}'"
            )
            self.assertNotEqual(bad_disk.returncode, 0)
            self.assertIn("backup belongs to", bad_disk.stderr)

            # Valid restore replaces ONLY bytes 0..445 and preserves bytes 446..511.
            ok = self._run_helper(
                f"gaslux_bios_restore_mbr_bootcode_or_die '{disk}' '{backup_dir}' '{RUN_ID}'"
            )
            self.assertEqual(ok.returncode, 0, msg=ok.stderr)
            restored = disk.read_bytes()
            self.assertEqual(restored[:446], orig_bootcode)
            self.assertEqual(restored[446:], current_parttable)

            # Tampered backup SHA-256 must fail closed.
            mbr_bin.write_bytes(b"X" * 446 + orig_parttable)
            tampered = self._run_helper(
                f"gaslux_bios_restore_mbr_bootcode_or_die '{disk}' '{backup_dir}' '{RUN_ID}'"
            )
            self.assertNotEqual(tampered.returncode, 0)
            self.assertIn("SHA-256 mismatch", tampered.stderr)


if __name__ == "__main__":
    unittest.main()
