"""Contract and adversarial tests for BIOS-MBR-MULTIDISTRO-01.

Validates:
- Provisioning profiles for all 7 Gaslux distributions across bios/mbr and uefi/gpt.
- Fail-closed rejection of Bazzite and unverified Nobara on bios/mbr.
- Hard rejection of uefi/mbr, bios/gpt, and ESP declarations on bios/mbr.
- Shared 440-byte MBR bootstrap restore preserving NT disk signature (440-443),
  reserved bytes (444-445), partition table (446-509), and boot sig (510-511).
- Same-path disk substitution, tampered backup SHA-256, and symlink rejections.
- Absence of mutable firmware overrides, parallel /run MBR backup, and raw Q4OS
  unsquashfs extraction.
- CachyOS handoff firmware/partition-style parameterization.
- Bash syntax checks and iso-tools/build-iso.sh packaging.
"""

from __future__ import annotations

import hashlib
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


class TestBiosMbrProvisioningContracts(unittest.TestCase):
    def test_bios_mbr_admitted_profiles(self) -> None:
        expected = {
            "mint": ("linuxmint", "grub", ("update-grub",), True),
            "zorin": ("zorin", "grub", ("update-grub",), True),
            "cachyos": ("cachyos", "grub", ("grub-mkconfig", "-o", "/boot/grub/grub.cfg"), False),
            "popos": ("pop", "grub", ("update-grub",), False),
            "q4os": ("debian", "grub", ("update-grub",), False),
            "nobara": ("nobara", "grub", ("grub2-mkconfig", "-o", "/boot/grub2/grub.cfg"), False),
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

    def test_bazzite_rejects_bios_mbr(self) -> None:
        with self.assertRaises(ProvisioningContractError):
            resolve_backend_profile("bazzite", "bios/mbr")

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
            ("cachyos", "cachyos", "archiso-cachyos", "archiso", "sbctl-custom-keys", "grub", "grub", ["bios/mbr", "uefi/gpt"], 20),
            ("popos", "pop", "system76", "pop-live", "disabled-required", "grub", "systemd-boot", ["bios/mbr", "uefi/gpt"], 20),
            ("q4os", "q4os", "q4os-native", "q4os-native-iso", "debian-signed-shim", "grub", "grub", ["bios/mbr", "uefi/gpt"], 20),
            ("bazzite", "bazzite", "fedora-atomic", "fedora-atomic-iso", "ublue-mok-enrollment", "none", "grub", ["uefi/gpt"], 50),
            ("nobara", "nobara", "nobara-calamares", "fedora-dracut-iso", "nobara-ms-shim-mok", "none", "grub", ["uefi/gpt"], 32),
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


class TestBiosMbrReviewRemediation(unittest.TestCase):
    def _run_helper(self, script: str) -> subprocess.CompletedProcess[str]:
        full_script = f"set -Eeuo pipefail\nsource '{LIVE_DIR / 'gaslux-bios-mbr-common.sh'}'\n{script}\n"
        return subprocess.run(
            ["bash", "-c", full_script],
            capture_output=True,
            text=True,
            check=False,
        )

    def test_bash_syntax_all_bios_scripts(self) -> None:
        scripts = [
            "gaslux-bios-mbr-common.sh",
            "cachyos-stage-target.sh",
            "gaslux-cachyos-install.sh",
            "gaslux-popos-install.sh",
            "gaslux-q4os-install.sh",
            "libertix-bios-adapter.sh",
            "libertix-rollback-common.sh",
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

    def test_no_bs_446_or_parallel_run_backup_or_firmware_override(self) -> None:
        common_text = (LIVE_DIR / "gaslux-bios-mbr-common.sh").read_text(encoding="utf-8")
        rollback_text = (LIVE_DIR / "libertix-rollback-common.sh").read_text(encoding="utf-8")
        build_iso_text = (REPO_ROOT / "iso-tools" / "build-iso.sh").read_text(encoding="utf-8")
        cachyos_text = (LIVE_DIR / "gaslux-cachyos-install.sh").read_text(encoding="utf-8")
        cachyos_stage_text = (LIVE_DIR / "cachyos-stage-target.sh").read_text(encoding="utf-8")
        q4os_text = (LIVE_DIR / "gaslux-q4os-install.sh").read_text(encoding="utf-8")
        popos_text = (LIVE_DIR / "gaslux-popos-install.sh").read_text(encoding="utf-8")

        # Finding #1 & #2: no parallel /run backup or evidence deletion.
        self.assertNotIn("/run/gaslux-bios-backup", common_text)
        self.assertNotIn("rm -f --", common_text)
        self.assertIn("prepare_bios_mbr_backup_or_die", cachyos_text)
        self.assertIn("restore_pre_grub_mbr_best_effort", cachyos_text)
        self.assertIn("prepare_bios_mbr_backup_or_die", popos_text)
        self.assertIn("restore_pre_grub_mbr_best_effort", popos_text)
        self.assertIn("restore_pre_grub_mbr_best_effort", q4os_text)

        # Single authoritative 440-byte restore in libertix-rollback-common.sh (no duplication).
        self.assertNotIn("bs=446", common_text)
        self.assertNotIn("bs=446", rollback_text)
        self.assertNotIn("bs=440", common_text)
        self.assertIn("gaslux_restore_mbr_bootcode_440", common_text)
        self.assertIn("bs=440", rollback_text)
        self.assertIn("gaslux_restore_mbr_bootcode_440", rollback_text)

        # Authoritative manifest disk identity reused.
        self.assertIn("resolve_target_disk_from_manifest", common_text)
        self.assertIn("disk_matches_manifest", common_text)

        # Pop!_OS arms durable rollback strictly before invoking distinst.
        popos_bios = popos_text.split("install_popos_bios_mbr_target_and_bootloader_or_die()", 1)[1]
        self.assertLess(popos_bios.index("prepare_bios_mbr_backup_or_die"), popos_bios.index("run_logged distinst"))
        self.assertLess(popos_bios.index("BOOTLOADER_WRITE_STARTED=true"), popos_bios.index("run_logged distinst"))

        # CachyOS staging supports bios and uefi without weakening UEFI Secure Boot checks.
        self.assertIn("bios)", cachyos_stage_text)
        self.assertIn("uefi)", cachyos_stage_text)
        self.assertIn("LIBERTIX_FIRMWARE_MODE=bios bash \"$CACHYOS_STAGE_SH\"", cachyos_text)

        # Finding #5: no mutable firmware-detection override.
        self.assertNotIn("GASLUX_EFIVARS_PATH", common_text)

        # Finding #6: CachyOS handoff parameterized for bios/mbr and uefi/gpt.
        self.assertNotIn('expected_firmware="uefi"', cachyos_text)
        self.assertNotIn('expected_partition_style="gpt"', cachyos_text)
        self.assertIn('verify_cachyos_handoff_or_die "$root_uuid" "uefi" "gpt"', cachyos_text)
        self.assertIn('verify_cachyos_handoff_or_die "$root_uuid" "bios" "mbr"', cachyos_text)

        # Q4OS BIOS/MBR executes its Calamares-guarded installation path with durable backup & write intent before grub-install.
        q4os_bios_section = q4os_text.split("install_q4os_bios_mbr_target_and_bootloader_or_die()", 1)[1]
        self.assertIn("validate_calamares_target_plan", q4os_bios_section)
        self.assertIn("prepare_bios_mbr_backup_or_die", q4os_bios_section)
        self.assertIn("persist-intent", q4os_bios_section)
        self.assertIn("grub-install --target=i386-pc", q4os_bios_section)
        self.assertLess(
            q4os_bios_section.index("prepare_bios_mbr_backup_or_die"),
            q4os_bios_section.index("persist-intent"),
        )
        self.assertLess(
            q4os_bios_section.index("persist-intent"),
            q4os_bios_section.index("grub-install --target=i386-pc"),
        )

        # Packaging: gaslux-bios-mbr-common.sh is included in iso-tools/build-iso.sh.
        self.assertIn("assets/live/gaslux-bios-mbr-common.sh", build_iso_text)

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

    def test_440_byte_mbr_restore_preserves_signature_reserved_and_table(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            disk = Path(tmp) / "disk.img"
            backup_bin = Path(tmp) / "mbr-before-grub.bin"
            symlink_backup = Path(tmp) / "mbr-link.bin"

            orig_bootcode = b"W" * 440
            nt_disk_sig = b"\x11\x22\x33\x44"
            reserved_bytes = b"\xaa\xbb"
            orig_parttable = b"P" * 64 + b"\x55\xaa"
            orig_mbr = orig_bootcode + nt_disk_sig + reserved_bytes + orig_parttable
            backup_bin.write_bytes(orig_mbr)
            backup_sha = hashlib.sha256(orig_mbr).hexdigest()
            symlink_backup.symlink_to(backup_bin)

            # Same-path disk substitution: different NT disk signature MUST fail closed.
            other_sig = b"\x99\x88\x77\x66"
            disk.write_bytes(b"G" * 440 + other_sig + reserved_bytes + orig_parttable)
            bad_sig = self._run_helper(
                f"gaslux_bios_restore_mbr_bootcode_440_or_die '{disk}' '{backup_bin}' '{backup_sha}'"
            )
            self.assertNotEqual(bad_sig.returncode, 0)
            self.assertIn("disk signature mismatch", bad_sig.stderr)
            # Disk bytes must remain untouched after refusal.
            self.assertEqual(disk.read_bytes()[:440], b"G" * 440)

            # Symlink backup MUST fail closed.
            bad_link = self._run_helper(
                f"gaslux_bios_restore_mbr_bootcode_440_or_die '{disk}' '{symlink_backup}' '{backup_sha}'"
            )
            self.assertNotEqual(bad_link.returncode, 0)

            # Matching disk signature with different reserved bytes and partition table:
            # ONLY bytes 0..439 may be restored; bytes 440..511 must be preserved identically.
            current_reserved = b"\xcc\xdd"
            current_parttable = b"Q" * 64 + b"\x55\xaa"
            disk.write_bytes(b"G" * 440 + nt_disk_sig + current_reserved + current_parttable)

            bad_sha = self._run_helper(
                f"gaslux_bios_restore_mbr_bootcode_440_or_die '{disk}' '{backup_bin}' '{'0' * 64}'"
            )
            self.assertNotEqual(bad_sha.returncode, 0)
            self.assertIn("SHA-256 mismatch", bad_sha.stderr)

            ok = self._run_helper(
                f"gaslux_bios_restore_mbr_bootcode_440_or_die '{disk}' '{backup_bin}' '{backup_sha}'"
            )
            self.assertEqual(ok.returncode, 0, msg=ok.stderr)
            restored = disk.read_bytes()
            self.assertEqual(restored[:440], orig_bootcode)
            self.assertEqual(restored[440:444], nt_disk_sig)
            self.assertEqual(restored[444:446], current_reserved)
            self.assertEqual(restored[446:], current_parttable)

    def test_full_mbr_and_gap_backup_restore_and_adversarial_refusals(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            disk = Path(tmp) / "disk-gap.img"
            backup_dir = Path(tmp) / "gap-backup"
            sector_size = 512
            first_start = 64

            orig_boot = b"B" * 440
            nt_sig = b"\x12\x34\x56\x78"
            nt_sig_hex = nt_sig.hex()
            orig_res = b"\xaa\xbb"
            orig_pt = b"P" * 64 + b"\x55\xaa"
            orig_gap = bytes((i % 251) for i in range((first_start - 1) * sector_size))
            part1_data = b"W" * (4 * sector_size)
            disk.write_bytes(orig_boot + nt_sig + orig_res + orig_pt + orig_gap + part1_data)

            rb = LIVE_DIR / "libertix-rollback-common.sh"
            run_id = "0123456789abcdef0123456789abcdef"
            res = subprocess.run(
                [
                    "bash", "-c",
                    f"set -Eeuo pipefail; source '{rb}'; "
                    f"gaslux_backup_mbr_and_gap '{disk}' '{backup_dir}' '{nt_sig_hex}' '{first_start}' '{sector_size}' '{run_id}'",
                ],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(res.returncode, 0, msg=res.stderr)
            self.assertEqual((backup_dir / "recovery-mode").read_text(encoding="utf-8").strip(), "mbr-and-gap")

            # Repeated backup attempt MUST fail closed (immutable across retries, BIOS-781-04).
            retry = subprocess.run(
                [
                    "bash", "-c",
                    f"set -Eeuo pipefail; source '{rb}'; "
                    f"gaslux_backup_mbr_and_gap '{disk}' '{backup_dir}' '{nt_sig_hex}' '{first_start}' '{sector_size}' '{run_id}'",
                ],
                capture_output=True, text=True, check=False,
            )
            self.assertNotEqual(retry.returncode, 0)
            self.assertIn("immutable", retry.stderr)

            # Mutate bootstrap code, post-MBR gap, reserved/table bytes, and partition 1.
            cur_res = b"\xcc\xdd"
            cur_pt = b"Q" * 64 + b"\x55\xaa"
            cur_gap = b"\xff" * ((first_start - 1) * sector_size)
            cur_part1 = b"Z" * (4 * sector_size)
            mutated_bytes = b"G" * 440 + nt_sig + cur_res + cur_pt + cur_gap + cur_part1
            disk.write_bytes(mutated_bytes)

            # Wrong transaction run_id MUST fail closed BEFORE modifying the first byte.
            wrong_tx = subprocess.run(
                [
                    "bash", "-c",
                    f"set -Eeuo pipefail; source '{rb}'; "
                    f"gaslux_restore_mbr_and_gap '{disk}' '{backup_dir}' 'deadbeefdeadbeefdeadbeefdeadbeef'",
                ],
                capture_output=True, text=True, check=False,
            )
            self.assertNotEqual(wrong_tx.returncode, 0)
            self.assertIn("run_id mismatch", wrong_tx.stderr)
            self.assertEqual(disk.read_bytes(), mutated_bytes)

            # Restore MBR bootstrap + post-MBR gap via real production function.
            res = subprocess.run(
                [
                    "bash", "-c",
                    f"set -Eeuo pipefail; source '{rb}'; "
                    f"gaslux_restore_mbr_and_gap '{disk}' '{backup_dir}' '{run_id}'",
                ],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(res.returncode, 0, msg=res.stderr)
            after = disk.read_bytes()
            self.assertEqual(after[:440], orig_boot)
            self.assertEqual(after[440:444], nt_sig)
            self.assertEqual(after[444:446], cur_res)
            self.assertEqual(after[446:512], cur_pt)
            self.assertEqual(after[512:first_start * sector_size], orig_gap)
            self.assertEqual(after[first_start * sector_size:], cur_part1)

            # Empty expected_run_id MUST fail closed before modifying any byte.
            empty_tx = subprocess.run(
                [
                    "bash", "-c",
                    f"set -Eeuo pipefail; source '{rb}'; "
                    f"gaslux_restore_mbr_and_gap '{disk}' '{backup_dir}' ''",
                ],
                capture_output=True, text=True, check=False,
            )
            self.assertNotEqual(empty_tx.returncode, 0)
            self.assertIn("run_id", empty_tx.stderr)

            # Tampered gap backup SHA-256 MUST fail closed.
            gap_bin = backup_dir / "mbr-and-gap-before-grub.bin"
            gap_bin.write_bytes(b"\x00" * (first_start * sector_size))
            bad = subprocess.run(
                [
                    "bash", "-c",
                    f"set -Eeuo pipefail; source '{rb}'; "
                    f"gaslux_restore_mbr_and_gap '{disk}' '{backup_dir}' '{run_id}'",
                ],
                capture_output=True, text=True, check=False,
            )
            self.assertNotEqual(bad.returncode, 0)
            self.assertIn("SHA-256", bad.stderr)

    def test_atomic_publish_and_persisted_rollback_auth(self) -> None:
        rb = LIVE_DIR / "libertix-rollback-common.sh"
        state_cli = LIVE_DIR / "libertix-installation-state.py"
        plan_id = "0123456789abcdef0123456789abcdef"

        def run_state(*args: str) -> None:
            res = subprocess.run(
                [sys.executable, str(state_cli), *args],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(res.returncode, 0, msg=f"args={args} stderr={res.stderr}")

        def is_armed(state_path: Path, recovery_run_id: str = plan_id, intent_dir: Path | None = None) -> bool:
            intent_env = f"MBR_GAP_BACKUP_DIR='{intent_dir}'; " if intent_dir is not None else ""
            res = subprocess.run(
                [
                    "bash", "-c",
                    f"set -Eeuo pipefail; source '{rb}'; {intent_env}"
                    f"INSTALLATION_STATE_PATH='{state_path}'; RECOVERY_RUN_ID='{recovery_run_id}'; "
                    "gaslux_persisted_bootloader_write_armed",
                ],
                capture_output=True, text=True, check=False,
            )
            return res.returncode == 0

        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "installation-state.json"
            intent_dir = Path(tmp) / "mbr-backup"
            intent_dir.mkdir()
            # 1. Failure before backup / missing state -> NOT armed.
            self.assertFalse(is_armed(state, intent_dir=intent_dir))

            # Walk the REAL canonical state machine (libertix-installation-state.py).
            run_state("init", str(state), plan_id)
            self.assertFalse(is_armed(state, intent_dir=intent_dir))

            pre_boot_steps = (
                "windows.preflight-verified",
                "windows.artifacts-verified",
                "windows.recovery-armed",
                "windows.system-volume-shrunk",
                "windows.installer-partition-created",
                "windows.live-media-prepared",
                "windows.temporary-boot-prepared",
                "live.preflight-verified",
                "live.installer-partition-expanded",
                "live.target-filesystem-created",
                "live.distribution-extracted",
                "target.system-configured",
            )
            for step in pre_boot_steps:
                run_state("start", str(state), step)
                run_state("complete", str(state), step)
            # 2. Failure after backup / target.system-configured but BEFORE write intent -> NOT armed!
            self.assertFalse(is_armed(state, intent_dir=intent_dir))
            run_state("fail", str(state), "PRE_BOOT_FAIL", "target", "failed before grub-install")
            self.assertFalse(is_armed(state, intent_dir=intent_dir))
            run_state("begin-rollback", str(state))
            self.assertFalse(is_armed(state, intent_dir=intent_dir))

            # 3. Interrupted write: persist explicit transaction-bound write intent.
            persist = subprocess.run(
                [
                    "bash", "-c",
                    f"set -Eeuo pipefail; source '{rb}'; "
                    f"gaslux_persist_bootloader_write_intent '{intent_dir}' '{plan_id}'",
                ],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(persist.returncode, 0, msg=persist.stderr)
            # 4. Wrong planId MUST be rejected.
            self.assertFalse(is_armed(state, "deadbeefdeadbeefdeadbeefdeadbeef", intent_dir=intent_dir))
            # Matching intent survives fail()/begin-rollback()/reboot -> ARMED!
            self.assertTrue(is_armed(state, intent_dir=intent_dir))

            # 5. Canonical active/completed step also arms without marker file.
            state2 = Path(tmp) / "state2.json"
            run_state("init", str(state2), plan_id)
            for step in pre_boot_steps:
                run_state("start", str(state2), step)
                run_state("complete", str(state2), step)
            run_state("start", str(state2), "target.bootloader-installed")
            self.assertTrue(is_armed(state2))
            run_state("complete", str(state2), "target.bootloader-installed")
            self.assertTrue(is_armed(state2))

            # Atomic publish: incomplete gap_source_dir MUST leave NO mbr-backup dir behind.
            lc = LIVE_DIR / "libertix-live-context.sh"
            win_root = Path(tmp) / "win"
            win_root.mkdir()
            src_mbr = Path(tmp) / "mbr.bin"
            src_mbr.write_bytes(b"M" * 512)
            bad_gap = Path(tmp) / "bad-gap"
            bad_gap.mkdir()
            (bad_gap / "mbr-and-gap-before-grub.bin").write_bytes(b"G" * 512)
            # Missing .sha256, .meta, recovery-mode!
            fail_pub = subprocess.run(
                [
                    "bash", "-c",
                    f"set -Eeuo pipefail; source '{lc}'; RECOVERY_ROOT_WINDOWS='C:\\\\LibertixRecovery'; "
                    f"publish_durable_bios_mbr_backup '{win_root}' '{src_mbr}' '{bad_gap}'",
                ],
                capture_output=True, text=True, check=False,
            )
            self.assertNotEqual(fail_pub.returncode, 0)
            self.assertFalse((win_root / "LibertixRecovery" / "mbr-backup").exists())

    def test_restore_pre_grub_mbr_distinguishes_not_required_restored_and_recovery_required(self) -> None:
        rb = LIVE_DIR / "libertix-rollback-common.sh"
        lc = LIVE_DIR / "libertix-live-context.sh"
        plan_id = "11223344556677889900aabbccddeeff"

        def run_restore(script_body: str) -> subprocess.CompletedProcess[str]:
            return subprocess.run(
                ["bash", "-c", f"set -Eeuo pipefail; source '{rb}'; source '{lc}'; {script_body}"],
                capture_output=True, text=True, check=False,
            )

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            mbr = t / "mbr.bin"
            mbr.write_bytes(b"\x00" * 512)
            state = t / "state.json"
            subprocess.run(
                [sys.executable, str(LIVE_DIR / "libertix-installation-state.py"), "init", str(state), plan_id],
                check=True, capture_output=True, text=True,
            )
            env_prefix = (
                f"LIBERTIX_FIRMWARE_MODE=bios; WINDOWS_DISK='{mbr}'; DISK='{mbr}'; "
                f"MBR_BACKUP='{mbr}'; INSTALLATION_STATE_PATH='{state}'; "
                f"RECOVERY_RUN_ID='{plan_id}'; BOOTLOADER_WRITE_STARTED=false; "
            )

            # 1. Inaccessible recovery volume (load_rc=1) with BOOTLOADER_WRITE_STARTED=false -> RECOVERY_REQUIRED
            r1 = run_restore(
                env_prefix + "load_bios_mbr_backup_for_rollback() { return 1; }; "
                "restore_pre_grub_mbr_best_effort"
            )
            self.assertEqual(r1.returncode, 1)
            self.assertIn("ROLLBACK_STATUS=RECOVERY_REQUIRED reason=durable_backup_load_failed rc=1", r1.stderr)

            # 2. Corrupted backup (load_rc=2) with BOOTLOADER_WRITE_STARTED=false -> RECOVERY_REQUIRED
            r2 = run_restore(
                env_prefix + "load_bios_mbr_backup_for_rollback() { return 2; }; "
                "restore_pre_grub_mbr_best_effort"
            )
            self.assertEqual(r2.returncode, 1)
            self.assertIn("ROLLBACK_STATUS=RECOVERY_REQUIRED reason=durable_backup_load_failed rc=2", r2.stderr)

            # 3. Genuinely absent backup (load_rc=3) + unarmed -> NOT_REQUIRED
            r3 = run_restore(
                env_prefix + "load_bios_mbr_backup_for_rollback() { return 3; }; "
                "restore_pre_grub_mbr_best_effort"
            )
            self.assertEqual(r3.returncode, 0, msg=r3.stderr)
            self.assertIn("ROLLBACK_STATUS=NOT_REQUIRED reason=no_durable_backup_and_unarmed", r3.stdout)

            # 4. Genuinely absent backup (load_rc=3) + armed -> RECOVERY_REQUIRED
            r4 = run_restore(
                env_prefix + "BOOTLOADER_WRITE_STARTED=true; "
                "load_bios_mbr_backup_for_rollback() { return 3; }; "
                "restore_pre_grub_mbr_best_effort"
            )
            self.assertEqual(r4.returncode, 1)
            self.assertIn("ROLLBACK_STATUS=RECOVERY_REQUIRED reason=durable_backup_absent_while_armed", r4.stderr)

            # 5. load_rc=0 + armed legacy-mbr-only -> RESTORED
            r5 = run_restore(
                env_prefix + "BOOTLOADER_WRITE_STARTED=true; "
                "load_bios_mbr_backup_for_rollback() { MBR_BACKUP_MODE=legacy-mbr-only; return 0; }; "
                "gaslux_restore_mbr_bootcode_440() { return 0; }; "
                "restore_pre_grub_mbr_best_effort"
            )
            self.assertEqual(r5.returncode, 0, msg=r5.stderr)
            self.assertIn("ROLLBACK_STATUS=RESTORED mode=legacy-mbr-only", r5.stdout)

            # 6. Stale cached MBR_GAP_BACKUP_DIR and MBR_BACKUP_MODE cleared when load fails
            r6 = run_restore(
                env_prefix + "MBR_BACKUP_MODE=mbr-and-gap; MBR_GAP_BACKUP_DIR='/stale/dir'; "
                "with_windows_mounted_for_mbr_backup() { return 1; }; "
                "load_bios_mbr_backup_for_rollback || rc=$?; "
                "echo \"rc=${rc:-0} mode=${MBR_BACKUP_MODE} dir=${MBR_GAP_BACKUP_DIR}\""
            )
            self.assertEqual(r6.returncode, 0, msg=r6.stderr)
            self.assertIn("rc=1 mode= dir=", r6.stdout)

    def test_restore_pre_grub_mbr_real_mbr_and_gap_path_does_not_leak_return_trap(self) -> None:
        # BIOS-781-21: a RETURN trap set inside gaslux_restore_mbr_and_gap leaked to
        # the caller. restore_pre_grub_mbr_best_effort then failed with
        # "sector0_tmp: unbound variable" on return (Phase ROLLBACK RC=1) even after
        # emitting ROLLBACK_STATUS=RESTORED. Run the real producer chain.
        rb = LIVE_DIR / "libertix-rollback-common.sh"
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            disk = t / "disk-gap.img"
            backup_dir = t / "gap-backup"
            sector_size = 512
            first_start = 64
            orig_boot = b"B" * 440
            nt_sig = b"\x12\x34\x56\x78"
            nt_sig_hex = nt_sig.hex()
            orig_res = b"\xaa\xbb"
            orig_pt = b"P" * 64 + b"\x55\xaa"
            orig_gap = bytes((i % 251) for i in range((first_start - 1) * sector_size))
            part1 = b"W" * (4 * sector_size)
            disk.write_bytes(orig_boot + nt_sig + orig_res + orig_pt + orig_gap + part1)
            run_id = "0123456789abcdef0123456789abcdef"
            prep = subprocess.run(
                [
                    "bash", "-c",
                    f"set -Eeuo pipefail; source '{rb}'; "
                    f"gaslux_backup_mbr_and_gap '{disk}' '{backup_dir}' '{nt_sig_hex}' '{first_start}' '{sector_size}' '{run_id}'",
                ],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(prep.returncode, 0, msg=prep.stderr)
            mutated = b"G" * 440 + nt_sig + b"\xcc\xdd" + b"Q" * 64 + b"\x55\xaa" + b"\xff" * ((first_start - 1) * sector_size) + b"Z" * (4 * sector_size)
            disk.write_bytes(mutated)
            script = (
                f"set -Eeuo pipefail; source '{rb}'; "
                f"LIBERTIX_FIRMWARE_MODE=bios; WINDOWS_DISK='{disk}'; DISK='{disk}'; "
                f"RECOVERY_RUN_ID='{run_id}'; BOOTLOADER_WRITE_STARTED=true; "
                "load_bios_mbr_backup_for_rollback() { "
                f"MBR_BACKUP_MODE=mbr-and-gap; MBR_GAP_BACKUP_DIR='{backup_dir}'; return 0; }}; "
                "run_rollback() { restore_pre_grub_mbr_best_effort; }; "
                "run_rollback; echo CALLER_RETURNED_RC=$?"
            )
            res = subprocess.run(
                ["bash", "-c", script], capture_output=True, text=True, check=False
            )
            combined = res.stdout + "\n" + res.stderr
            self.assertEqual(res.returncode, 0, msg=combined)
            self.assertNotIn("unbound variable", combined)
            self.assertIn("ROLLBACK_STATUS=RESTORED mode=mbr-and-gap", res.stdout)
            self.assertIn("CALLER_RETURNED_RC=0", res.stdout)
            after = disk.read_bytes()
            self.assertEqual(after[:440], orig_boot)
            self.assertEqual(after[440:444], nt_sig)
            self.assertEqual(after[512:first_start * sector_size], orig_gap)
            self.assertEqual(after[first_start * sector_size:], b"Z" * (4 * sector_size))

    def test_cachyos_bios_harness_streams_mbr_and_builds_canonical_state(self) -> None:
        tools_dir = str(REPO_ROOT / "auto_tests" / "tools")
        if tools_dir not in sys.path:
            sys.path.insert(0, tools_dir)
        import gaslux_cachyos_vm_lifecycle as lc

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            sparse = t / "sparse-30g.img"
            with sparse.open("wb") as fh:
                fh.truncate(30 * 1024**3)
                fh.seek(440)
                fh.write(bytes.fromhex("78563412"))
                fh.seek(510)
                fh.write(b"\x55\xaa")
            self.assertEqual(lc._read_mbr_sig(sparse), "12345678")

            state = lc._build_canonical_state_to_extract(t, "b5" * 16)
            self.assertEqual(state["activeStep"], "live.distribution-extracted")
            self.assertEqual(len(state["completedSteps"]), 10)
            self.assertEqual(state["completedSteps"][0], "windows.preflight-verified")
            self.assertEqual(state["completedSteps"][-1], "live.target-filesystem-created")

            r_uuid = "11111111-2222-4333-8444-555555555555"
            b1 = "aaaaaaaa-bbbb-4ccc-8ddd-111111111111"
            b2 = "aaaaaaaa-bbbb-4ccc-8ddd-222222222222"
            p2 = (
                "GASLUX_RECEIPT_FIRST_BOOT_FW=bios\n"
                "GASLUX_RECEIPT_FIRST_BOOT_OS_ID=cachyos\n"
                "GASLUX_RECEIPT_FIRST_BOOT_KERNEL=6.12.1-cachyos\n"
                "GASLUX_RECEIPT_FIRST_BOOT_CACHY_REPO=present\n"
                "GASLUX_RECEIPT_FIRST_BOOT_CACHY_PKGS=ok\n"
                "GASLUX_RECEIPT_FIRST_BOOT_ROOT_SRC=/dev/vda3\n"
                "GASLUX_RECEIPT_FIRST_BOOT_ROOT_FSTYPE=ext4\n"
                f"GASLUX_RECEIPT_FIRST_BOOT_ROOT_UUID={r_uuid}\n"
                f"GASLUX_RECEIPT_FIRST_BOOT_BOOT_ID={b1}\n"
                "GASLUX_RECEIPT_FIRST_BOOT_RC=0\n"
            )
            f1 = lc.parse_phase_receipt(p2, phase="FIRST_BOOT", expected_root_uuid=r_uuid)
            self.assertEqual(f1["FW"], "bios")
            p3 = p2.replace("FIRST_BOOT", "POST_UPDATE_REBOOT").replace(b1, b2)
            f2 = lc.parse_phase_receipt(
                p3, phase="POST_UPDATE_REBOOT", expected_root_uuid=r_uuid, previous_boot_id=b1
            )
            self.assertEqual(f2["BOOT_ID"], b2)


def _bash_function_body(path: Path, name: str) -> str:
    """Return the exact body of one top-level bash function (scoped, never file-wide)."""
    lines = path.read_text(encoding="utf-8").splitlines()
    start = next(i for i, l in enumerate(lines) if l.startswith(f"{name}() {{"))
    end = next(i for i in range(start + 1, len(lines)) if lines[i] == "}")
    return "\n".join(lines[start : end + 1])


class PopOsExecutionPathTests(unittest.TestCase):
    SCRIPT = LIVE_DIR / "gaslux-popos-install.sh"

    def test_uefi_function_is_not_given_bios_transitions(self) -> None:
        body = _bash_function_body(self.SCRIPT, "install_popos_target_and_bootloader_or_die")
        self.assertNotIn("start_installation_state_step", body)
        self.assertNotIn("complete_installation_state_step", body)
        self.assertNotIn("i386-pc", body)
        self.assertIn("/boot/efi", body)

    def test_bios_function_transitions_follow_real_work(self) -> None:
        body = _bash_function_body(self.SCRIPT, "install_popos_bios_mbr_target_and_bootloader_or_die")
        order = [
            body.index("persist-intent"),
            body.index("run_logged distinst"),
            body.index('complete_installation_state_step "live.distribution-extracted"'),
            body.index('mount --bind "/$mp"'),
            body.index('start_installation_state_step "target.system-configured"'),
            body.index("useradd"),
            body.index('complete_installation_state_step "target.system-configured"'),
            body.index('start_installation_state_step "target.bootloader-installed"'),
            body.index("grub-install --target=i386-pc"),
            body.index('complete_installation_state_step "target.bootloader-installed"'),
        ]
        self.assertEqual(order, sorted(order))
        pre_distinst = body[: body.index("run_logged distinst")]
        self.assertNotIn('complete_installation_state_step "live.distribution-extracted"', pre_distinst)
        self.assertNotIn('"target.system-configured"', pre_distinst)
        self.assertNotIn("/boot/efi", body)

    def test_popos_require_post_install_root_uuid(self) -> None:
        tools_dir = str(REPO_ROOT / "auto_tests" / "tools")
        if tools_dir not in sys.path:
            sys.path.insert(0, tools_dir)
        import gaslux_popos_vm_lifecycle as popos_lc

        valid = "749345a1-079e-402d-a1c0-8a691f0fc577"
        self.assertEqual(popos_lc._require_post_install_root_uuid({"ROOT_UUID": valid}), valid)
        self.assertEqual(
            popos_lc._require_post_install_root_uuid({"ROOT_UUID": f"  {valid.upper()}\n"}),
            valid,
        )
        for bad in ({}, {"ROOT_UUID": ""}, {"ROOT_UUID": "   "}, {"ROOT_UUID": "not-a-uuid"}, {"ROOT_UUID": "749345a1-079e-402d-a1c0-8a691f0fc57z"}, {"ROOT_UUID": valid[:-1]}):
            with self.subTest(receipt=bad):
                with self.assertRaises(popos_lc.LifecycleError):
                    popos_lc._require_post_install_root_uuid(bad)

    def test_verify_mbr_layout_preservation(self) -> None:
        tools_dir = str(REPO_ROOT / "auto_tests" / "tools")
        if tools_dir not in sys.path:
            sys.path.insert(0, tools_dir)
        from gaslux_bios_mbr_lab_common import verify_mbr_layout_preservation

        before = (
            "label: dos\n"
            "label-id: 0x89b10a7e\n"
            "device: /tmp/a.raw\n"
            "unit: sectors\n"
            "sector-size: 512\n\n"
            "/tmp/a.raw1 : start=        2048, size=     2097152, type=7, bootable\n"
            "/tmp/a.raw2 : start=     2099200, size=      131072, type=7\n"
            "/tmp/a.raw3 : start=     2230272, size=    56489984, type=83\n"
        )
        # Exact match always passes with 0 shrink.
        self.assertEqual(
            verify_mbr_layout_preservation(before, before.replace("/tmp/a.raw", "/tmp/b.raw")),
            (True, 0),
        )
        # 1-sector shrink on owned partition 3 fails by default, passes when explicitly authorized.
        one_sector = before.replace("56489984", "56489983")
        self.assertEqual(verify_mbr_layout_preservation(before, one_sector), (False, 0))
        self.assertEqual(
            verify_mbr_layout_preservation(
                before, one_sector, owned_target_part_num=3, owned_target_max_shrink_sectors=1
            ),
            (True, 1),
        )
        # Rejected mutations even when p3 shrink is authorized:
        rejected = {
            "2-sector-shrink-p3": before.replace("56489984", "56489982"),
            "growth-p3": before.replace("56489984", "56489985"),
            "start-change-p3": before.replace("2230272", "2230273"),
            "type-change-p3": before.replace("type=83", "type=7"),
            "bootable-change-p3": before.replace("type=83", "type=83, bootable"),
            "unowned-p1-shrink": before.replace("2097152", "2097151"),
            "unowned-p1-bootflag": before.replace("type=7, bootable", "type=7"),
            "unowned-p2-shrink": before.replace("131072", "131071"),
            "header-label-id": before.replace("0x89b10a7e", "0x12345678"),
            "removed-part": "\n".join(before.splitlines()[:-1]),
        }
        for name, after in rejected.items():
            with self.subTest(case=name):
                self.assertEqual(
                    verify_mbr_layout_preservation(
                        before, after, owned_target_part_num=3, owned_target_max_shrink_sectors=1
                    ),
                    (False, 0),
                )

    def test_interrupted_mbr_bootcode_restore_and_fail_closed_guards(self) -> None:
        """Exercise real gaslux_restore_mbr_bootcode_440 for power-loss recovery & uninstall."""
        import hashlib
        import tempfile

        rollback_sh = REPO_ROOT / "assets" / "live" / "libertix-rollback-common.sh"
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            orig_code = bytes((i * 7 + 3) % 256 for i in range(440))
            orig_sig = b"\x7e\x0a\xb1\x89"
            orig_tail = orig_sig + b"\x00\x00" + bytes(range(64)) + b"\x55\xaa"
            orig_mbr = orig_code + orig_tail
            self.assertEqual(len(orig_mbr), 512)

            disk = d / "target.raw"
            disk.write_bytes(orig_mbr + b"\xaa" * 512)
            backup = d / "mbr-before-grub.bin"
            backup.write_bytes(orig_mbr)
            backup_sha = hashlib.sha256(orig_mbr).hexdigest()

            def _call(target: Path, bak: Path, sha: str = "") -> subprocess.CompletedProcess[str]:
                script = (
                    f'source "{rollback_sh}"\n'
                    f'gaslux_restore_mbr_bootcode_440 "{target}" "{bak}" "{sha}"\n'
                )
                return subprocess.run(["bash", "-c", script], capture_output=True, text=True, check=False)

            # Simulate interrupted GRUB write corrupting only bootstrap bytes 0..439.
            corrupted = b"\xeb\xfe" + b"\xcc" * 438 + orig_tail
            disk.write_bytes(corrupted + b"\xaa" * 512)

            # Negative: wrong backup SHA-256 refuses without mutating disk.
            bad_sha = _call(disk, backup, "0" * 64)
            self.assertNotEqual(bad_sha.returncode, 0)
            self.assertEqual(disk.read_bytes()[:512], corrupted)

            # Negative: truncated backup refuses without mutating disk.
            trunc = d / "trunc.bin"
            trunc.write_bytes(orig_mbr[:440])
            bad_len = _call(disk, trunc, "")
            self.assertNotEqual(bad_len.returncode, 0)
            self.assertEqual(disk.read_bytes()[:512], corrupted)

            # Negative: symlink backup refuses without mutating disk.
            link = d / "bak.link"
            link.symlink_to(backup)
            bad_link = _call(disk, link, backup_sha)
            self.assertNotEqual(bad_link.returncode, 0)
            self.assertEqual(disk.read_bytes()[:512], corrupted)

            # Negative: disk signature mismatch (disk substitution) refuses without mutating disk.
            wrong_disk = d / "wrong.raw"
            wrong_sig_mbr = b"\xcc" * 440 + b"\x11\x22\x33\x44" + orig_tail[4:]
            wrong_disk.write_bytes(wrong_sig_mbr)
            bad_sig = _call(wrong_disk, backup, backup_sha)
            self.assertNotEqual(bad_sig.returncode, 0)
            self.assertEqual(wrong_disk.read_bytes(), wrong_sig_mbr)

            # Positive: valid backup + SHA-256 restores bytes 0..439 bit-for-bit,
            # leaving offsets 440..511 and sector 1 strictly untouched.
            ok = _call(disk, backup, backup_sha)
            self.assertEqual(ok.returncode, 0, ok.stderr)
            self.assertEqual(disk.read_bytes(), orig_mbr + b"\xaa" * 512)

    def test_nobara_bios_harness_matches_validated_contracts(self) -> None:
        src = (REPO_ROOT / "auto_tests" / "tools" / "gaslux_nobara_vm_lifecycle.py").read_text(encoding="utf-8")
        fn = src[src.index("def run_bios_lifecycle("):src.index("def main(")]
        import re as _re
        # Must use valid 32-char lowercase hex plan_id (never "n0" * 16).
        m = _re.search(r'plan_id="([^"]+)"\s*\*\s*16', fn)
        self.assertIsNotNone(m, "run_bios_lifecycle must pass a 16-repeated 2-hex-char plan_id")
        self.assertRegex(m.group(1), r"^[0-9a-f]{2}$")
        # Must export required authorization, extraction-ownership, and layout variables.
        for required in (
            "GASLUX_DISPOSABLE_VM=I_ACCEPT_DISPOSABLE_VM_ONLY",
            "GASLUX_CALLER_OWNS_EXTRACTION=1",
            "EXPECTED_PARTITION_STYLE=mbr",
            "RECOVERY_ROOT_WINDOWS=",
            "TARGET_LOGICAL_SECTOR_SIZE_BYTES=512",
            "INSTALLATION_PLAN_PATH=/run/gaslux-state/installation-plan.json",
            "INSTALLATION_STATE_PATH=/run/gaslux-state/installation-state.json",
            'source \\"$NOBARA_LIB_DIR/libertix-live-context.sh\\"',
            'source \\"$NOBARA_LIB_DIR/libertix-storage-common.sh\\"',
            'source \\"$NOBARA_LIB_DIR/libertix-rollback-common.sh\\"',
            'source \\"$NOBARA_LIB_DIR/gaslux-nobara-install.sh\\"',
        ):
            with self.subTest(required=required):
                self.assertIn(required, fn)
        # Must never point state/plan paths directly at read-only /mnt/seed.
        self.assertNotIn("INSTALLATION_STATE_PATH=/mnt/seed/", fn)
        self.assertNotIn("INSTALLATION_PLAN_PATH=/mnt/seed/", fn)

    def test_apt_update_check_script_rejects_false_positives(self) -> None:
        """BIOS-781-11: execute real build_apt_update_check_script against mocked apt/dpkg."""
        import tempfile

        tools_dir = str(REPO_ROOT / "auto_tests" / "tools")
        if tools_dir not in sys.path:
            sys.path.insert(0, tools_dir)
        from gaslux_bios_mbr_lab_common import build_apt_update_check_script

        def _run_case(
            *,
            update_rc: int = 0,
            inst_line: str = "Inst curl [8.5.0-1] (8.5.0-2)",
            ver_before: str = "8.5.0-1",
            ver_after: str = "8.5.0-2",
            upgrade_rc: int = 0,
            audit_out: str = "",
            grub_exists: bool = True,
        ) -> dict[str, str]:
            with tempfile.TemporaryDirectory() as td:
                grub_cfg = Path(td) / "grub.cfg"
                if grub_exists:
                    grub_cfg.write_text("menuentry test {}\n", encoding="utf-8")
                state_file = Path(td) / "upgraded"
                script = (
                    f"apt-get() {{\n"
                    f'  if [ "$1" = "-s" ]; then printf "%s\\n" "{inst_line}"; return 0; fi\n'
                    f'  for a in "$@"; do if [ "$a" = "update" ]; then return {update_rc}; fi; done\n'
                    f'  touch "{state_file}"; return {upgrade_rc}\n'
                    f"}}\n"
                    f"dpkg-query() {{\n"
                    f'  if [ -f "{state_file}" ]; then printf "%s" "{ver_after}"; else printf "%s" "{ver_before}"; fi\n'
                    f"}}\n"
                    f"dpkg() {{\n"
                    f'  if [ "$1" = "--audit" ]; then printf "%s" "{audit_out}"; return 0; fi\n'
                    f'  if [ "$1" = "--compare-versions" ]; then\n'
                    f'    python3 -c "import sys; sys.exit(0 if sys.argv[1] > sys.argv[2] else 1)" "$2" "$4"\n'
                    f"    return $?\n"
                    f"  fi\n"
                    f"}}\n"
                    f"sleep() {{ :; }}\n"
                    f"seq() {{ echo 1; }}\n"
                    + build_apt_update_check_script(str(grub_cfg))
                    + "\n"
                )
                res = subprocess.run(["bash", "-c", script], capture_output=True, text=True, check=False)
                self.assertEqual(res.returncode, 0, res.stderr)
                out: dict[str, str] = {}
                for line in res.stdout.splitlines():
                    if line.startswith("GASLUX_RECEIPT_UPDATE_") and "=" in line:
                        k, v = line[len("GASLUX_RECEIPT_UPDATE_"):].split("=", 1)
                        out[k] = v
                return out

        # Positive: genuine upgrade 8.5.0-1 -> 8.5.0-2.
        ok = _run_case()
        self.assertEqual((ok["RC"], ok["STATUS"], ok["PKG_BEFORE"], ok["PKG_AFTER"]), ("0", "UPDATED", "8.5.0-1", "8.5.0-2"))

        # Negative controls:
        self.assertEqual(_run_case(ver_after="")["RC"], "1")  # empty pkg_after must NOT pass
        self.assertEqual(_run_case(ver_after="8.5.0-1")["RC"], "1")  # unchanged version
        self.assertEqual(_run_case(ver_before="8.5.0-2", ver_after="8.5.0-1")["RC"], "1")  # downgrade
        no_cand = _run_case(inst_line="")
        self.assertEqual((no_cand["RC"], no_cand["STATUS"]), ("1", "UPDATE_NOT_AVAILABLE"))
        repo_err = _run_case(update_rc=100)
        self.assertEqual((repo_err["RC"], repo_err["STATUS"]), ("1", "REPO_REFRESH_FAILED"))
        self.assertEqual(_run_case(upgrade_rc=1)["RC"], "1")
        dirty = _run_case(audit_out="broken pkg")
        self.assertEqual((dirty["RC"], dirty["STATUS"]), ("1", "DPKG_AUDIT_DIRTY"))
        self.assertEqual(_run_case(grub_exists=False)["RC"], "1")

        # Masked pipeline regression: apt-get -s upgrade failing must yield SIMULATION_FAILED.
        sim_fail = subprocess.run(
            [
                "bash", "-c",
                "apt-get() { if [ \"$1\" = \"-s\" ]; then return 100; fi; return 0; }\n"
                "sleep() { :; }\nseq() { echo 1; }\n"
                + build_apt_update_check_script("/dev/null") + "\n",
            ],
            capture_output=True, text=True, check=False,
        )
        self.assertIn("GASLUX_RECEIPT_UPDATE_STATUS=SIMULATION_FAILED", sim_fail.stdout)
        self.assertIn("GASLUX_RECEIPT_UPDATE_RC=1", sim_fail.stdout)

        # Masked pipeline regression: dpkg --audit failing must yield DPKG_AUDIT_FAILED.
        audit_fail = subprocess.run(
            [
                "bash", "-c",
                "apt-get() { if [ \"$1\" = \"-s\" ]; then echo 'Inst curl [1] (2)'; fi; return 0; }\n"
                "dpkg-query() { echo 1; }\n"
                "dpkg() { if [ \"$1\" = \"--audit\" ]; then return 2; fi; return 0; }\n"
                "sleep() { :; }\nseq() { echo 1; }\n"
                + build_apt_update_check_script("/dev/null") + "\n",
            ],
            capture_output=True, text=True, check=False,
        )
        self.assertIn("GASLUX_RECEIPT_UPDATE_STATUS=DPKG_AUDIT_FAILED", audit_fail.stdout)
        self.assertIn("GASLUX_RECEIPT_UPDATE_RC=1", audit_fail.stdout)

    def test_enter_root_and_verify_uid0_real_serial_consoles(self) -> None:
        """BIOS-781-12/14: test real Pop!_OS (_buf) and Nobara (buf) SerialConsole classes."""
        import tempfile

        tools_dir = str(REPO_ROOT / "auto_tests" / "tools")
        if tools_dir not in sys.path:
            sys.path.insert(0, tools_dir)
        import gaslux_nobara_vm_lifecycle as nobara_lc
        import gaslux_popos_vm_lifecycle as popos_lc
        from gaslux_bios_mbr_lab_common import enter_root_and_verify_uid0

        for label, cls in (("popos", popos_lc.SerialConsole), ("nobara", nobara_lc.SerialConsole)):
            with self.subTest(console=label), tempfile.TemporaryDirectory() as td:
                log = Path(td) / f"{label}.log"
                # Real subprocess emulating fragmented passwordless sudo + UID 0 output.
                c_ok = cls(
                    [
                        sys.executable, "-u", "-c",
                        "import sys, time\n"
                        "assert sys.stdin.readline().strip() == 'sudo -i'\n"
                        "sys.stdout.write('ro'); sys.stdout.flush(); time.sleep(0.05)\n"
                        "sys.stdout.write('ot@lab:~# '); sys.stdout.flush()\n"
                        "cmd = sys.stdin.readline().strip()\n"
                        "assert 'id -u' in cmd, cmd\n"
                        "sys.stdout.write('\\nGASLUX_PRIV_UID_OK=0\\r\\n'); sys.stdout.flush()\n",
                    ],
                    log,
                )
                try:
                    enter_root_and_verify_uid0(c_ok, "secret", timeout_s=5)
                    self.assertEqual(c_ok.wait_exit(timeout_s=5), 0)
                finally:
                    c_ok.close()

                # Real subprocess emulating wrong password auth failure.
                c_fail = cls(
                    [
                        sys.executable, "-u", "-c",
                        "import sys\n"
                        "assert sys.stdin.readline().strip() == 'sudo -i'\n"
                        "sys.stdout.write('[sudo] password for gaslux: '); sys.stdout.flush()\n"
                        "_ = sys.stdin.readline()\n"
                        "sys.stdout.write('\\nSorry, try again\\n'); sys.stdout.flush()\n",
                    ],
                    log,
                )
                try:
                    with self.assertRaises(RuntimeError):
                        enter_root_and_verify_uid0(c_fail, "badpass", timeout_s=5)
                finally:
                    c_fail.close()

                # Real subprocess emulating prompt '#' with UID != 0 (must fail closed).
                c_nonroot = cls(
                    [
                        sys.executable, "-u", "-c",
                        "import sys\n"
                        "assert sys.stdin.readline().strip() == 'sudo -i'\n"
                        "sys.stdout.write('fake# '); sys.stdout.flush()\n"
                        "_ = sys.stdin.readline()\n"
                        "sys.stdout.write('\\nGASLUX_PRIV_UID_OK=1\\n'); sys.stdout.flush()\n",
                    ],
                    log,
                )
                try:
                    with self.assertRaises(RuntimeError):
                        enter_root_and_verify_uid0(c_nonroot, "secret", timeout_s=5)
                finally:
                    c_nonroot.close()

                # BIOS-781-14: nonzero exit and timeout must raise in wait_exit.
                c_nz = cls([sys.executable, "-c", "import sys; sys.exit(3)"], log)
                try:
                    with self.assertRaises(RuntimeError):
                        c_nz.wait_exit(timeout_s=5)
                finally:
                    c_nz.close()

                c_to = cls([sys.executable, "-c", "import time; time.sleep(10)"], log)
                try:
                    with self.assertRaises(RuntimeError):
                        c_to.wait_exit(timeout_s=0.3)
                finally:
                    c_to.close()

    def test_bios_781_16_17_integrated_rollback_and_uninstall(self) -> None:
        """BIOS-781-16/17: execute real 440-byte restore + p3 removal on the same disposable image."""
        import hashlib
        import tempfile

        rollback_sh = REPO_ROOT / "assets" / "live" / "libertix-rollback-common.sh"
        tools_dir = str(REPO_ROOT / "auto_tests" / "tools")
        if tools_dir not in sys.path:
            sys.path.insert(0, tools_dir)
        from gaslux_bios_mbr_lab_common import (
            capture_mbr_and_gap_digests,
            validate_rollback_and_uninstall_evidence,
            verify_mbr_and_gap_restored,
            verify_mbr_layout_preservation,
            verify_post_uninstall_mbr_bytes,
        )

        # Gate negative controls:
        for bad_text in (
            "ROLLBACK_STATUS=NOT_REQUIRED reason=unarmed_transaction\n",
            "ROLLBACK_STATUS=UNKNOWN\n",
        ):
            with self.assertRaises(RuntimeError):
                validate_rollback_and_uninstall_evidence(
                    bad_text, rollback_ok=True, uninstall_ok=True, mbr_gap_restored=True
                )
        with self.assertRaises(RuntimeError):
            validate_rollback_and_uninstall_evidence(
                "ROLLBACK_STATUS=RESTORED mode=mbr-and-gap\n",
                rollback_ok=True, uninstall_ok=False, mbr_gap_restored=True,
            )
        with self.assertRaises(RuntimeError):
            validate_rollback_and_uninstall_evidence(
                "ROLLBACK_STATUS=RESTORED mode=mbr-and-gap\n",
                rollback_ok=True, uninstall_ok=True, mbr_gap_restored=False,
            )

        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            raw = d / "disk.raw"
            bak = d / "mbr-before-grub.bin"
            orig_code = bytes((i * 3 + 5) % 256 for i in range(440))
            p1 = bytes([0x80]) + b"\x11" * 15
            p2 = bytes([0x00]) + b"\x22" * 15
            p3 = bytes([0x00]) + b"\x33" * 15
            p4 = bytes(16)
            orig_mbr = orig_code + b"\x7e\x0a\xb1\x89\x00\x00" + p1 + p2 + p3 + p4 + b"\x55\xaa"
            orig_gap = b"\x00" * (2047 * 512)
            raw.write_bytes(orig_mbr + orig_gap)
            bak.write_bytes(orig_mbr)
            bak_sha = hashlib.sha256(orig_mbr).hexdigest()
            expected = capture_mbr_and_gap_digests(raw, first_part_sector=2048)

            # Simulate GRUB overwriting bytes 0..439, then run REAL gaslux_restore_mbr_bootcode_440.
            raw.write_bytes(b"\xeb\xfe" + b"\xcc" * 438 + orig_mbr[440:] + orig_gap)
            res = subprocess.run(
                [
                    "bash", "-c",
                    f'source "{rollback_sh}"\n'
                    f'gaslux_restore_mbr_bootcode_440 "{raw}" "{bak}" "{bak_sha}"\n',
                ],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(res.returncode, 0, res.stderr)

            # Step 2 (pre-uninstall): ALL 3 regions (0-439, 440-511, gap) must match original exactly.
            self.assertEqual(
                verify_mbr_and_gap_restored(raw, expected),
                {"mbrCode440Restored": True, "mbrTail72Preserved": True, "embeddingGapRestored": True},
            )
            # If p3 is NOT removed, post-uninstall byte check must FAIL.
            with self.assertRaises(RuntimeError):
                verify_post_uninstall_mbr_bytes(raw, expected, removed_part_num=3)

            # Step 5: simulate authoritative removal of ONLY partition entry 3 (bytes 478..493 cleared).
            uninstalled_mbr = bytearray(orig_mbr)
            uninstalled_mbr[446 + 32 : 446 + 48] = b"\x00" * 16
            raw.write_bytes(bytes(uninstalled_mbr) + orig_gap)
            self.assertTrue(all(verify_post_uninstall_mbr_bytes(raw, expected, removed_part_num=3).values()))
            self.assertEqual(
                validate_rollback_and_uninstall_evidence(
                    "ROLLBACK_STATUS=RESTORED mode=mbr-and-gap\n",
                    rollback_ok=True, uninstall_ok=True, mbr_gap_restored=True,
                ),
                {"rollback": "PASS", "rollbackMode": "mbr-and-gap", "uninstall": "PASS", "mbrGapVerified": "PASS"},
            )

            # Negative controls on post-uninstall disk: ANY single-byte mutation outside entry 3 must FAIL.
            for label, offset in (
                ("bootcode", 10),
                ("disk-sig", 441),
                ("reserved", 444),
                ("p1-windows", 446),
                ("p2-winre", 462),
                ("boot-sig", 510),
                ("embedding-gap", 512),
            ):
                with self.subTest(mutated=label):
                    buf = bytearray(bytes(uninstalled_mbr) + orig_gap)
                    buf[offset] ^= 0x01
                    raw.write_bytes(bytes(buf))
                    with self.assertRaises(RuntimeError):
                        verify_post_uninstall_mbr_bytes(raw, expected, removed_part_num=3)

        # Post-uninstall sfdisk layout check: p3 must be absent, headers and p1/p2 exact.
        before = (
            "label: dos\nlabel-id: 0x89b10a7e\ndevice: /tmp/a.raw\nunit: sectors\nsector-size: 512\n\n"
            "/tmp/a.raw1 : start=        2048, size=     2097152, type=7, bootable\n"
            "/tmp/a.raw2 : start=     2099200, size=      131072, type=7\n"
            "/tmp/a.raw3 : start=     2230272, size=    56489984, type=83\n"
        )
        after_removed = "\n".join(before.splitlines()[:-1]) + "\n"
        self.assertEqual(verify_mbr_layout_preservation(before, after_removed, expect_target_part_removed=3), (True, 0))
        self.assertEqual(verify_mbr_layout_preservation(before, before, expect_target_part_removed=3), (False, 0))

    def test_bios_781_18_popos_bounded_owned_shrink_pre_uninstall(self) -> None:
        import struct
        import sys
        import tempfile

        tools_dir = str(REPO_ROOT / "auto_tests" / "tools")
        if tools_dir not in sys.path:
            sys.path.insert(0, tools_dir)
        from gaslux_bios_mbr_lab_common import (
            capture_mbr_and_gap_digests,
            verify_mbr_and_gap_restored,
        )

        with tempfile.TemporaryDirectory() as td:
            raw = Path(td) / "popos.raw"
            code = bytes((i * 7 + 3) % 256 for i in range(440))
            # CHS values encoded by libparted with the Linux block-device 255/63 geometry.
            p1 = struct.pack("<B3sB3sII", 0x80, b"\x20\x21\x00", 0x07, b"\xaa\x28\x82", 2048, 2097152)
            p2 = struct.pack("<B3sB3sII", 0x00, b"\xaa\x29\x82", 0x27, b"\xd3\x09\x8a", 2099200, 131072)
            p3 = struct.pack("<B3sB3sII", 0x00, b"\xd3\x0a\x8a", 0x83, b"\xfe\xff\xff", 2230272, 56489984)
            mbr = code + b"\x11\x22\x33\x44\x00\x00" + p1 + p2 + p3 + bytes(16) + b"\x55\xaa"
            gap = b"\x00" * (2047 * 512)
            raw.write_bytes(mbr + gap)
            expected = capture_mbr_and_gap_digests(raw, first_part_sector=2048)

            # 1-sector shrink on owned p3 (Pop!_OS distinst rounding)
            p3_shrunk1 = struct.pack("<B3sB3sII", 0x00, b"\xd3\x0a\x8a", 0x83, b"\xfe\xff\xff", 2230272, 56489983)
            mbr_s1 = code + b"\x11\x22\x33\x44\x00\x00" + p1 + p2 + p3_shrunk1 + bytes(16) + b"\x55\xaa"
            raw.write_bytes(mbr_s1 + gap)

            # Default strict mode MUST reject even 1-sector shrink.
            with self.assertRaises(RuntimeError):
                verify_mbr_and_gap_restored(raw, expected)
            # Authorized Pop!_OS bounded shrink MUST accept exactly 1-sector shrink on p3.
            self.assertTrue(
                all(
                    verify_mbr_and_gap_restored(
                        raw, expected, owned_target_part_num=3, owned_target_max_shrink_sectors=1
                    ).values()
                )
            )
            # 2-sector shrink MUST be rejected.
            p3_shrunk2 = struct.pack("<B3sB3sII", 0x00, b"\xd3\x0a\x8a", 0x83, b"\xfe\xff\xff", 2230272, 56489982)
            raw.write_bytes(code + b"\x11\x22\x33\x44\x00\x00" + p1 + p2 + p3_shrunk2 + bytes(16) + b"\x55\xaa" + gap)
            with self.assertRaises(RuntimeError):
                verify_mbr_and_gap_restored(
                    raw, expected, owned_target_part_num=3, owned_target_max_shrink_sectors=1
                )
            # Start/type/unowned/header/gap mutations MUST all be rejected even with shrink allowed.
            p3_bad_start = struct.pack("<B3sB3sII", 0x00, b"\xd3\x0a\x8a", 0x83, b"\xfe\xff\xff", 2230273, 56489983)
            p3_bad_chs = struct.pack("<B3sB3sII", 0x00, b"\xfe\xff\xff", 0x83, b"\xfe\xff\xff", 2230272, 56489983)
            p1_bad = struct.pack("<B3sB3sII", 0x80, b"\x20\x21\x00", 0x07, b"\xaa\x28\x82", 2048, 2097151)
            for label, payload in (
                ("p3-start", code + b"\x11\x22\x33\x44\x00\x00" + p1 + p2 + p3_bad_start + bytes(16) + b"\x55\xaa" + gap),
                ("p3-chs", code + b"\x11\x22\x33\x44\x00\x00" + p1 + p2 + p3_bad_chs + bytes(16) + b"\x55\xaa" + gap),
                ("p1-unowned", code + b"\x11\x22\x33\x44\x00\x00" + p1_bad + p2 + p3_shrunk1 + bytes(16) + b"\x55\xaa" + gap),
                ("disk-sig", code + b"\x99\x22\x33\x44\x00\x00" + p1 + p2 + p3_shrunk1 + bytes(16) + b"\x55\xaa" + gap),
                ("gap", mbr_s1 + b"\x01" + gap[1:]),
            ):
                with self.subTest(mutated=label):
                    raw.write_bytes(payload)
                    with self.assertRaises(RuntimeError):
                        verify_mbr_and_gap_restored(
                            raw, expected, owned_target_part_num=3, owned_target_max_shrink_sectors=1
                        )

    def test_bios_781_19_restored_gate_and_real_parted_rm3(self) -> None:
        import shutil
        import sys
        import tempfile

        tools_dir = str(REPO_ROOT / "auto_tests" / "tools")
        if tools_dir not in sys.path:
            sys.path.insert(0, tools_dir)
        from gaslux_bios_mbr_lab_common import (
            capture_mbr_and_gap_digests,
            require_positive_rollback_restored,
            verify_mbr_and_gap_restored,
            verify_post_uninstall_mbr_bytes,
        )

        # Authoritative producer contract: assets/live/libertix-rollback-common.sh emits
        #   ROLLBACK_STATUS=RESTORED mode=mbr-and-gap
        #   ROLLBACK_STATUS=RESTORED mode=legacy-mbr-only
        self.assertEqual(
            require_positive_rollback_restored(
                "prefix\nROLLBACK_STATUS=RESTORED mode=mbr-and-gap\nGASLUX_RECEIPT_ROLLBACK_RC=0\n"
            ),
            "mbr-and-gap",
        )
        self.assertEqual(
            require_positive_rollback_restored(
                "ROLLBACK_STATUS=RESTORED mode=legacy-mbr-only\n",
                allowed_modes=("legacy-mbr-only",),
            ),
            "legacy-mbr-only",
        )
        # Execute the REAL producer function (restore_pre_grub_mbr_best_effort) with mocked
        # durable-load/restore boundaries so consumer tests parse actual producer output.
        rollback_sh_path = LIVE_DIR / "libertix-rollback-common.sh"
        with tempfile.TemporaryDirectory() as prod_td:
            gap_dir = Path(prod_td) / "gap"
            gap_dir.mkdir()
            (gap_dir / "mbr-and-gap-before-grub.bin").write_bytes(b"\x00" * 512)
            for mode_name, should_accept in (
                ("mbr-and-gap", True),
                ("legacy-mbr-only", False),
            ):
                with self.subTest(producer_mode=mode_name):
                    prod_res = subprocess.run(
                        [
                            "bash", "-c",
                            f'source "{rollback_sh_path}"\n'
                            f'LIBERTIX_FIRMWARE_MODE=bios\n'
                            f'BOOTLOADER_WRITE_STARTED=true\n'
                            f'MBR_BACKUP_MODE="{mode_name}"\n'
                            f'MBR_BACKUP="{prod_td}/fake-mbr.bin"\n'
                            f'MBR_GAP_BACKUP_DIR="{gap_dir}"\n'
                            f'TARGET_DISK="{prod_td}/fake-disk.raw"\n'
                            f'WINDOWS_DISK="{prod_td}/fake-disk.raw"\n'
                            f'load_bios_mbr_backup_for_rollback() {{ return 0; }}\n'
                            f'gaslux_restore_mbr_and_gap() {{ return 0; }}\n'
                            f'gaslux_restore_mbr_bootcode_440() {{ return 0; }}\n'
                            f'run_logged() {{ "$@"; }}\n'
                            f'restore_pre_grub_mbr_best_effort\n',
                        ],
                        capture_output=True, text=True, check=False,
                    )
                    combined = prod_res.stdout + "\n" + prod_res.stderr
                    self.assertEqual(prod_res.returncode, 0, combined)
                    if should_accept:
                        self.assertEqual(require_positive_rollback_restored(combined), mode_name)
                    else:
                        with self.assertRaises(RuntimeError):
                            require_positive_rollback_restored(combined)

        for bad in (
            "",
            "GASLUX_RECEIPT_ROLLBACK_RC=0\n",
            "ROLLBACK_STATUS=RESTORED\n",
            "ROLLBACK_STATUS=RESTORED mode=unknown\n",
            "ROLLBACK_STATUS=NOT_REQUIRED reason=unarmed_transaction\n",
            "ROLLBACK_STATUS=RECOVERY_REQUIRED reason=gap_restore_failed\n",
            "ROLLBACK_STATUS=RESTORED mode=mbr-and-gap\nROLLBACK_STATUS=NOT_REQUIRED reason=unarmed_transaction\n",
            "ROLLBACK_STATUS=RESTORED mode=mbr-and-gap\nROLLBACK_STATUS=RECOVERY_REQUIRED reason=gap_restore_failed\n",
            "ROLLBACK_STATUS=RESTORED mode=mbr-and-gap\nROLLBACK_STATUS=RESTORED mode=legacy-mbr-only\n",
            "ROLLBACK_STATUS=PARTIAL mode=mbr-and-gap\n",
        ):
            with self.subTest(bad_status=bad), self.assertRaises(RuntimeError):
                require_positive_rollback_restored(bad)

        # Every BIOS harness must enforce require_positive_rollback_restored(p4_text) BEFORE Phase 5.
        for name in (
            "gaslux_nobara_vm_lifecycle.py",
            "gaslux_cachyos_vm_lifecycle.py",
            "gaslux_q4os_vm_lifecycle.py",
            "gaslux_popos_vm_lifecycle.py",
        ):
            src = (REPO_ROOT / "auto_tests" / "tools" / name).read_text(encoding="utf-8")
            idx_gate = src.find("require_positive_rollback_restored(p4_text)")
            idx_p5 = src.find("phase5-bios-uninstall.sh")
            self.assertGreater(idx_gate, 0, f"{name} missing require_positive_rollback_restored(p4_text)")
            self.assertGreater(idx_p5, idx_gate, f"{name} dispatches Phase 5 before validating RESTORED")

        # Real disposable disk image with parted rm 3 (not manual byte zeroing).
        parted = shutil.which("parted")
        if not parted:
            self.skipTest("parted not available on host")
        rollback_sh = LIVE_DIR / "libertix-rollback-common.sh"
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            raw = d / "real-mbr.raw"
            bak = d / "mbr-before-grub.bin"
            subprocess.run(["truncate", "-s", "64M", str(raw)], check=True)
            subprocess.run([parted, "-s", str(raw), "mktable", "msdos"], check=True)
            subprocess.run([parted, "-s", str(raw), "mkpart", "primary", "ntfs", "1MiB", "16MiB"], check=True)
            subprocess.run([parted, "-s", str(raw), "mkpart", "primary", "ntfs", "16MiB", "24MiB"], check=True)
            subprocess.run([parted, "-s", str(raw), "mkpart", "primary", "ext4", "24MiB", "60MiB"], check=True)
            subprocess.run([parted, "-s", str(raw), "set", "1", "boot", "on"], check=True)

            orig_data = raw.read_bytes()
            orig_mbr = orig_data[:512]
            bak.write_bytes(orig_mbr)
            bak_sha = hashlib.sha256(orig_mbr).hexdigest()
            expected = capture_mbr_and_gap_digests(raw, first_part_sector=2048)

            # Corrupt bootcode 0..439, restore via REAL gaslux_restore_mbr_bootcode_440.
            with raw.open("r+b") as fh:
                fh.seek(0)
                fh.write(b"\xeb\xfe" + b"\xcc" * 438)
            res = subprocess.run(
                [
                    "bash", "-c",
                    f'source "{rollback_sh}"\n'
                    f'gaslux_restore_mbr_bootcode_440 "{raw}" "{bak}" "{bak_sha}"\n',
                ],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertTrue(all(verify_mbr_and_gap_restored(raw, expected).values()))

            # Remove partition 3 using the REAL parted rm 3 command.
            subprocess.run([parted, "-s", str(raw), "rm", "3"], check=True)
            self.assertTrue(all(verify_post_uninstall_mbr_bytes(raw, expected, removed_part_num=3).values()))


if __name__ == "__main__":
    unittest.main()
