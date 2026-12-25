"""Behavioral tests for Pop!_OS distinst bootloader, prewrite, update, and uninstall contracts."""

from __future__ import annotations

import copy
import sys
import unittest
from pathlib import Path

from assets.live.gaslux_popos_distinst_adapter import (
    PINNED_BUILD20_ELF_SHA256,
    PINNED_BUILD20_ISO_BYTES,
    PINNED_BUILD20_ISO_SHA256,
    assess_distinst_prewrite_boundary,
    assess_popos_uninstall_plan,
    assess_popos_update_plan,
    select_popos_bootloader,
)


def _prewrite_plan(**overrides: object) -> dict:
    plan: dict = {
        "transaction_id": "tx-popos-001",
        "checkpoint_verified": True,
        "firmware": "uefi",
        "partition_table": "gpt",
        "secure_boot_enabled": False,
        "bootloader": "systemd-boot",
        "target_disk_identity_verified": True,
        "iso_sha256": PINNED_BUILD20_ISO_SHA256,
        "iso_size_bytes": PINNED_BUILD20_ISO_BYTES,
        "elf_sha256": PINNED_BUILD20_ELF_SHA256,
        "source_to_elf_verified": False,
        "esp_action": "separate",
        "owned_partitions": ["pop-esp", "pop-root"],
        "protected_windows_partitions_preserved": True,
        "use_distinst_test_as_dry_run": False,
        "unowned_nvram_mutation": False,
        "extended_mbr_rewrite": False,
        "nvram_boot_order_preserved": True,
        "windows_boot_manager_preserved": True,
    }
    plan.update(overrides)
    return plan


def _update_plan(**overrides: object) -> dict:
    plan: dict = {
        "transaction_id": "tx-popos-001",
        "firmware": "uefi",
        "partition_table": "gpt",
        "secure_boot_enabled": False,
        "update_hook": "kernelstub",
        "uses_legacy_debian_shim_hooks": False,
        "pre_update_checkpoint_verified": True,
        "esp_reformat_requested": False,
        "unowned_boot_order_mutation": False,
        "windows_efi_or_bcd_modified": False,
        "windows_boot_manager_preserved": True,
    }
    plan.update(overrides)
    return plan


def _uninstall_plan(**overrides: object) -> dict:
    plan: dict = {
        "transaction_id": "tx-popos-001",
        "firmware": "uefi",
        "partition_table": "gpt",
        "secure_boot_enabled": False,
        "pre_uninstall_baseline_verified": True,
        "windows_bcd_backup_verified": True,
        "reverse_order_rollback_staged": True,
        "mbr_or_ebr_rewrite": False,
        "windows_boot_entry_removed": False,
        "windows_esp_formatted": False,
        "resources_to_remove": [
            {
                "resource_id": "part-pop-root",
                "role": "pop-root",
                "owner_transaction_id": "tx-popos-001",
                "shared": False,
            },
            {
                "resource_id": "part-pop-esp",
                "role": "pop-esp",
                "owner_transaction_id": "tx-popos-001",
                "shared": False,
            },
            {
                "resource_id": "Boot0002",
                "role": "boot-entry",
                "owner_transaction_id": "tx-popos-001",
                "shared": False,
            },
        ],
    }
    plan.update(overrides)
    return plan


class PoposDistinstAdapterTests(unittest.TestCase):
    def test_selects_systemd_boot_for_uefi_gpt_and_grub_for_bios_mbr(self) -> None:
        uefi = select_popos_bootloader("uefi", "gpt", False)
        self.assertEqual(uefi["bootloader"], "systemd-boot")
        self.assertTrue(uefi["esp_required"])
        self.assertEqual(uefi["update_hook"], "kernelstub")
        self.assertEqual(uefi["secure_boot_policy"], "disabled-required")
        self.assertFalse(uefi["reuses_legacy_debian_shim_hooks"])

        bios = select_popos_bootloader("bios", "mbr", False)
        self.assertEqual(bios["bootloader"], "grub")
        self.assertFalse(bios["esp_required"])
        self.assertEqual(bios["update_hook"], "update-grub")
        self.assertTrue(bios["mbr_primary_slot_required"])
        self.assertTrue(bios["extended_chain_rewrite_forbidden"])
        self.assertFalse(bios["reuses_legacy_debian_shim_hooks"])

    def test_rejects_secure_boot_mixed_layouts_and_non_strict_types(self) -> None:
        cases = [
            ("uefi", "gpt", True),
            ("bios", "mbr", True),
            ("uefi", "mbr", False),
            ("bios", "gpt", False),
            ("uefi", "gpt", 1),
            ("uefi", "gpt", "false"),
            ("bios", "mbr", None),
            (None, "gpt", False),
            ("uefi", ["gpt"], False),
        ]
        for fw, table, sb in cases:
            with self.subTest(fw=fw, table=table, sb=sb), self.assertRaises(ValueError):
                select_popos_bootloader(fw, table, sb)  # type: ignore[arg-type]

    def test_popos_preflight_uses_distinst_adapter(self) -> None:
        sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "assets" / "live"))
        from gaslux_lab_media_probe import ProbeRefusal
        from gaslux_popos_preflight import probe_popos

        with self.assertRaises(ProbeRefusal):
            probe_popos(
                iso_path="/tmp/missing.iso",
                iso_size=1024,
                iso_sha256="a" * 64,
                os_release_path="/tmp/missing-os-release",
                image_variant="generic",
                firmware="uefi",
                partition_style="gpt",
                secure_boot_enabled=True,
                bootloader="systemd-boot",
                full_disk_encryption=False,
                windows_shared_disk=False,
            )

    def test_popos_preflight_rejects_non_string_bootloader(self) -> None:
        sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "assets" / "live"))
        from gaslux_lab_media_probe import ProbeRefusal
        from gaslux_popos_preflight import probe_popos

        for bad_loader in (None, ["systemd-boot"], {"loader": "systemd-boot"}, 123):
            with self.subTest(bad_loader=bad_loader), self.assertRaises(ProbeRefusal):
                probe_popos(
                    iso_path="/tmp/missing.iso",
                    iso_size=1024,
                    iso_sha256="a" * 64,
                    os_release_path="/tmp/missing-os-release",
                    image_variant="generic",
                    firmware="uefi",
                    partition_style="gpt",
                    secure_boot_enabled=False,
                    bootloader=bad_loader,  # type: ignore[arg-type]
                    full_disk_encryption=False,
                    windows_shared_disk=False,
                )

    def test_prewrite_boundary_returns_deny_no_writer_only(self) -> None:
        for plan in (
            _prewrite_plan(),
            _prewrite_plan(esp_action="reuse"),
            _prewrite_plan(
                firmware="bios",
                partition_table="mbr",
                bootloader="grub",
                esp_action="none",
                owned_partitions=["pop-root"],
            ),
        ):
            result = assess_distinst_prewrite_boundary(plan)
            self.assertEqual(result["decision"], "DENY_NO_WRITER")
            for flag in (
                "testFlagIsReadOnly",
                "dryRunReadOnlyProven",
                "sourceToElfVerified",
                "distinstExecutionAuthorized",
                "windowsWriterAuthorized",
                "productionInstallationAuthorized",
                "sameDiskDualBootVerified",
                "releaseEligible",
                "stable",
            ):
                with self.subTest(flag=flag, fw=plan["firmware"]):
                    self.assertIs(result[flag], False)

    def test_prewrite_boundary_rejects_unsafe_or_incomplete_plans(self) -> None:
        bad_overrides: list[dict[str, object]] = [
            {"transaction_id": ""},
            {"checkpoint_verified": False},
            {"secure_boot_enabled": True},
            {"bootloader": "grub"},
            {"target_disk_identity_verified": False},
            {"iso_sha256": "0" * 64},
            {"iso_size_bytes": 123},
            {"elf_sha256": "f" * 64},
            {"source_to_elf_verified": True},
            {"use_distinst_test_as_dry_run": True},
            {"esp_action": "format"},
            {"esp_action": "none"},
            {"owned_partitions": ["windows-esp", "pop-root"]},
            {"owned_partitions": ["winre"]},
            {"owned_partitions": ["pop-root", "pop-root"]},
            {"owned_partitions": []},
            {"protected_windows_partitions_preserved": False},
            {"unowned_nvram_mutation": True},
            {"extended_mbr_rewrite": True},
            {"nvram_boot_order_preserved": False},
            {"windows_boot_manager_preserved": False},
            {
                "firmware": "bios",
                "partition_table": "mbr",
                "bootloader": "grub",
                "esp_action": "reuse",
            },
        ]
        for override in bad_overrides:
            with self.subTest(override=override), self.assertRaises(ValueError):
                assess_distinst_prewrite_boundary(_prewrite_plan(**override))

        missing = _prewrite_plan()
        del missing["checkpoint_verified"]
        with self.assertRaises(ValueError):
            assess_distinst_prewrite_boundary(missing)

        extra = _prewrite_plan()
        extra["authorize_write"] = True
        with self.assertRaises(ValueError):
            assess_distinst_prewrite_boundary(extra)

    def test_update_plan_enforces_firmware_hooks_and_blocks_legacy_shim(self) -> None:
        uefi = assess_popos_update_plan(_update_plan())
        self.assertEqual(uefi["decision"], "UPDATE_CONTRACT_VALID_NOT_AUTHORIZED")
        self.assertEqual(uefi["updateHook"], "kernelstub")
        self.assertIs(uefi["updateAuthorized"], False)
        self.assertIs(uefi["reusesLegacyDebianShimHooks"], False)

        bios = assess_popos_update_plan(
            _update_plan(firmware="bios", partition_table="mbr", update_hook="update-grub")
        )
        self.assertEqual(bios["updateHook"], "update-grub")
        self.assertIs(bios["updateAuthorized"], False)

        for override in (
            {"update_hook": "update-grub"},
            {"update_hook": "grub-mkconfig"},
            {"uses_legacy_debian_shim_hooks": True},
            {"secure_boot_enabled": True},
            {"pre_update_checkpoint_verified": False},
            {"esp_reformat_requested": True},
            {"unowned_boot_order_mutation": True},
            {"windows_efi_or_bcd_modified": True},
            {"windows_boot_manager_preserved": False},
        ):
            with self.subTest(override=override), self.assertRaises(ValueError):
                assess_popos_update_plan(_update_plan(**override))

    def test_uninstall_plan_enforces_ownership_and_reverse_order(self) -> None:
        uefi = assess_popos_uninstall_plan(_uninstall_plan())
        self.assertEqual(uefi["decision"], "UNINSTALL_CONTRACT_VALID_NOT_AUTHORIZED")
        self.assertEqual(uefi["reverseOrderStages"], ["Boot0002", "part-pop-esp", "part-pop-root"])
        self.assertIs(uefi["uninstallExecutionAuthorized"], False)
        self.assertIs(uefi["rollbackVerified"], False)

        bios = assess_popos_uninstall_plan(
            _uninstall_plan(
                firmware="bios",
                partition_table="mbr",
                resources_to_remove=[
                    {
                        "resource_id": "part-pop-root",
                        "role": "pop-root",
                        "owner_transaction_id": "tx-popos-001",
                        "shared": False,
                    }
                ],
            )
        )
        self.assertEqual(bios["reverseOrderStages"], ["part-pop-root"])

        bad_overrides: list[dict[str, object]] = [
            {"pre_uninstall_baseline_verified": False},
            {"windows_bcd_backup_verified": False},
            {"reverse_order_rollback_staged": False},
            {"mbr_or_ebr_rewrite": True},
            {"windows_boot_entry_removed": True},
            {"windows_esp_formatted": True},
            {"resources_to_remove": []},
            {
                "firmware": "bios",
                "partition_table": "mbr",
                "resources_to_remove": [
                    {
                        "resource_id": "part-pop-esp",
                        "role": "pop-esp",
                        "owner_transaction_id": "tx-popos-001",
                        "shared": False,
                    }
                ],
            },
        ]
        for override in bad_overrides:
            with self.subTest(override=override), self.assertRaises(ValueError):
                assess_popos_uninstall_plan(_uninstall_plan(**override))

        for bad_item in (
            {"role": "windows-esp"},
            {"role": "efi-microsoft"},
            {"role": "winre"},
            {"role": "windows-boot-entry"},
            {"owner_transaction_id": "tx-other"},
            {"shared": True},
        ):
            plan = _uninstall_plan()
            plan["resources_to_remove"][0].update(bad_item)
            with self.subTest(bad_item=bad_item), self.assertRaises(ValueError):
                assess_popos_uninstall_plan(plan)

        dup = _uninstall_plan()
        dup["resources_to_remove"].append(copy.deepcopy(dup["resources_to_remove"][0]))
        with self.assertRaises(ValueError):
            assess_popos_uninstall_plan(dup)

    def test_owned_partitions_rejects_roles_outside_popos_allowlist(self) -> None:
        for role in ("pop-extra", "unknown-part", "windows-esp", "efi-systemd", "boot-entry"):
            with self.subTest(role=role), self.assertRaises(ValueError):
                assess_distinst_prewrite_boundary(_prewrite_plan(owned_partitions=[role]))

    def test_uninstall_rejects_windows_path_spoofs_and_disallowed_roles(self) -> None:
        for bad_role in ("pop-extra", "unknown", "custom-role"):
            plan = _uninstall_plan()
            plan["resources_to_remove"][0]["role"] = bad_role
            with self.subTest(bad_role=bad_role), self.assertRaises(ValueError):
                assess_popos_uninstall_plan(plan)

        spoofed_ids = (
            r"\EFI\Microsoft\Boot\bootmgfw.efi",
            "EFI/Microsoft/Boot/BCD",
            "efi/microsoft/boot/bootmgfw.efi",
            "boot/bcd",
            "bootmgfw.efi",
            "winre-partition",
            "System Volume Information/WPSettings.dat",
            "../pop-root",
            "efi//systemd/loader",
            r"efi\\systemd\\loader",
            "/dev/sda2",
            "/dev/nvme0n1p5",
            "/dev",
        )
        for bad_id in spoofed_ids:
            plan = _uninstall_plan()
            plan["resources_to_remove"][0]["resource_id"] = bad_id
            plan["resources_to_remove"][0]["role"] = "efi-systemd"
            with self.subTest(bad_id=bad_id), self.assertRaises(ValueError):
                assess_popos_uninstall_plan(plan)


if __name__ == "__main__":
    unittest.main()
