"""Behavioral and negative contract tests for Bazzite bootc atomic adapter."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "assets/live"))

from gaslux_bazzite_bootc_adapter import (  # noqa: E402
    COMPOSEFS_LIMITATIONS,
    CONTRACT_VERSION,
    NATIVE_ROUTE_POLICIES,
    assess_bazzite_route_policy,
    require_secure_boot_off,
    require_uefi_gpt,
    validate_bazzite_bootc_plan,
    validate_bazzite_esp_policy,
    validate_bazzite_rollback_and_uninstall,
    validate_bazzite_update_delta,
    validate_pinned_digest,
)
from gaslux_bazzite_preflight import probe_bazzite  # noqa: E402
from gaslux_lab_media_probe import ProbeRefusal  # noqa: E402

DISK_GUID = "33333333-4444-4555-8666-777777777777"
WIN_ESP_GUID = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"
LINUX_ESP_GUID = "11111111-2222-4333-8444-555555555555"
WINRE_GUID = "de94bba4-06d1-4d40-a16a-bfd50179d6ac"
DIGEST_A = "sha256:" + "a" * 64
DIGEST_B = "sha256:" + "b" * 64
NO_AUTH_KEYS = (
    "installationAuthorized",
    "partitionWriteAuthorized",
    "windowsEspWriteAuthorized",
    "gptMetadataWriteAuthorized",
    "nvramWriteAuthorized",
    "secureBootEnrollmentAuthorized",
    "releaseEligible",
)


def _esp_kwargs(**overrides) -> dict:
    base = {
        "firmware": "uefi",
        "partition_table": "gpt",
        "secure_boot_enabled": False,
        "transaction_id": "GLX-BZD-001",
        "plan_transaction_id": "GLX-BZD-001",
        "approved_disk_guid": DISK_GUID,
        "selected_disk_guid": DISK_GUID,
        "windows_esp_partuuid": WIN_ESP_GUID,
        "linux_esp_partuuid": LINUX_ESP_GUID,
        "selected_esp_partuuid": LINUX_ESP_GUID,
        "bootloader": "grub",
        "replace_mode": "none",
        "preserve_windows_boot_manager": True,
        "preserve_bcd": True,
        "preserve_winre": True,
    }
    base.update(overrides)
    return base


def _update_kwargs(**overrides) -> dict:
    base = {
        "firmware": "uefi",
        "partition_table": "gpt",
        "storage_backend": "ostree",
        "current_version": "45.20261217.1",
        "target_version": "45.20261221",
        "current_digest": DIGEST_A,
        "target_digest": DIGEST_B,
        "current_deployment_id": "dep-0001",
        "target_deployment_id": "dep-0002",
        "bootloader_updated_separately": False,
        "post_update_reboot_verified": False,
    }
    base.update(overrides)
    return base


def _rollback_kwargs(**overrides) -> dict:
    base = {
        "firmware": "uefi",
        "partition_table": "gpt",
        "transaction_id": "GLX-BZD-001",
        "active_deployment_id": "dep-0002",
        "rollback_deployment_id": "dep-0001",
        "rollback_digest": DIGEST_A,
        "owned_resources": [
            "efi/bazzite",
            "partition:linux-root",
            "nvram:gaslux-glx-bzd-001-entry01",
        ],
        "requested_deletions": [
            "efi/bazzite",
            "partition:linux-root",
            "nvram:gaslux-glx-bzd-001-entry01",
        ],
        "windows_boot_manager_sha256_before": "c" * 64,
        "windows_boot_manager_sha256_after": "c" * 64,
        "bcd_sha256_before": "d" * 64,
        "bcd_sha256_after": "d" * 64,
        "winre_guid_before": WINRE_GUID,
        "winre_guid_after": WINRE_GUID,
        "protected_geometry_unchanged": True,
    }
    base.update(overrides)
    return base


def test_accepts_uefi_gpt_with_sha256_digest():
    plan = validate_bazzite_bootc_plan("uefi", "gpt", DIGEST_B)
    assert plan == {
        "backend": "bootc-atomic",
        "firmware": "uefi",
        "table": "gpt",
        "image_digest": DIGEST_B,
    }


@pytest.mark.parametrize(
    ("firmware", "table"),
    [
        ("bios", "mbr"),
        ("bios", "gpt"),
        ("uefi", "mbr"),
        ("csm", "mbr"),
        ("csm", "gpt"),
        ("UEFI", "GPT"),
        ("uefi", "GPT"),
        (None, "gpt"),
        ("uefi", None),
        ("", ""),
    ],
)
def test_hard_uefi_gpt_only_rejection(firmware, table):
    with pytest.raises(ValueError, match="UEFI/GPT"):
        require_uefi_gpt(firmware, table)
    with pytest.raises(ValueError, match="UEFI/GPT"):
        validate_bazzite_bootc_plan(firmware, table, DIGEST_B)


@pytest.mark.parametrize(
    "bad_digest",
    [
        "latest",
        "stable",
        "sha256:" + "z" * 64,
        "sha256:" + "B" * 64,
        "sha256:" + "b" * 63,
        "sha256:" + "b" * 65,
        "b" * 64,
        None,
        123,
    ],
)
def test_rejects_unpinned_or_non_hex_digests(bad_digest):
    with pytest.raises(ValueError, match="sha256"):
        validate_pinned_digest(bad_digest)
    with pytest.raises(ValueError, match="sha256"):
        validate_bazzite_bootc_plan("uefi", "gpt", bad_digest)


@pytest.mark.parametrize("bad_sb", [True, None, 0, 1, "false"])
def test_rejects_active_or_unmeasured_secure_boot(bad_sb):
    with pytest.raises(ValueError, match="Secure Boot"):
        require_secure_boot_off(bad_sb)


def test_bazzite_preflight_uses_bootc_adapter():
    with pytest.raises(ProbeRefusal, match="UEFI/GPT"):
        probe_bazzite(
            iso_path="/tmp/missing.iso",
            iso_size=1024,
            iso_sha256="a" * 64,
            os_release_path="/tmp/missing-os-release",
            firmware="bios",
            partition_style="mbr",
            secure_boot_enabled=False,
            bootloader="grub",
            ram_mib=8192,
            target_disk_gib=60,
            target_root_fs="btrfs",
            installer_kind="fedora-atomic-native",
        )
    with pytest.raises(ProbeRefusal, match="sha256"):
        probe_bazzite(
            iso_path="/tmp/missing.iso",
            iso_size=1024,
            iso_sha256="NOT-HEX",
            os_release_path="/tmp/missing-os-release",
            firmware="uefi",
            partition_style="gpt",
            secure_boot_enabled=False,
            bootloader="grub",
            ram_mib=8192,
            target_disk_gib=60,
            target_root_fs="btrfs",
            installer_kind="fedora-atomic-native",
        )
    with pytest.raises(ProbeRefusal, match="ISO SHA-256"):
        probe_bazzite(
            iso_path="/tmp/missing.iso",
            iso_size=1024,
            iso_sha256=None,  # type: ignore[arg-type]
            os_release_path="/tmp/missing-os-release",
            firmware="uefi",
            partition_style="gpt",
            secure_boot_enabled=False,
            bootloader="grub",
            ram_mib=8192,
            target_disk_gib=60,
            target_root_fs="btrfs",
            installer_kind="fedora-atomic-native",
        )


def test_esp_policy_valid_structure_remains_deny_only():
    res = validate_bazzite_esp_policy(**_esp_kwargs())
    assert res["contractVersion"] == CONTRACT_VERSION
    assert res["decision"] == "DENY_NO_WRITER"
    assert res["espIsolation"] == "dedicated-linux-esp"
    assert res["sharedDriveFirstEspTrap"] is True
    assert res["bootupdRequiresSeparateUpdate"] is True
    assert all(res[k] is False for k in NO_AUTH_KEYS)


@pytest.mark.parametrize(
    ("override", "match"),
    [
        ({"firmware": "bios"}, "UEFI/GPT"),
        ({"partition_table": "mbr"}, "UEFI/GPT"),
        ({"secure_boot_enabled": True}, "Secure Boot"),
        ({"plan_transaction_id": "OTHER"}, "Transaction"),
        ({"selected_disk_guid": LINUX_ESP_GUID}, "Foreign destination"),
        ({"selected_esp_partuuid": WIN_ESP_GUID}, "Windows ESP"),
        ({"linux_esp_partuuid": WIN_ESP_GUID}, "Windows ESP"),
        ({"approved_disk_guid": "00000000-0000-0000-0000-000000000000"}, "Null"),
        ({"bootloader": "systemd-boot"}, "bootloader"),
        ({"replace_mode": "alongside"}, "replace mode"),
        ({"replace_mode": "wipe"}, "replace mode"),
        ({"preserve_windows_boot_manager": False}, "preserveWindowsBootManager"),
        ({"preserve_bcd": False}, "preserveBcd"),
        ({"preserve_winre": False}, "preserveWinre"),
    ],
)
def test_esp_policy_fail_closed(override, match):
    with pytest.raises(ValueError, match=match):
        validate_bazzite_esp_policy(**_esp_kwargs(**override))


def test_update_delta_requires_real_delta_and_never_self_verifies():
    ostree = validate_bazzite_update_delta(**_update_kwargs(storage_backend="ostree"))
    assert ostree["digestChanged"] is True
    assert ostree["versionChanged"] is True
    assert ostree["deploymentChanged"] is True
    assert ostree["bootupdRequiresSeparateUpdate"] is True
    assert ostree["composefsLimitations"] == []
    assert ostree["updateVerified"] is False
    assert all(ostree[k] is False for k in NO_AUTH_KEYS)

    composefs = validate_bazzite_update_delta(**_update_kwargs(storage_backend="composefs"))
    assert composefs["composefsLimitations"] == list(COMPOSEFS_LIMITATIONS)
    assert composefs["updateVerified"] is False


@pytest.mark.parametrize(
    ("override", "match"),
    [
        ({"firmware": "bios"}, "UEFI/GPT"),
        ({"partition_table": "mbr"}, "UEFI/GPT"),
        ({"storage_backend": "ext4"}, "storage backend"),
        ({"target_digest": DIGEST_A}, "changed target OCI digest"),
        ({"target_version": "45.20261217.1"}, "changed target version"),
        ({"target_deployment_id": "dep-0001"}, "distinct target deployment ID"),
        ({"bootloader_updated_separately": "yes"}, "boolean"),
        ({"post_update_reboot_verified": 1}, "boolean"),
    ],
)
def test_update_delta_fail_closed(override, match):
    with pytest.raises(ValueError, match=match):
        validate_bazzite_update_delta(**_update_kwargs(**override))


def test_rollback_and_uninstall_valid_ownership_remains_unverified():
    res = validate_bazzite_rollback_and_uninstall(**_rollback_kwargs())
    assert res["ownershipBounded"] is True
    assert res["deletionCount"] == 3
    assert res["rollbackVerified"] is False
    assert res["uninstallAuthorized"] is False
    assert all(res[k] is False for k in NO_AUTH_KEYS)


@pytest.mark.parametrize(
    ("override", "match"),
    [
        ({"firmware": "bios"}, "UEFI/GPT"),
        ({"partition_table": "mbr"}, "UEFI/GPT"),
        ({"rollback_deployment_id": "dep-0002"}, "must differ"),
        ({"rollback_digest": "stable"}, "sha256"),
        ({"owned_resources": ["EFI/Microsoft/Boot"]}, "Protected Windows"),
        ({"owned_resources": []}, "non-empty"),
        ({"requested_deletions": ["EFI/Microsoft/Boot/bootmgfw.efi"]}, "Protected Windows"),
        ({"requested_deletions": ["EFI//Microsoft/Boot/bootmgfw.efi"]}, "empty path segment"),
        (
            {"requested_deletions": ["EFI/foo/../Microsoft/Boot/bootmgfw.efi"]},
            "Invalid path segment",
        ),
        ({"requested_deletions": [r"EFI\Microsoft\Boot\bootmgfw.efi"]}, "Protected Windows"),
        ({"requested_deletions": ["efi/boot/bootx64.efi"]}, "Protected Windows"),
        ({"requested_deletions": ["EFI/fedora/shimx64.efi"]}, "Protected Windows"),
        (
            {"requested_deletions": ["boot/efi/EFI/Microsoft/Boot/bootmgfw.efi"]},
            "Protected Windows",
        ),
        ({"requested_deletions": ["boot/bcd"]}, "Protected Windows"),
        ({"requested_deletions": ["winre"]}, "Protected Windows"),
        ({"requested_deletions": ["recovery/partition"]}, "Protected Windows"),
        ({"requested_deletions": ["oem/vendor"]}, "Protected Windows"),
        ({"requested_deletions": ["partition:windows-os"]}, "Protected Windows"),
        ({"requested_deletions": ["part:winre"]}, "Protected Windows"),
        ({"requested_deletions": ["nvram:Boot0001"]}, "raw NVRAM boot slot"),
        ({"requested_deletions": ["nvram:Boot0007"]}, "raw NVRAM boot slot"),
        ({"requested_deletions": ["nvram:gaslux-other-tx-entry01"]}, "Unowned NVRAM"),
        ({"requested_deletions": ["efi/other-vendor/grubx64.efi"]}, "allowlist"),
        ({"requested_deletions": [" efi/bazzite"]}, "whitespace"),
        ({"requested_deletions": ["efi/bazzite\x00evil"]}, "control characters"),
        ({"requested_deletions": ["efi/./bazzite"]}, "Invalid path segment"),
        ({"requested_deletions": ["efi/bazzite/"]}, "empty path segment"),
        ({"requested_deletions": ["efi/bazzite/extra"]}, "unowned"),
        ({"windows_boot_manager_sha256_after": "e" * 64}, "Boot Manager digest changed"),
        ({"bcd_sha256_after": "f" * 64}, "BCD digest changed"),
        ({"winre_guid_after": LINUX_ESP_GUID}, "WinRE partition GUID changed"),
        ({"protected_geometry_unchanged": False}, "geometry"),
    ],
)
def test_rollback_and_uninstall_fail_closed(override, match):
    with pytest.raises(ValueError, match=match):
        validate_bazzite_rollback_and_uninstall(**_rollback_kwargs(**override))


def test_strict_types_and_token_traversal_rejected():
    class StrSub(str):
        pass

    class ListSub(list):
        pass

    with pytest.raises(ValueError, match="bootloader"):
        validate_bazzite_esp_policy(**_esp_kwargs(bootloader=StrSub("grub")))
    with pytest.raises(ValueError, match="replace mode"):
        validate_bazzite_esp_policy(**_esp_kwargs(replace_mode=StrSub("none")))
    with pytest.raises(ValueError, match="storage backend"):
        validate_bazzite_update_delta(**_update_kwargs(storage_backend=StrSub("ostree")))
    with pytest.raises(ValueError, match="currentVersion"):
        validate_bazzite_update_delta(**_update_kwargs(current_version="45..1"))
    with pytest.raises(ValueError, match="targetDeploymentId"):
        validate_bazzite_update_delta(**_update_kwargs(target_deployment_id="dep..2"))
    with pytest.raises(ValueError, match="ownedResources"):
        validate_bazzite_rollback_and_uninstall(
            **_rollback_kwargs(owned_resources=ListSub(["efi/bazzite"]))
        )
    with pytest.raises(ValueError, match="requestedDeletions"):
        validate_bazzite_rollback_and_uninstall(**_rollback_kwargs(requested_deletions=ListSub([])))
    with pytest.raises(ValueError, match="exact strings"):
        validate_bazzite_rollback_and_uninstall(
            **_rollback_kwargs(owned_resources=[StrSub("efi/bazzite")])
        )
    # Bypass attempt via caller-supplied owned_resources containing protected path must fail.
    for spoof in (
        "EFI/fedora/shimx64.efi",
        "EFI/boot/bootx64.efi",
        "boot/efi/EFI/Microsoft/Boot/bootmgfw.efi",
        "nvram:Boot0001",
    ):
        with pytest.raises(ValueError):
            validate_bazzite_rollback_and_uninstall(
                **_rollback_kwargs(owned_resources=[spoof], requested_deletions=[spoof])
            )


def test_native_route_policies_all_fail_closed():
    assert len(NATIVE_ROUTE_POLICIES) == 6
    for route in NATIVE_ROUTE_POLICIES:
        res = assess_bazzite_route_policy(route)
        assert res["status"] in {"INCOMPATIBLE_ROUTE", "BLOCKED_BY_SAFETY_CONTRACT"}
        assert res["nativeWriteSetObserved"] is False
        assert res["windowsPreservationProven"] is False
        assert res["bazziteRuntimeCompatibilityProven"] is False
        assert all(res[k] is False for k in NO_AUTH_KEYS)
    with pytest.raises(ValueError, match="Unknown Bazzite install route"):
        assess_bazzite_route_policy("AUTOMATIC_PRODUCTION")
