"""CachyOS UEFI/BIOS write-set, cleanup preview & rollback contract tests."""

from __future__ import annotations

import copy
import hashlib
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT / "assets/live") not in sys.path:
    sys.path.insert(0, str(ROOT / "assets/live"))

from gaslux_cachyos_uefi_writeset import (  # noqa: E402
    WriteSetError,
    check_esp_write_proposal,
    compare_esp_snapshots,
    grub_identity_readiness,
    preview_efi_cleanup_owned_files,
    verify_bios_mbr_uninstall_and_rollback,
    verify_uefi_uninstall_and_rollback,
)

TX = "cachyos-lab-tx-20261225"
DISK_GUID = "11111111-2222-4333-8444-555555555555"
ESP_PARTUUID = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"


def _uefi_snapshot(**overrides: Any) -> dict[str, Any]:
    snap: dict[str, Any] = {
        "sampleId": "sample-00000001",
        "transactionId": TX,
        "diskGuid": DISK_GUID,
        "espPartuuid": ESP_PARTUUID,
        "diskBytes": 68_719_476_736,
        "sectorBytes": 512,
        "espOffsetBytes": 2048 * 512,
        "espLengthBytes": 204_800 * 512,
        "gptPrimarySha256": "1" * 64,
        "gptBackupSha256": "2" * 64,
        "pmbrSha256": "3" * 64,
        "ovmfVarsSha256": "4" * 64,
        "bootOrder": ["0001", "0002"],
        "bootNext": None,
        "files": {
            "/boot/efi/EFI/Microsoft/Boot/bootmgfw.efi": {"sizeBytes": 100, "sha256": "a" * 64},
            "/boot/efi/EFI/Microsoft/Boot/BCD": {"sizeBytes": 28672, "sha256": "b" * 64},
        },
        "sectorSamples": {
            "2048": "5" * 64,
            "206848": "6" * 64,
        },
    }
    snap.update(overrides)
    return snap


def _bios_rollback(**overrides: Any) -> dict[str, Any]:
    record: dict[str, Any] = {
        "transactionId": TX,
        "mbrDiskSignature": "0x1234abcd",
        "sectorBytes": 512,
        "diskBytes": 68_719_476_736,
        "mbrSha256": "1" * 64,
        "pbrSha256": "2" * 64,
        "partitionTableSha256": "3" * 64,
        "activePartitionNumber": 1,
        "extendedChainModified": False,
        "windowsBootmgrSha256": "4" * 64,
        "windowsBcdSha256": "5" * 64,
        "windowsWinreSha256": "6" * 64,
        "ownedLinuxPartitionRemoved": True,
        "capturedUtc": "2026-12-25T08:00:00+00:00",
        "windowsBootUtc": "2026-12-25T07:55:00+00:00",
    }
    record.update(overrides)
    return record


@pytest.mark.parametrize(
    "bad_path",
    [
        "/boot/efi/EFI/Microsoft/Boot/bootmgfw.efi",
        "/boot/efi/efi/microsoft/boot/BCD",
        "/boot/efi/EFI/Boot/bootx64.efi",
        "/boot/efi/EFI/OEM/loader.efi",
        "/boot/efi/EFI/Recovery/boot.efi",
        "/boot/efi/EFI/Libertix/grubx64.efi",
    ],
)
def test_protected_efi_paths_always_denied(bad_path: str) -> None:
    with pytest.raises(WriteSetError, match="WINDOWS_OEM_FALLBACK_OR_FOREIGN_EFI"):
        check_esp_write_proposal(
            transaction_id=TX,
            esp_partuuid=ESP_PARTUUID,
            proposal={
                "operation": "CREATE",
                "path": bad_path,
                "scope": "WINDOWS_ESP",
                "transactionId": TX,
                "espPartuuid": ESP_PARTUUID,
            },
        )


def test_nvram_writes_denied_and_owned_esp_remains_unauthorized() -> None:
    for op in ("EFIBOOTMGR", "BOOTORDER_WRITE", "BOOTNEXT_WRITE", "GRUB_INSTALL_WITH_NVRAM"):
        with pytest.raises(WriteSetError, match="UNVERIFIED_FIRMWARE_OR_UPDATE_WRITE"):
            check_esp_write_proposal(
                transaction_id=TX,
                esp_partuuid=ESP_PARTUUID,
                proposal={
                    "operation": op,
                    "path": "/boot/efi/EFI/Gaslux-CachyOS/grubx64.efi",
                    "scope": "NVRAM",
                    "transactionId": TX,
                    "espPartuuid": ESP_PARTUUID,
                },
            )
    allowed = check_esp_write_proposal(
        transaction_id=TX,
        esp_partuuid=ESP_PARTUUID,
        proposal={
            "operation": "GRUB_EFI_INSTALL",
            "path": "/boot/efi/EFI/Gaslux-CachyOS/grubx64.efi",
            "scope": "WINDOWS_ESP",
            "transactionId": TX,
            "espPartuuid": ESP_PARTUUID,
        },
    )
    assert allowed["authorization"] is False
    assert allowed["ownershipVerified"] is False


def test_snapshot_comparison_detects_casefold_nvram_and_oob_sector() -> None:
    before = _uefi_snapshot()
    after = copy.deepcopy(before)
    after["files"]["/boot/efi/efi/gaslux-cachyos/grubx64.efi"] = {
        "sizeBytes": 64,
        "sha256": "c" * 64,
    }
    after["files"]["/boot/efi/EFI/Microsoft/Boot/BCD"] = {"sizeBytes": 28672, "sha256": "f" * 64}
    after["bootOrder"] = ["0002", "0001"]
    after["sectorSamples"]["206848"] = "f" * 64
    result = compare_esp_snapshots(before, after)
    assert result["syntheticSampledNoViolation"] is False
    assert "EFI_CASEFOLD_COLLISION:/boot/efi/efi/gaslux-cachyos/grubx64.efi" in result["violations"]
    assert "PROTECTED_EFI_WRITE:/boot/efi/EFI/Microsoft/Boot/BCD" in result["violations"]
    assert "BOOTORDER_CHANGED" in result["violations"]
    assert "WRITE_OUTSIDE_DECLARED_ESP:206848" in result["violations"]
    assert result["authorization"] is False


def test_preview_efi_cleanup_owned_files_exact_and_fail_closed(tmp_path: Path) -> None:
    efi_dir = tmp_path / "EFI" / "Gaslux-CachyOS"
    efi_dir.mkdir(parents=True)
    owner_bytes = f"{TX}\n".encode()
    grub_bytes = b"synthetic-grub-efi"
    (efi_dir / ".gaslux-owner").write_bytes(owner_bytes)
    (efi_dir / "grubx64.efi").write_bytes(grub_bytes)
    expected = {
        ".gaslux-owner": {
            "sizeBytes": len(owner_bytes),
            "sha256": hashlib.sha256(owner_bytes).hexdigest(),
        },
        "grubx64.efi": {
            "sizeBytes": len(grub_bytes),
            "sha256": hashlib.sha256(grub_bytes).hexdigest(),
        },
    }
    report = preview_efi_cleanup_owned_files(efi_dir, TX, expected)
    assert report["allExpectedChildrenEnumerated"] is True
    assert report["canDelete"] is False
    assert report["deleteActionPresent"] is False

    # Wrong transaction marker fails closed.
    with pytest.raises(WriteSetError, match="FOREIGN_TRANSACTION_MARKER"):
        preview_efi_cleanup_owned_files(efi_dir, "different-tx-20261225", expected)

    # Foreign child file fails closed.
    (efi_dir / "foreign.efi").write_bytes(b"stray")
    with pytest.raises(WriteSetError, match="FOREIGN_CHILD_OR_MISSING_OWNED_FILE"):
        preview_efi_cleanup_owned_files(efi_dir, TX, expected)


def test_uefi_uninstall_and_rollback_verification() -> None:
    baseline = _uefi_snapshot()
    after = copy.deepcopy(baseline)
    ok = verify_uefi_uninstall_and_rollback(
        baseline_snapshot=baseline,
        after_uninstall_snapshot=after,
        baseline_captured_utc="2026-12-25T08:00:00+00:00",
        post_uninstall_windows_boot_utc="2026-12-25T08:05:00+00:00",
        post_uninstall_captured_utc="2026-12-25T08:06:00+00:00",
        winre_enabled_after=True,
    )
    assert ok["rollbackContractSatisfied"] is True
    assert ok["ownedEfiRemoved"] is True
    assert ok["rollbackProven"] is False
    assert ok["releaseEligible"] is False

    # Residual owned EFI file fails closed.
    with_residual = copy.deepcopy(baseline)
    with_residual["files"]["/boot/efi/EFI/Gaslux-CachyOS/grubx64.efi"] = {
        "sizeBytes": 64,
        "sha256": "9" * 64,
    }
    with pytest.raises(WriteSetError, match="RESIDUAL_OWNED_EFI_FILES"):
        verify_uefi_uninstall_and_rollback(
            baseline_snapshot=baseline,
            after_uninstall_snapshot=with_residual,
            baseline_captured_utc="2026-12-25T08:00:00+00:00",
            post_uninstall_windows_boot_utc="2026-12-25T08:05:00+00:00",
            post_uninstall_captured_utc="2026-12-25T08:06:00+00:00",
            winre_enabled_after=True,
        )

    # Boot timestamp before baseline capture fails closed.
    with pytest.raises(WriteSetError, match="DID_NOT_REBOOT"):
        verify_uefi_uninstall_and_rollback(
            baseline_snapshot=baseline,
            after_uninstall_snapshot=after,
            baseline_captured_utc="2026-12-25T08:00:00+00:00",
            post_uninstall_windows_boot_utc="2026-12-25T07:59:00+00:00",
            post_uninstall_captured_utc="2026-12-25T08:06:00+00:00",
            winre_enabled_after=True,
        )


def test_bios_mbr_uninstall_and_rollback_verification() -> None:
    baseline = _bios_rollback(ownedLinuxPartitionRemoved=False)
    after = _bios_rollback(
        capturedUtc="2026-12-25T08:10:00+00:00",
        windowsBootUtc="2026-12-25T08:05:00+00:00",
        ownedLinuxPartitionRemoved=True,
    )
    ok = verify_bios_mbr_uninstall_and_rollback(
        baseline=baseline,
        after_uninstall=after,
        baseline_captured_utc="2026-12-25T08:00:00+00:00",
    )
    assert ok["firmwareLayout"] == "bios/mbr"
    assert ok["rollbackContractSatisfied"] is True
    assert ok["rollbackProven"] is False

    for bad in (
        {"windowsBcdSha256": "f" * 64},
        {"mbrSha256": "f" * 64},
        {"extendedChainModified": True},
        {"ownedLinuxPartitionRemoved": False},
        {"windowsBootUtc": "2026-12-25T07:59:00+00:00"},
    ):
        with pytest.raises(WriteSetError):
            verify_bios_mbr_uninstall_and_rollback(
                baseline=baseline,
                after_uninstall=dict(after, **bad),
                baseline_captured_utc="2026-12-25T08:00:00+00:00",
            )


def test_grub_identity_readiness_honestly_reports_unpinned() -> None:
    status = grub_identity_readiness()
    assert status["status"] == "GRUB_VERSION_AND_SIGNED_BINARIES_UNPINNED"
    assert status["grubPackageVersion"] is None
    assert status["grubPackageSha256"] is None
    assert status["canRunGrubInstall"] is False
    assert status["authorization"] is False


@pytest.mark.parametrize(
    "bad_path",
    [
        "/boot/efi/EFI\\Microsoft/Boot/BCD",
        "/boot/grub\\grub.cfg",
    ],
)
def test_backslash_in_posix_path_rejected(bad_path: str) -> None:
    with pytest.raises(WriteSetError, match="INVALID_TARGET_PATH"):
        check_esp_write_proposal(
            transaction_id=TX,
            esp_partuuid=ESP_PARTUUID,
            proposal={
                "operation": "CREATE",
                "path": bad_path,
                "scope": "WINDOWS_ESP",
                "transactionId": TX,
                "espPartuuid": ESP_PARTUUID,
            },
        )
