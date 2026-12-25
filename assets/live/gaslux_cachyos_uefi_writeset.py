"""CachyOS bootloader write-set guards, ESP cleanup preview & rollback contracts.

Consolidates offline deny-only forensic and safety models from draft PRs #349
(UEFI GRUB/ESP write-set allowlist & protected EFI paths), #358 (exact GRUB
identity readiness, sampled snapshot diff, no-follow exact-child cleanup
preview), and #314 (Linux O_PATH FD refusal). Adds explicit uninstall and
rollback/recovery verification contracts for both ``uefi/gpt`` and ``bios/mbr``.

Read-only: never runs GRUB/efibootmgr/QEMU, never modifies partitions, ESP,
MBR, BCD, WinRE, or NVRAM, and never grants write/release authorization.
"""

from __future__ import annotations

import errno
import fcntl
import hashlib
import os
import re
import stat
import uuid
from datetime import datetime
from pathlib import Path, PurePosixPath
from typing import Any

_HEX64 = re.compile(r"[0-9a-f]{64}\Z")
_TX = re.compile(r"[A-Za-z0-9_-]{12,100}\Z")
_VFAT = re.compile(r"[0-9A-F]{4}-[0-9A-F]{4}\Z")
_MBR_SIG = re.compile(r"0x[0-9a-f]{8}\Z")
_BOOTNUM = re.compile(r"[0-9A-F]{4}\Z")
_FILE_PATH = re.compile(r"/(?:[A-Za-z0-9_.+-]+/)*[A-Za-z0-9_.+-]+\Z")
_CHILD_NAME = re.compile(r"[A-Za-z0-9_.-]{1,80}\Z")

ESP_PREFIX = "/boot/efi/"
EFI_OWNED = "/boot/efi/EFI/Gaslux-CachyOS/"
PROTECTED_EFI_PREFIXES = (
    "/boot/efi/efi/microsoft/",
    "/boot/efi/efi/boot/",
    "/boot/efi/efi/oem/",
    "/boot/efi/efi/recovery/",
    "/boot/efi/efi/libertix/",
)
LINUX_ROOT_EXACT = frozenset(
    {
        "/etc/fstab",
        "/etc/grub.d/45_gaslux_windows",
        "/etc/default/grub.d/99-gaslux.cfg",
        "/boot/vmlinuz-linux-cachyos",
        "/boot/vmlinuz-linux-cachyos-lts",
        "/boot/initramfs-linux-cachyos.img",
        "/boot/initramfs-linux-cachyos-lts.img",
        "/boot/grub/grub.cfg",
        "/boot/grub/grub.cfg.gaslux-candidate",
    }
)
FORBIDDEN_NVRAM_OPS = frozenset(
    {
        "EFIBOOTMGR",
        "BOOTORDER_WRITE",
        "BOOTNEXT_WRITE",
        "UNEXPECTED_GRUB_UPDATE",
        "GRUB_INSTALL_WITH_NVRAM",
    }
)
OWNED_ESP_OPERATIONS = frozenset(
    {
        ("CREATE_DIRECTORY", "/boot/efi/EFI/Gaslux-CachyOS", "WINDOWS_ESP"),
        ("CREATE", "/boot/efi/EFI/Gaslux-CachyOS/.gaslux-owner", "WINDOWS_ESP"),
        ("GRUB_EFI_INSTALL", "/boot/efi/EFI/Gaslux-CachyOS/grubx64.efi", "WINDOWS_ESP"),
        ("REMOVE_CREATED_TREE", "/boot/efi/EFI/Gaslux-CachyOS/**", "WINDOWS_ESP"),
    }
)
_SNAP_KEYS = frozenset(
    {
        "sampleId",
        "transactionId",
        "diskGuid",
        "espPartuuid",
        "diskBytes",
        "sectorBytes",
        "espOffsetBytes",
        "espLengthBytes",
        "gptPrimarySha256",
        "gptBackupSha256",
        "pmbrSha256",
        "ovmfVarsSha256",
        "bootOrder",
        "bootNext",
        "files",
        "sectorSamples",
    }
)
_BIOS_ROLLBACK_KEYS = frozenset(
    {
        "transactionId",
        "mbrDiskSignature",
        "sectorBytes",
        "diskBytes",
        "mbrSha256",
        "pbrSha256",
        "partitionTableSha256",
        "activePartitionNumber",
        "extendedChainModified",
        "windowsBootmgrSha256",
        "windowsBcdSha256",
        "windowsWinreSha256",
        "ownedLinuxPartitionRemoved",
        "capturedUtc",
        "windowsBootUtc",
    }
)


class WriteSetError(ValueError):
    """Fail-closed rejection of unsafe write proposals or rollback mismatches."""


def _require(ok: bool, reason: str) -> None:
    if not ok:
        raise WriteSetError(reason)


def _is_sha256(value: object) -> bool:
    return type(value) is str and _HEX64.fullmatch(value) is not None


def _validate_uuid(value: object) -> str:
    _require(type(value) is str, "ESP_UUID_OR_GUID_INVALID")
    assert isinstance(value, str)
    try:
        parsed = uuid.UUID(value)
    except (ValueError, AttributeError) as exc:
        raise WriteSetError("ESP_UUID_OR_GUID_INVALID") from exc
    _require(str(parsed) == value and parsed.int != 0, "ESP_UUID_OR_GUID_INVALID")
    return value


def _validate_posix_path(path: object) -> bool:
    if type(path) is not str or not path.startswith("/") or "\x00" in path or "\\" in path:
        return False
    parts = path.split("/")
    if "." in parts or ".." in parts or "" in parts[1:]:
        return False
    return bool(PurePosixPath(path).is_absolute())


def _is_protected_efi_path(path: str) -> bool:
    lower = path.lower()
    return any(lower.startswith(prefix) for prefix in PROTECTED_EFI_PREFIXES)


def _reject_opath_fd(fd: int) -> None:
    flags = fcntl.fcntl(fd, fcntl.F_GETFL)
    o_path = getattr(os, "O_PATH", 0)
    _require(not (o_path and (flags & o_path)), "O_PATH_FD_REFUSED")
    _require((flags & os.O_ACCMODE) in {os.O_RDONLY, os.O_RDWR}, "NON_READABLE_FD_REFUSED")


def check_esp_write_proposal(
    *,
    transaction_id: str,
    esp_partuuid: str,
    proposal: object,
) -> dict[str, object]:
    """Validate a single UEFI write proposal against protected paths and NVRAM rules.

    Never grants write authorization; returns classification with ``authorization=False``.
    """
    _require(
        type(transaction_id) is str and _TX.fullmatch(transaction_id) is not None,
        "TRANSACTION_INVALID",
    )
    _validate_uuid(esp_partuuid)
    _require(
        type(proposal) is dict
        and set(proposal) == {"operation", "path", "scope", "transactionId", "espPartuuid"},
        "UNEXPECTED_WRITESET_PROPOSAL",
    )
    assert isinstance(proposal, dict)
    path = proposal["path"]
    _require(_validate_posix_path(path), "INVALID_TARGET_PATH")
    assert isinstance(path, str)
    _require(proposal["transactionId"] == transaction_id, "FOREIGN_TRANSACTION")
    _require(proposal["espPartuuid"] == esp_partuuid, "FOREIGN_ESP")
    _require(not _is_protected_efi_path(path), "WINDOWS_OEM_FALLBACK_OR_FOREIGN_EFI")
    _require(
        proposal["scope"] != "NVRAM" and proposal["operation"] not in FORBIDDEN_NVRAM_OPS,
        "UNVERIFIED_FIRMWARE_OR_UPDATE_WRITE",
    )
    key = (proposal["operation"], path, proposal["scope"])
    if proposal["scope"] == "WINDOWS_ESP":
        _require(key in OWNED_ESP_OPERATIONS, "OPERATION_NOT_IN_OWNED_ESP_ALLOWLIST")
    elif proposal["scope"] == "LINUX_ROOT":
        _require(
            path in LINUX_ROOT_EXACT or path.startswith("/boot/grub/"),
            "UNEXPECTED_LINUX_ROOT_WRITE",
        )
    else:
        raise WriteSetError("UNKNOWN_WRITE_SCOPE")
    return {
        "operation": proposal["operation"],
        "path": path,
        "scope": proposal["scope"],
        "classified": "DECLARED_BOUNDED_DENY_ONLY",
        "authorization": False,
        "ownershipVerified": False,
    }


def _validate_file_map(value: object) -> dict[str, dict[str, Any]]:
    _require(type(value) is dict and len(value) <= 256, "INVALID_FILE_INVENTORY")
    assert isinstance(value, dict)
    for path, info in value.items():
        _require(
            type(path) is str
            and _FILE_PATH.fullmatch(path) is not None
            and "//" not in path
            and not any(part in {".", ".."} for part in path.split("/"))
            and type(info) is dict
            and set(info) == {"sizeBytes", "sha256"}
            and type(info["sizeBytes"]) is int
            and 0 <= info["sizeBytes"] <= 16 * 1024 * 1024
            and _is_sha256(info["sha256"]),
            "INVALID_FILE_INVENTORY",
        )
    return value


def _validate_sector_samples(value: object, disk_bytes: int) -> dict[str, str]:
    _require(type(value) is dict and len(value) <= 1024, "INVALID_SECTOR_SAMPLES")
    assert isinstance(value, dict)
    for sector, digest in value.items():
        _require(
            type(sector) is str
            and sector.isascii()
            and sector.isdecimal()
            and str(int(sector)) == sector
            and int(sector) < disk_bytes // 512
            and _is_sha256(digest),
            "INVALID_SECTOR_SAMPLES",
        )
    return value


def _validate_snapshot(value: object) -> dict[str, Any]:
    _require(type(value) is dict and set(value) == _SNAP_KEYS, "SNAPSHOT_SCHEMA_INVALID")
    assert isinstance(value, dict)
    for key in ("sampleId", "transactionId"):
        _require(
            type(value[key]) is str and _TX.fullmatch(value[key]) is not None,
            "SAMPLE_OR_TRANSACTION_INVALID",
        )
    _validate_uuid(value["diskGuid"])
    _validate_uuid(value["espPartuuid"])
    for key in ("diskBytes", "sectorBytes", "espOffsetBytes", "espLengthBytes"):
        _require(type(value[key]) is int and value[key] > 0, "SNAPSHOT_GEOMETRY_INVALID")
    _require(
        value["sectorBytes"] == 512
        and value["diskBytes"] % 512 == 0
        and value["espOffsetBytes"] % 512 == 0
        and value["espLengthBytes"] % 512 == 0
        and value["espOffsetBytes"] >= 34 * 512
        and value["espOffsetBytes"] + value["espLengthBytes"] <= value["diskBytes"] - 33 * 512,
        "SNAPSHOT_GEOMETRY_INVALID",
    )
    for key in ("gptPrimarySha256", "gptBackupSha256", "pmbrSha256", "ovmfVarsSha256"):
        _require(_is_sha256(value[key]), "SNAPSHOT_DIGEST_INVALID")
    boot_order = value["bootOrder"]
    _require(
        type(boot_order) is list
        and len(boot_order) <= 128
        and all(type(s) is str and _BOOTNUM.fullmatch(s) is not None for s in boot_order)
        and len(set(boot_order)) == len(boot_order)
        and (
            value["bootNext"] is None
            or (
                type(value["bootNext"]) is str and _BOOTNUM.fullmatch(value["bootNext"]) is not None
            )
        ),
        "FIRMWARE_INVENTORY_INVALID",
    )
    _validate_file_map(value["files"])
    _validate_sector_samples(value["sectorSamples"], value["diskBytes"])
    return value


def compare_esp_snapshots(before: dict[str, Any], after: dict[str, Any]) -> dict[str, Any]:
    """Compare before/after UEFI/ESP inventories (offline deny-only, PR #358)."""
    snap_a = _validate_snapshot(before)
    snap_b = _validate_snapshot(after)
    identity_keys = (
        "sampleId",
        "transactionId",
        "diskGuid",
        "espPartuuid",
        "diskBytes",
        "sectorBytes",
        "espOffsetBytes",
        "espLengthBytes",
    )
    _require(
        all(snap_a[k] == snap_b[k] for k in identity_keys),
        "FOREIGN_CHECKPOINT_OR_DISK_ESP_IDENTITY",
    )
    _require(
        set(snap_a["sectorSamples"]) == set(snap_b["sectorSamples"]),
        "SECTOR_SAMPLE_COVERAGE_CHANGED",
    )
    changes: list[dict[str, object]] = []
    violations: list[str] = []
    for path in sorted(set(snap_a["files"]) | set(snap_b["files"])):
        old = snap_a["files"].get(path)
        new = snap_b["files"].get(path)
        if old == new:
            continue
        if path.startswith(EFI_OWNED):
            boundary = "GASLUX_ESP_DECLARED_NOT_AUTHENTICATED"
        elif path.lower().startswith(EFI_OWNED.lower()):
            boundary = "EFI_CASEFOLD_COLLISION"
            violations.append(f"EFI_CASEFOLD_COLLISION:{path}")
        elif path.startswith(ESP_PREFIX):
            boundary = "FOREIGN_OR_PROTECTED_ESP_WRITE"
            violations.append(f"FOREIGN_OR_PROTECTED_ESP_WRITE:{path}")
        elif path in LINUX_ROOT_EXACT or path.startswith("/boot/grub/"):
            boundary = "LINUX_ROOT_DECLARED_NOT_AUTHENTICATED"
        else:
            boundary = "UNEXPECTED_ROOT_WRITE"
            violations.append(f"UNEXPECTED_ROOT_WRITE:{path}")
        if _is_protected_efi_path(path):
            violations.append(f"PROTECTED_EFI_WRITE:{path}")
        kind = "CREATE" if old is None else ("DELETE" if new is None else "MODIFY")
        changes.append({"path": path, "kind": kind, "boundary": boundary, "authorization": False})

    changed_lbas: list[int] = []
    esp_first = snap_a["espOffsetBytes"] // 512
    esp_end = (snap_a["espOffsetBytes"] + snap_a["espLengthBytes"]) // 512
    for sec in sorted(snap_a["sectorSamples"], key=int):
        if snap_a["sectorSamples"][sec] != snap_b["sectorSamples"][sec]:
            lba = int(sec)
            changed_lbas.append(lba)
            if not esp_first <= lba < esp_end:
                violations.append(f"WRITE_OUTSIDE_DECLARED_ESP:{sec}")
    for key in ("gptPrimarySha256", "gptBackupSha256", "pmbrSha256"):
        if snap_a[key] != snap_b[key]:
            violations.append(f"GPT_OR_PMBR_CHANGED:{key}")
    if snap_a["bootOrder"] != snap_b["bootOrder"]:
        violations.append("BOOTORDER_CHANGED")
    if snap_a["bootNext"] != snap_b["bootNext"]:
        violations.append("BOOTNEXT_CHANGED")
    if snap_a["ovmfVarsSha256"] != snap_b["ovmfVarsSha256"]:
        violations.append("OVMF_VARS_CHANGED")

    unique_violations = sorted(set(violations))
    return {
        "status": "SYNTHETIC_SAMPLED_EFFECTS_DENY_ONLY",
        "sampleId": snap_a["sampleId"],
        "transactionId": snap_a["transactionId"],
        "changedFiles": changes,
        "sampledChangedLbas": changed_lbas,
        "violations": unique_violations,
        "syntheticSampledNoViolation": len(unique_violations) == 0,
        "sectorCoverageComplete": False,
        "actualGrubInstallExecuted": False,
        "nvramPreservationIndependentlyProven": False,
        "authorization": False,
        "productionStorageWritesAuthorized": False,
        "releaseEligible": False,
    }


def preview_efi_cleanup_owned_files(
    directory: Path,
    transaction_id: str,
    expected: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    """Read-only, no-follow exact-child inventory for ``EFI/Gaslux-CachyOS``."""
    _require(
        isinstance(directory, Path)
        and directory.is_absolute()
        and directory.name == "Gaslux-CachyOS"
        and directory.parent.name == "EFI"
        and directory.resolve() == directory,
        "NOT_THE_DECLARED_GASLUX_ESP_DIRECTORY",
    )
    _require(
        type(transaction_id) is str and _TX.fullmatch(transaction_id) is not None,
        "TRANSACTION_INVALID",
    )
    _require(
        type(expected) is dict
        and 1 <= len(expected) <= 32
        and ".gaslux-owner" in expected
        and all(
            type(k) is str
            and _CHILD_NAME.fullmatch(k) is not None
            and k not in {".", ".."}
            and type(v) is dict
            and set(v) == {"sizeBytes", "sha256"}
            and type(v["sizeBytes"]) is int
            and 0 <= v["sizeBytes"] <= 16 * 1024 * 1024
            and _is_sha256(v["sha256"])
            for k, v in expected.items()
        ),
        "OWNERSHIP_MANIFEST_INVALID",
    )
    try:
        dir_st = directory.lstat()
        _require(
            stat.S_ISDIR(dir_st.st_mode) and dir_st.st_uid == os.getuid(),
            "EFI_DIRECTORY_NOT_OWNED",
        )
        dir_fd = os.open(
            directory,
            os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0),
        )
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise WriteSetError("EFI_DIRECTORY_SYMLINK_REFUSED") from exc
        raise WriteSetError("EFI_DIRECTORY_NOT_ACCESSIBLE") from exc

    try:
        _reject_opath_fd(dir_fd)
        opened_st = os.fstat(dir_fd)
        _require(
            (dir_st.st_dev, dir_st.st_ino) == (opened_st.st_dev, opened_st.st_ino),
            "EFI_DIRECTORY_RACED",
        )
        names = os.listdir(dir_fd)
        _require(
            len(names) == len(set(names)) and set(names) == set(expected),
            "FOREIGN_CHILD_OR_MISSING_OWNED_FILE",
        )
        entries: dict[str, dict[str, object]] = {}
        for name in sorted(names):
            fd = os.open(
                name,
                os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0),
                dir_fd=dir_fd,
            )
            try:
                _reject_opath_fd(fd)
                old = os.fstat(fd)
                _require(
                    stat.S_ISREG(old.st_mode)
                    and old.st_nlink == 1
                    and old.st_uid == os.getuid()
                    and old.st_size == expected[name]["sizeBytes"],
                    "FOREIGN_CHILD_TYPE_OWNER_OR_LENGTH",
                )
                digest = hashlib.sha256()
                remaining = old.st_size
                owner_text = bytearray() if name == ".gaslux-owner" else None
                while remaining > 0:
                    data = os.read(fd, min(remaining, 65536))
                    _require(bool(data), "OWNED_FILE_SHORT_READ")
                    digest.update(data)
                    if owner_text is not None:
                        _require(len(owner_text) + len(data) <= 128, "INVALID_OWNER_MARKER")
                        owner_text.extend(data)
                    remaining -= len(data)
                current = os.fstat(fd)
                _require(
                    (old.st_dev, old.st_ino, old.st_size, old.st_mtime_ns, old.st_ctime_ns)
                    == (
                        current.st_dev,
                        current.st_ino,
                        current.st_size,
                        current.st_mtime_ns,
                        current.st_ctime_ns,
                    ),
                    "OWNED_FILE_RACED",
                )
                _require(
                    digest.hexdigest() == expected[name]["sha256"],
                    "OWNED_FILE_CONTENT_DIVERGED",
                )
                if owner_text is not None:
                    _require(
                        bytes(owner_text) == f"{transaction_id}\n".encode(),
                        "FOREIGN_TRANSACTION_MARKER",
                    )
                entries[name] = {
                    "sizeBytes": old.st_size,
                    "sha256": digest.hexdigest(),
                    "ownershipProof": "LOCAL_STAGED_METADATA_ONLY",
                    "authorization": False,
                }
            finally:
                os.close(fd)
        end = os.fstat(dir_fd)
        _require(
            (dir_st.st_dev, dir_st.st_ino, dir_st.st_mtime_ns)
            == (end.st_dev, end.st_ino, end.st_mtime_ns)
            and set(os.listdir(dir_fd)) == set(expected),
            "EFI_DIRECTORY_CHANGED_DURING_INVENTORY",
        )
    except OSError as exc:
        raise WriteSetError("EFI_CHILD_READ_REFUSED") from exc
    finally:
        os.close(dir_fd)

    return {
        "status": "OWNED_FILE_INVENTORY_MATCHES_DENY_ONLY",
        "entries": entries,
        "allExpectedChildrenEnumerated": True,
        "canDelete": False,
        "deleteActionPresent": False,
        "authorization": False,
    }


def _parse_utc(raw: object, label: str) -> datetime:
    _require(type(raw) is str and bool(raw), f"INVALID_{label}")
    assert isinstance(raw, str)
    normalized = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise WriteSetError(f"INVALID_{label}") from exc
    _require(parsed.tzinfo is not None, f"NAIVE_{label}")
    return parsed


def verify_uefi_uninstall_and_rollback(
    *,
    baseline_snapshot: dict[str, Any],
    after_uninstall_snapshot: dict[str, Any],
    baseline_captured_utc: str,
    post_uninstall_windows_boot_utc: str,
    post_uninstall_captured_utc: str,
    winre_enabled_after: bool,
) -> dict[str, Any]:
    """Verify UEFI/GPT uninstall/rollback restored exact Windows baseline state.

    Fails closed on any residual ``EFI/Gaslux-CachyOS`` file, any modified
    protected EFI/GPT/PMBR/OVMF_VARS/BootOrder/BootNext state, disabled WinRE,
    or missing post-uninstall Windows reboot strictly after baseline capture.
    """
    comparison = compare_esp_snapshots(baseline_snapshot, after_uninstall_snapshot)
    _require(
        not comparison["violations"],
        f"ROLLBACK_INTEGRITY_VIOLATION:{','.join(comparison['violations'])}",
    )
    residual_owned = [
        p for p in after_uninstall_snapshot["files"] if p.lower().startswith(EFI_OWNED.lower())
    ]
    _require(not residual_owned, f"RESIDUAL_OWNED_EFI_FILES:{','.join(sorted(residual_owned))}")
    _require(
        not comparison["changedFiles"],
        "FILES_DIFFER_FROM_PREINSTALL_BASELINE_AFTER_UNINSTALL",
    )
    _require(
        not comparison["sampledChangedLbas"],
        "SAMPLED_SECTORS_DIFFER_FROM_PREINSTALL_BASELINE",
    )
    _require(winre_enabled_after is True, "WINRE_DISABLED_AFTER_UNINSTALL")
    base_cap = _parse_utc(baseline_captured_utc, "BASELINE_CAPTURE_TIME")
    post_boot = _parse_utc(post_uninstall_windows_boot_utc, "POST_UNINSTALL_BOOT_TIME")
    post_cap = _parse_utc(post_uninstall_captured_utc, "POST_UNINSTALL_CAPTURE_TIME")
    _require(post_cap > base_cap, "POST_UNINSTALL_NOT_CAPTURED_AFTER_BASELINE")
    _require(post_boot > base_cap, "WINDOWS_DID_NOT_REBOOT_AFTER_BASELINE")
    _require(post_boot <= post_cap, "WINDOWS_BOOT_TIMESTAMP_AFTER_CAPTURE")
    return {
        "firmwareLayout": "uefi/gpt",
        "transactionId": baseline_snapshot["transactionId"],
        "ownedEfiRemoved": True,
        "windowsBaselineByteMatched": True,
        "nvramAndOvmfVarsMatched": True,
        "laterWindowsBootObserved": True,
        "rollbackContractSatisfied": True,
        "rollbackProven": False,
        "productionStorageWritesAuthorized": False,
        "releaseEligible": False,
    }


def verify_bios_mbr_uninstall_and_rollback(
    *,
    baseline: dict[str, Any],
    after_uninstall: dict[str, Any],
    baseline_captured_utc: str,
) -> dict[str, Any]:
    """Verify BIOS/MBR uninstall/rollback preserved MBR/PBR/BCD/WinRE/active flag."""
    for label, record in (("baseline", baseline), ("after", after_uninstall)):
        _require(
            type(record) is dict and set(record) == _BIOS_ROLLBACK_KEYS,
            f"INVALID_BIOS_ROLLBACK_SCHEMA:{label}",
        )
        _require(
            type(record["transactionId"]) is str
            and _TX.fullmatch(record["transactionId"]) is not None,
            f"INVALID_TRANSACTION:{label}",
        )
        _require(
            type(record["mbrDiskSignature"]) is str
            and _MBR_SIG.fullmatch(record["mbrDiskSignature"]) is not None,
            f"INVALID_MBR_SIGNATURE:{label}",
        )
        _require(
            type(record["sectorBytes"]) is int
            and record["sectorBytes"] == 512
            and type(record["diskBytes"]) is int
            and record["diskBytes"] > 0
            and record["diskBytes"] % 512 == 0,
            f"INVALID_BIOS_GEOMETRY:{label}",
        )
        for digest_key in (
            "mbrSha256",
            "pbrSha256",
            "partitionTableSha256",
            "windowsBootmgrSha256",
            "windowsBcdSha256",
            "windowsWinreSha256",
        ):
            _require(_is_sha256(record[digest_key]), f"INVALID_DIGEST:{label}:{digest_key}")
        _require(
            type(record["activePartitionNumber"]) is int
            and 1 <= record["activePartitionNumber"] <= 4,
            f"INVALID_ACTIVE_PARTITION:{label}",
        )
        _require(
            record["extendedChainModified"] is False,
            f"UNOWNED_EXTENDED_EBR_MODIFIED:{label}",
        )

    for key in (
        "transactionId",
        "mbrDiskSignature",
        "sectorBytes",
        "diskBytes",
        "mbrSha256",
        "pbrSha256",
        "partitionTableSha256",
        "activePartitionNumber",
        "windowsBootmgrSha256",
        "windowsBcdSha256",
        "windowsWinreSha256",
    ):
        _require(baseline[key] == after_uninstall[key], f"BIOS_ROLLBACK_MISMATCH:{key}")

    _require(
        after_uninstall["ownedLinuxPartitionRemoved"] is True,
        "OWNED_LINUX_PARTITION_STILL_PRESENT",
    )
    base_cap = _parse_utc(baseline_captured_utc, "BASELINE_CAPTURE_TIME")
    post_boot = _parse_utc(after_uninstall["windowsBootUtc"], "POST_UNINSTALL_BOOT_TIME")
    post_cap = _parse_utc(after_uninstall["capturedUtc"], "POST_UNINSTALL_CAPTURE_TIME")
    _require(post_cap > base_cap, "POST_UNINSTALL_NOT_CAPTURED_AFTER_BASELINE")
    _require(post_boot > base_cap, "WINDOWS_DID_NOT_REBOOT_AFTER_BASELINE")
    _require(post_boot <= post_cap, "WINDOWS_BOOT_TIMESTAMP_AFTER_CAPTURE")
    return {
        "firmwareLayout": "bios/mbr",
        "transactionId": baseline["transactionId"],
        "ownedLinuxPartitionRemoved": True,
        "mbrPbrBcdWinreMatched": True,
        "extendedChainUnchanged": True,
        "laterWindowsBootObserved": True,
        "rollbackContractSatisfied": True,
        "rollbackProven": False,
        "productionStorageWritesAuthorized": False,
        "releaseEligible": False,
    }


def grub_identity_readiness() -> dict[str, object]:
    """Report honestly that unversioned ``grub`` package identity is still unpinned."""
    return {
        "status": "GRUB_VERSION_AND_SIGNED_BINARIES_UNPINNED",
        "packageDependency": "grub (unversioned pacstrap package)",
        "grubPackageVersion": None,
        "grubPackageSha256": None,
        "grubExecutableSha256": None,
        "grubModulesSha256": None,
        "archPackageSignatureVerified": False,
        "canRunGrubInstall": False,
        "authorization": False,
    }
