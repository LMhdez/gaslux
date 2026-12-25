"""Verify a signed per-transaction CachyOS Archiso handoff (read-only).

Consolidates the fail-closed Ed25519 handoff contract from draft PR #205 with
explicit, mutually distinct ``uefi/gpt`` and ``bios/mbr`` binding paths.

This is an experimental LAB validator. It never writes storage, never invokes
pacstrap or bootloaders, does not authenticate the Windows firmware/BCD chain
on its own, and never authorizes production installation.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

from gaslux_contract_utils import FAT_UUID_RE as _FAT_UUID
from gaslux_contract_utils import SHA256_RE as _SHA256
from gaslux_contract_utils import UUID_RE as _UUID
from gaslux_contract_utils import (
    read_regular_owned_file,
    write_private_file,
)
from gaslux_contract_utils import (
    reject_opath_fd as _reject_opath_fd,
)

UEFI_KEYS = frozenset(
    {
        "schemaVersion",
        "backend",
        "distribution",
        "runId",
        "bootNonce",
        "firmware",
        "partitionStyle",
        "secureBootEnabled",
        "bootloader",
        "isoSha256",
        "isoSizeBytes",
        "isoStorageUuid",
        "isoStorageFilesystem",
        "isoRelativePath",
        "rootUuid",
        "targetDiskId",
        "windowsEspUuid",
        "windowsLoaderSha256",
    }
)
BIOS_KEYS = frozenset(
    {
        "schemaVersion",
        "backend",
        "distribution",
        "runId",
        "bootNonce",
        "firmware",
        "partitionStyle",
        "secureBootEnabled",
        "bootloader",
        "isoSha256",
        "isoSizeBytes",
        "isoStorageUuid",
        "isoStorageFilesystem",
        "isoRelativePath",
        "rootUuid",
        "targetDiskId",
        "mbrDiskSignature",
        "windowsBootmgrSha256",
        "windowsBcdSha256",
    }
)
CMDLINE_ARGS = frozenset({"gaslux.run", "gaslux.nonce", "gaslux.plan_sha256", "gaslux.key_sha256"})

_NONCE = re.compile(r"[0-9a-f]{32}\Z")
_RUN_ID = re.compile(r"[A-Za-z0-9_-]{12,100}\Z")
_NTFS_UUID = re.compile(r"[0-9A-F]{16}\Z")
_MBR_SIG = re.compile(r"0x[0-9a-f]{8}\Z")
_DISK_ID = re.compile(r"[A-Za-z0-9_:.+-]{12,128}\Z")
_ISO_REL_PATH = re.compile(r"/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*\.iso\Z")


class HandoffAuthError(ValueError):
    """Fail-closed rejection of an unauthenticated or ambiguous handoff."""


def _require(ok: bool, reason: str) -> None:
    if not ok:
        raise HandoffAuthError(reason)


def canonical_json(value: dict[str, Any]) -> bytes:
    return (
        json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":")) + "\n"
    ).encode("ascii")


def reject_opath_fd(fd: int) -> None:
    """Reject Linux O_PATH file descriptors (PR #314 finding).

    On Linux, ``F_GETFL & O_ACCMODE`` returns ``O_RDONLY`` (0) for ``O_PATH``
    descriptors, so callers must explicitly mask out ``O_PATH``.
    """
    _reject_opath_fd(fd, exc_type=HandoffAuthError)


def load_regular_bytes(path: Path, *, max_bytes: int) -> bytes:
    """Read a regular non-symlink file via O_NOFOLLOW with before/after fstat check."""
    return read_regular_owned_file(
        path,
        max_bytes=max_bytes,
        exc_type=HandoffAuthError,
        label="handoff artifact",
    )


def parse_cmdline_anchors(cmdline: str) -> dict[str, str]:
    """Extract and strictly validate ``gaslux.*`` trust anchors from kernel cmdline."""
    _require(type(cmdline) is str and len(cmdline) < 8192, "kernel cmdline invalid")
    found: dict[str, str] = {}
    for word in cmdline.split():
        key, sep, value = word.partition("=")
        if not key.startswith("gaslux."):
            continue
        _require(
            sep == "=" and key in CMDLINE_ARGS and key not in found and bool(value),
            "unexpected or repeated Gaslux boot argument",
        )
        found[key] = value
    _require(set(found) == CMDLINE_ARGS, "required authenticated boot arguments missing")
    _require(_RUN_ID.fullmatch(found["gaslux.run"]) is not None, "invalid boot transaction")
    _require(_NONCE.fullmatch(found["gaslux.nonce"]) is not None, "invalid boot nonce")
    for digest_key in ("gaslux.plan_sha256", "gaslux.key_sha256"):
        _require(_SHA256.fullmatch(found[digest_key]) is not None, "invalid boot digest")
    return found


def validate_handoff_document(doc: object) -> dict[str, Any]:
    """Validate canonical CachyOS handoff schema for UEFI/GPT or BIOS/MBR."""
    _require(type(doc) is dict, "handoff document must be a JSON object")
    assert isinstance(doc, dict)
    firmware = doc.get("firmware")
    partition_style = doc.get("partitionStyle")
    if (firmware, partition_style) == ("uefi", "gpt"):
        expected_keys = UEFI_KEYS
    elif (firmware, partition_style) == ("bios", "mbr"):
        expected_keys = BIOS_KEYS
    else:
        raise HandoffAuthError("unsupported firmware/partitionStyle combination")
    _require(set(doc) == expected_keys, "unexpected or missing handoff document fields")
    _require(
        type(doc["schemaVersion"]) is int and doc["schemaVersion"] == 1,
        "unsupported handoff schema version",
    )
    _require(
        doc["backend"] == "archiso-cachyos" and doc["distribution"] == "cachyos",
        "wrong distribution or backend identity",
    )
    _require(doc["bootloader"] == "grub", "unsupported bootloader for archiso-cachyos")
    _require(
        doc["secureBootEnabled"] is False,
        "Secure Boot must be disabled for CachyOS unsigned GRUB",
    )
    for key, pattern in (
        ("runId", _RUN_ID),
        ("bootNonce", _NONCE),
        ("isoSha256", _SHA256),
        ("rootUuid", _UUID),
        ("targetDiskId", _DISK_ID),
    ):
        _require(
            type(doc[key]) is str and pattern.fullmatch(doc[key]) is not None,
            f"invalid {key}",
        )
    storage_fs = doc["isoStorageFilesystem"]
    _require(storage_fs in {"ntfs", "ext4"}, "invalid ISO storage filesystem")
    iso_uuid = doc["isoStorageUuid"]
    if storage_fs == "ntfs":
        _require(
            type(iso_uuid) is str and _NTFS_UUID.fullmatch(iso_uuid) is not None,
            "NTFS source UUID malformed",
        )
    else:
        _require(
            type(iso_uuid) is str and _UUID.fullmatch(iso_uuid) is not None,
            "ext4 source UUID malformed",
        )
    rel_path = doc["isoRelativePath"]
    _require(
        type(rel_path) is str
        and _ISO_REL_PATH.fullmatch(rel_path) is not None
        and not any(part in {".", ".."} for part in rel_path.split("/")),
        "invalid signed ISO relative path",
    )
    iso_size = doc["isoSizeBytes"]
    _require(
        type(iso_size) is int and 500_000_000 <= iso_size <= 12_000_000_000,
        "unexpected ISO size",
    )
    _require(
        doc["isoStorageUuid"] != doc["rootUuid"],
        "source ISO and target root must not share a filesystem UUID",
    )
    if firmware == "uefi":
        _require(
            type(doc["windowsEspUuid"]) is str
            and _FAT_UUID.fullmatch(doc["windowsEspUuid"]) is not None,
            "invalid windowsEspUuid",
        )
        _require(
            type(doc["windowsLoaderSha256"]) is str
            and _SHA256.fullmatch(doc["windowsLoaderSha256"]) is not None,
            "invalid windowsLoaderSha256",
        )
    else:
        _require(
            type(doc["mbrDiskSignature"]) is str
            and _MBR_SIG.fullmatch(doc["mbrDiskSignature"]) is not None,
            "invalid mbrDiskSignature",
        )
        for key in ("windowsBootmgrSha256", "windowsBcdSha256"):
            _require(
                type(doc[key]) is str and _SHA256.fullmatch(doc[key]) is not None,
                f"invalid {key}",
            )
    return doc


def verify_signed_handoff(
    envelope: Path,
    signature: Path,
    public_key: Path,
    cmdline: str,
    *,
    expected_run_id: str,
    expected_root_uuid: str,
    expected_firmware: str,
    expected_partition_style: str,
    run: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> dict[str, object]:
    """Verify detached Ed25519 signature and bind document to cmdline & caller."""
    boot = parse_cmdline_anchors(cmdline)
    _require(
        _RUN_ID.fullmatch(expected_run_id) is not None
        and _UUID.fullmatch(expected_root_uuid) is not None,
        "invalid independent expected transaction/root",
    )
    _require(
        (expected_firmware, expected_partition_style) in {("uefi", "gpt"), ("bios", "mbr")},
        "unsupported expected firmware/partition layout",
    )
    raw = load_regular_bytes(envelope, max_bytes=16_384)
    sig = load_regular_bytes(signature, max_bytes=64)
    _require(len(sig) == 64, "detached Ed25519 signature must be exactly 64 bytes")
    key = load_regular_bytes(public_key, max_bytes=4_096)
    key_sha256 = hashlib.sha256(key).hexdigest()
    plan_sha256 = hashlib.sha256(raw).hexdigest()
    _require(
        key_sha256 == boot["gaslux.key_sha256"],
        "signer public key fingerprint differs from trusted boot arguments",
    )
    _require(
        plan_sha256 == boot["gaslux.plan_sha256"],
        "handoff bytes differ from trusted boot arguments",
    )
    try:
        doc = json.loads(raw)
    except (ValueError, UnicodeError) as error:
        raise HandoffAuthError("malformed handoff JSON") from error
    validated = validate_handoff_document(doc)
    _require(canonical_json(validated) == raw, "handoff JSON is not canonical")
    _require(
        validated["runId"] == boot["gaslux.run"] == expected_run_id,
        "installation transaction differs from boot identity",
    )
    _require(
        validated["bootNonce"] == boot["gaslux.nonce"],
        "nonce differs from boot identity",
    )
    _require(
        validated["rootUuid"] == expected_root_uuid,
        "target root UUID differs from independent transaction state",
    )
    _require(
        validated["firmware"] == expected_firmware
        and validated["partitionStyle"] == expected_partition_style,
        "handoff firmware/partition layout differs from expected host state",
    )

    try:
        with tempfile.TemporaryDirectory(prefix="gaslux-ed25519-") as tmpdir:
            tmp_root = Path(tmpdir)
            os.chmod(tmp_root, 0o700)
            staged_env = write_private_file(
                tmp_root, "envelope.json", raw, exc_type=HandoffAuthError
            )
            staged_sig = write_private_file(
                tmp_root, "envelope.sig", sig, exc_type=HandoffAuthError
            )
            staged_key = write_private_file(tmp_root, "signer.pub", key, exc_type=HandoffAuthError)
            result = run(
                [
                    "openssl",
                    "pkeyutl",
                    "-verify",
                    "-pubin",
                    "-inkey",
                    str(staged_key),
                    "-sigfile",
                    str(staged_sig),
                    "-rawin",
                    "-in",
                    str(staged_env),
                ],
                capture_output=True,
                text=True,
                check=False,
                timeout=20,
            )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise HandoffAuthError("cannot verify the handoff Ed25519 signature") from error
    _require(result.returncode == 0, "handoff signature verification failed")
    return {
        "verified": True,
        "firmwareLayout": f"{expected_firmware}/{expected_partition_style}",
        "runId": expected_run_id,
        "rootUuid": expected_root_uuid,
        "isoSha256": validated["isoSha256"],
        "signedPlanSha256": plan_sha256,
        "signerSha256": key_sha256,
        "writesStorage": False,
        "windowsRecoveryVerified": False,
        "independentBootChainVerified": False,
        "productionReady": False,
    }


def render_boot_args(
    *,
    run_id: str,
    boot_nonce: str,
    plan_sha256: str,
    signer_sha256: str,
) -> str:
    """Format canonical ``gaslux.*`` kernel arguments without touching disk/NVRAM."""
    _require(_RUN_ID.fullmatch(run_id) is not None, "invalid run_id")
    _require(_NONCE.fullmatch(boot_nonce) is not None, "invalid boot_nonce")
    _require(_SHA256.fullmatch(plan_sha256) is not None, "invalid plan_sha256")
    _require(_SHA256.fullmatch(signer_sha256) is not None, "invalid signer_sha256")
    return (
        f"gaslux.run={run_id} "
        f"gaslux.nonce={boot_nonce} "
        f"gaslux.plan_sha256={plan_sha256} "
        f"gaslux.key_sha256={signer_sha256}"
    )
