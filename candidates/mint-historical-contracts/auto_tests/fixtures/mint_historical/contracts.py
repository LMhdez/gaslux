"""Offline synthetic contracts derived from historical Mint A/B lab work.

Inputs are caller-supplied, not measurements or authenticated evidence. The
offset contract invokes caller-provided readers and does not verify their source.
"""
from __future__ import annotations

import hashlib
import re

GIB = 1024**3
VIRTUAL_BYTES = 128 * GIB
SECTOR = 512
CHUNK_BYTES = 1024 * 1024
MAX_CHANGED_WINDOWS = 4096
F03_SOURCES = {
    "before_windows_a": ("arm_a_preboot", "arm_b_preboot"),
    "after_windows_a": ("arm_a_after_windows",),
    "after_mint_b": ("arm_b_after_mint",),
    "after_windows_b": ("arm_b_after_windows",),
}


class ContractError(ValueError):
    """Synthetic input cannot satisfy the historical contract."""


def canonical_inventory_path(path):
    """The #276/#278 per-file path rule, without claiming source authenticity."""
    return (
        isinstance(path, str)
        and 1 < len(path) <= 4096
        and path.startswith("/")
        and not path.startswith("//")
        and not path.endswith("/")
        and "\0" not in path
        and "\\" not in path
        and all(component not in ("", ".", "..") for component in path[1:].split("/"))
    )


def inventory_only(*, phase, sources):
    """Classify supplied inventories; no predecessor or guest boundary is verified."""
    if phase not in F03_SOURCES or not isinstance(sources, dict):
        raise ContractError("invalid inventory phase or sources")
    if set(sources) != set(F03_SOURCES[phase]):
        raise ContractError("ambiguous inventory sources")
    status = {}
    for label in F03_SOURCES[phase]:
        manifest = sources[label]
        inventories = manifest.get("fileInventories") if isinstance(manifest, dict) else None
        for resource in ("esp", "recovery"):
            item = inventories.get(resource) if isinstance(inventories, dict) else None
            files = item.get("fileSha256") if isinstance(item, dict) else None
            if not isinstance(item, dict) or item.get("available") is not True:
                state = "unavailable"
            elif (
                not isinstance(files, dict)
                or not files
                or len(files) > 120000
                or not all(
                    canonical_inventory_path(name)
                    and isinstance(digest, str)
                    and re.fullmatch(r"[a-f0-9]{64}", digest)
                    for name, digest in files.items()
                )
            ):
                state = "incomplete"
            else:
                state = "complete"
            status[label + ":" + resource] = state
    return {
        "inventoryStatus": status,
        "inventoryComplete": all(state == "complete" for state in status.values()),
        "predecessorsAuthenticated": False,
        "nextGuestBootAuthorizedByThisGate": False,
        "productionInstallAuthorized": False,
        "releaseEligible": False,
    }


def capacity_only(*, phase, full_allocated_bytes, available_bytes, quota_remaining_bytes=None):
    """Calculate the #271/#350 budget; never certify input provenance or admission."""
    if (
        phase not in ("early", "late")
        or type(full_allocated_bytes) is not int
        or full_allocated_bytes < VIRTUAL_BYTES
        or type(available_bytes) is not int
        or available_bytes < 0
        or (quota_remaining_bytes is not None
            and (type(quota_remaining_bytes) is not int or quota_remaining_bytes < 0))
    ):
        raise ContractError("invalid synthetic capacity inputs")
    images, reserve = (6, 40 * GIB) if phase == "early" else (4, 8 * GIB)
    required = images * full_allocated_bytes + reserve
    effective = (available_bytes if quota_remaining_bytes is None
                 else min(available_bytes, quota_remaining_bytes))
    return {
        "result": "CAPACITY_ONLY" if effective >= required else "BLOCKED_CAPACITY",
        "minimumFreeBytesRequired": required,
        "effectiveAvailableBytes": effective,
        "capacityShortfallBytes": max(0, required - effective),
        "quotaStatus": "not-observable" if quota_remaining_bytes is None else "caller-supplied",
        "compressionAssumedForCapacity": False,
        "inputProvenanceVerified": False,
        "checkpointReadyForReview": False,
        "windowsGuestBootsAuthorized": False,
        "productionInstallAuthorized": False,
        "releaseEligible": False,
    }


def analyze_partition_windows(
    read_before,
    read_after,
    *,
    partition_bytes: int,
    disk_start_byte: int,
    expected_before_sha256: str,
    expected_after_sha256: str,
    chunk_bytes: int = CHUNK_BYTES,
    max_changed_windows: int = MAX_CHANGED_WINDOWS,
) -> dict:
    """Compare caller-supplied streams as in #330; no source identity is proven."""
    def require(ok, message):
        if not ok:
            raise ContractError(message)

    require(
        type(partition_bytes) is int
        and partition_bytes > 0
        and partition_bytes % SECTOR == 0
        and type(disk_start_byte) is int
        and disk_start_byte >= 0
        and disk_start_byte % SECTOR == 0
        and chunk_bytes == CHUNK_BYTES
        and max_changed_windows == MAX_CHANGED_WINDOWS
        and all(
            isinstance(x, str) and re.fullmatch(r"[a-f0-9]{64}", x)
            for x in (expected_before_sha256, expected_after_sha256)
        ),
        "BLOCKED_EVIDENCE: invalid fixed-size read-only offset profile",
    )
    before_sha, after_sha = hashlib.sha256(), hashlib.sha256()
    differing = []
    changed_count = 0
    scanned = 0
    for pos in range(0, partition_bytes, chunk_bytes):
        count = min(chunk_bytes, partition_bytes - pos)
        a, b = read_before(count, pos), read_after(count, pos)
        require(
            isinstance(a, bytes) and isinstance(b, bytes) and len(a) == count and len(b) == count,
            "BLOCKED_EVIDENCE: partial or invalid libguestfs read",
        )
        before_sha.update(a)
        after_sha.update(b)
        scanned += count
        if a != b:
            changed_count += 1
            if len(differing) < max_changed_windows:
                differing.append(
                    {
                        "partitionRelativeByteOffset": pos,
                        "diskAbsoluteByteOffset": disk_start_byte + pos,
                        "lengthBytes": count,
                        "beforeSha256": hashlib.sha256(a).hexdigest(),
                        "afterSha256": hashlib.sha256(b).hexdigest(),
                    }
                )
    before_digest, after_digest = before_sha.hexdigest(), after_sha.hexdigest()
    require(
        scanned == partition_bytes
        and before_digest == expected_before_sha256
        and after_digest == expected_after_sha256,
        "BLOCKED_EVIDENCE: protected partition digest or read length mismatch",
    )
    return {
        "partitionBytesReadEachArm": scanned,
        "fullPartitionSha256Before": before_digest,
        "fullPartitionSha256After": after_digest,
        "changedWindowCount": changed_count,
        "windowByteGranularity": chunk_bytes,
        "listedChangedWindows": differing,
        "offsetMapComplete": changed_count <= max_changed_windows,
        "byteExactOffsetsProven": False,
        "fileAttributionProven": False,
        "writerAttributionProven": False,
    }
