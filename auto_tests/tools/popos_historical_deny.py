"""In-memory Pop synthetic trace/map classification; never authorizes a writer."""

from __future__ import annotations

import json
import re

SECTOR_BYTES = 512
SYNTHETIC_DISK_BYTES = 32 * 1024**3
SYNTHETIC_RANGES = ((5, 3188736, 5285888), (6, 5285888, 64006144))
TRACE_EVENT = re.compile(
    r"virtio_blk_handle_write sector (0|[1-9][0-9]{0,15}) "
    r"nsectors ([1-9][0-9]{0,15})\Z"
)
MAP_KEYS = frozenset(
    {"start", "length", "depth", "data", "zero", "offset", "present", "compressed"}
)


class HistoricalEvidenceRefusal(ValueError):
    """Untrusted synthetic evidence cannot be classified safely."""


def _deny() -> dict:
    return {
        "result": "PARSED_UNTRUSTED",
        "evidenceOriginAuthenticated": False,
        "observationComplete": False,
        "prewriteIdentityBound": False,
        "distinstExecutionAuthorized": False,
        "windowsWriterAuthorized": False,
        "productionInstallationAuthorized": False,
        "sameDiskDualBootVerified": False,
        "windowsInPlaceRollbackProven": False,
        "sourceToInstalledElfCorrespondenceVerified": False,
        "releaseEligible": False,
        "stable": False,
    }


def classify_declared_trace(trace: str) -> dict:
    """Parse only the conservative unprefixed synthetic write-event grammar."""
    if type(trace) is not str or not 0 < len(trace) < 8_000_000 or "\r" in trace or "\x00" in trace:
        raise HistoricalEvidenceRefusal("invalid or unbounded trace")
    lines = trace.removesuffix("\n").split("\n")
    counts = {"5": 0, "6": 0}
    total_bytes = 0
    for line in lines:
        event = TRACE_EVENT.fullmatch(line)
        if event is None:
            raise HistoricalEvidenceRefusal("unsupported or ambiguous trace event")
        start, length = (int(value) for value in event.groups())
        end = start + length
        matching = [
            number for number, first, last in SYNTHETIC_RANGES if first <= start < end <= last
        ]
        if len(matching) != 1:
            raise HistoricalEvidenceRefusal("trace event outside one synthetic range")
        counts[str(matching[0])] += 1
        total_bytes += length * SECTOR_BYTES
    return {
        **_deny(),
        "declaredTraceLocationsWithinSyntheticRanges": True,
        "declaredWritesByPartition": counts,
        "declaredBytes": total_bytes,
        "actualWritesConfined": False,
        "qemuProcessBound": False,
        "virtioDeviceBound": False,
    }


def _unique_pairs(pairs: list[tuple[str, object]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise HistoricalEvidenceRefusal("duplicate map key")
        result[key] = value
    return result


def classify_declared_qcow_map(raw: str) -> dict:
    """Parse a complete declared map; its origin and backing are not verified."""
    if type(raw) is not str or not 0 < len(raw) <= 1_000_000:
        raise HistoricalEvidenceRefusal("invalid or unbounded map")
    try:
        rows = json.loads(raw, object_pairs_hook=_unique_pairs)
    except (ValueError, RecursionError) as exc:
        raise HistoricalEvidenceRefusal("malformed map") from exc
    if type(rows) is not list or not 0 < len(rows) <= 10_000:
        raise HistoricalEvidenceRefusal("empty or unbounded extent list")
    cursor = 0
    for row in rows:
        if (
            type(row) is not dict
            or not {"start", "length", "depth", "data", "zero"} <= row.keys()
            or not row.keys() <= MAP_KEYS
        ):
            raise HistoricalEvidenceRefusal("unknown or missing extent field")
        start, length, depth = (row[key] for key in ("start", "length", "depth"))
        if (
            any(type(value) is not int for value in (start, length, depth))
            or type(row["data"]) is not bool
            or type(row["zero"]) is not bool
            or start != cursor
            or length <= 0
            or not 0 <= depth <= 64
            or start + length > SYNTHETIC_DISK_BYTES
            or start % SECTOR_BYTES != 0
            or length % SECTOR_BYTES != 0
            or (row["data"] and row["zero"])
        ):
            raise HistoricalEvidenceRefusal("inconsistent extent geometry or flags")
        if "offset" in row and (type(row["offset"]) is not int or row["offset"] < 0):
            raise HistoricalEvidenceRefusal("invalid offset")
        if "present" in row and (
            type(row["present"]) is not bool or (not row["present"] and row["data"])
        ):
            raise HistoricalEvidenceRefusal("invalid present flag")
        if "compressed" in row and row["compressed"] is not False:
            raise HistoricalEvidenceRefusal("compressed or invalid extent")
        if depth == 0:
            raise HistoricalEvidenceRefusal("declared depth-zero child extent")
        cursor += length
    if cursor != SYNTHETIC_DISK_BYTES:
        raise HistoricalEvidenceRefusal("incomplete declared map")
    return {
        **_deny(),
        "declaredMapHasNoChildExtents": True,
        "actualChildEmpty": False,
        "backingChainAuthenticated": False,
        "declaredExtentCount": len(rows),
    }
