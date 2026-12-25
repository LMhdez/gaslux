"""Offline classification of untrusted synthetic six-GPT qemu-img map text.

This does not run qemu-img, authenticate its output, or authorize any writer.
"""

import json

SIZE = 32 * 1024**3
MAX_MAP_CHARS = 4 * 1024 * 1024
ALLOWED_KEYS = {"start", "length", "depth", "data", "zero", "offset", "present", "compressed"}
REQUIRED_KEYS = {"start", "length", "depth", "data", "zero"}


class MapRefusal(ValueError):
    """The synthetic map cannot be classified safely."""


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise MapRefusal("duplicate map key")
        result[key] = value
    return result


def classify_synthetic_map(raw):
    """Reject malformed/child extents; a successful parse is not an empty-disk proof."""
    if type(raw) is not str or not 0 < len(raw) <= MAX_MAP_CHARS:
        raise MapRefusal("missing or oversized map")
    try:
        rows = json.loads(raw, object_pairs_hook=_unique_object)
    except (ValueError, RecursionError) as exc:
        raise MapRefusal("malformed map") from exc
    if type(rows) is not list or not rows:
        raise MapRefusal("missing extents")
    cursor = 0
    for row in rows:
        if (
            type(row) is not dict
            or not row.keys() >= REQUIRED_KEYS
            or not row.keys() <= ALLOWED_KEYS
        ):
            raise MapRefusal("unknown or incomplete extent")
        start, length, depth = (row[key] for key in ("start", "length", "depth"))
        if (
            any(type(value) is not int for value in (start, length, depth))
            or type(row["data"]) is not bool
            or type(row["zero"]) is not bool
            or start != cursor
            or length <= 0
            or depth < 0
            or start + length > SIZE
        ):
            raise MapRefusal("invalid extent geometry or type")
        if "offset" in row and (type(row["offset"]) is not int or row["offset"] < 0):
            raise MapRefusal("invalid offset")
        if "present" in row and (
            type(row["present"]) is not bool or (not row["present"] and row["data"])
        ):
            raise MapRefusal("invalid present flag")
        if "compressed" in row and (
            type(row["compressed"]) is not bool
            or (row["compressed"] and (not row["data"] or row["zero"]))
        ):
            raise MapRefusal("invalid compressed flag")
        # #296 treats every depth-zero claim as potentially child-owned.
        if depth == 0:
            raise MapRefusal("child extent claimed")
        cursor += length
    if cursor != SIZE:
        raise MapRefusal("incomplete map")
    return {
        "classification": "UNTRUSTED_MAP_NO_CHILD_EXTENT_CLAIM",
        "mapProvenanceAuthenticated": False,
        "childEmptyProven": False,
        "recoveryProven": False,
        "writerAuthorized": False,
    }
