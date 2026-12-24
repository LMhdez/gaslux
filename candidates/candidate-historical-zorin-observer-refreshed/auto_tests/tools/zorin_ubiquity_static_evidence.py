"""Offline subset of the historical #344/#347 source-evidence contracts.

The archive gate checks a pinned historical ZIP digest, not its provenance.
Inode-metadata inputs are caller-supplied claims. The existing dev
zorin_static_deny_evidence module supplies static Python/shell clues.
This module does not mount media, execute installer code or grant writes.
"""

from __future__ import annotations

import hashlib
import json
import os
import posixpath
import re
import stat
from io import BytesIO
from pathlib import Path
from zipfile import BadZipFile, ZipFile

from jsonschema import Draft202012Validator
from zorin_ubiquity_static_identity import (
    ISO_SHA,
    UBIQUITY_EXEC_SHA,
    UBIQUITY_VERSION,
    validate_consistency,
)

ARCHIVE_SHA256 = "641bf31056addd3e54126d3e636ea524d12d0a4ac16e4188510aef8ae1f08da9"
MAP_SHA256 = "47f42ce781af0eb39bc19f6c3bf4f2fb20569c5467a8f17d8e6d84b273a08f24"
MAP_SCHEMA = (
    Path(__file__).resolve().parents[2] / "schemas/zorin-native-ubiquity-capabilities.schema.json"
)
MEMBERS = {
    "zorin-native-ubiquity-code-map.json",
    "zorin-native-installer-discovery.json",
    "zorin-native-target-denied.json",
}
SOURCE_PATHS = (
    "usr/bin/ubiquity",
    "usr/lib/ubiquity/plugins/ubi-partman.py",
    "usr/lib/ubiquity/ubiquity/parted_server.py",
    "usr/lib/ubiquity/ubiquity/components/partman_commit.py",
    "lib/partman/lib/commit.sh",
    "lib/partman/lib/resize.sh",
    "usr/lib/ubiquity/ubiquity/components/grubinstaller.py",
    "usr/share/ubiquity/plugininstall.py",
)
METADATA_PATHS = frozenset(
    (
        "lib",
        "lib/partman",
        "lib/partman/lib",
        "lib/partman/lib/commit.sh",
        "lib/partman/lib/resize.sh",
        "usr/lib/partman/lib",
        "usr/lib/partman/lib/commit.sh",
        "usr/lib/partman/lib/resize.sh",
    )
)
MAX_BYTES = 512 * 1024


class StaticEvidenceRefused(ValueError):
    """Untrusted or inconsistent static evidence."""


def _require(condition: bool, code: str) -> None:
    if not condition:
        raise StaticEvidenceRefused(code)


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def read_historical_map(path: Path) -> dict:
    """Read the exact pinned archive once; no ISO or current provenance implied."""
    _require(isinstance(path, Path) and hasattr(os, "O_NOFOLLOW"), "ARCHIVE_PATH_UNSAFE")
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            before = os.fstat(fd)
            _require(
                stat.S_ISREG(before.st_mode)
                and before.st_nlink == 1
                and 0 < before.st_size <= MAX_BYTES,
                "ARCHIVE_TYPE_INVALID",
            )
            with os.fdopen(os.dup(fd), "rb") as stream:
                data = stream.read(MAX_BYTES + 1)
            after = os.fstat(fd)
            _require(
                len(data) == before.st_size
                and (
                    before.st_dev,
                    before.st_ino,
                    before.st_size,
                    before.st_mtime_ns,
                    before.st_ctime_ns,
                )
                == (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)
                and _digest(data) == ARCHIVE_SHA256,
                "ARCHIVE_IDENTITY_MISMATCH",
            )
        finally:
            os.close(fd)
        with ZipFile(BytesIO(data)) as archive:
            entries = archive.infolist()
            _require(
                len(entries) == len(MEMBERS)
                and {entry.filename for entry in entries} == MEMBERS
                and all(
                    not entry.is_dir()
                    and ((entry.external_attr >> 16) & 0o170000) != stat.S_IFLNK
                    and 0 < entry.file_size <= MAX_BYTES
                    for entry in entries
                ),
                "ARCHIVE_MEMBERS_INVALID",
            )
            raw = archive.read("zorin-native-ubiquity-code-map.json")
        _require(_digest(raw) == MAP_SHA256, "MAP_IDENTITY_MISMATCH")
        mapped = json.loads(raw)
        schema = json.loads(MAP_SCHEMA.read_text(encoding="utf-8"))
        Draft202012Validator.check_schema(schema)
        Draft202012Validator(schema).validate(mapped)
        validate_consistency(mapped)
        _require(
            mapped["isoSha256"] == ISO_SHA
            and mapped["installer"]["sha256"] == UBIQUITY_EXEC_SHA
            and mapped["installer"]["version"] == UBIQUITY_VERSION,
            "MAP_INSTALLER_IDENTITY_MISMATCH",
        )
        return mapped
    except StaticEvidenceRefused:
        raise
    except (OSError, ValueError, TypeError, KeyError, BadZipFile) as exc:
        raise StaticEvidenceRefused("ARCHIVE_OBSERVATION_FAILED") from exc
    except Exception as exc:
        raise StaticEvidenceRefused("MAP_CONTRACT_INVALID") from exc


def historical_source_gap(path: Path) -> dict:
    """Report source bodies absent from the digest-matched historical ZIP."""
    mapped = read_historical_map(path)
    indexed = {item["path"]: item for item in mapped["modules"]}
    _require(len(indexed) == len(mapped["modules"]), "DUPLICATE_SOURCE")
    for source in SOURCE_PATHS:
        item = indexed.get(source)
        if item is None:
            _require(source in mapped["unreadablePaths"], "UNACCOUNTED_SOURCE")
        else:
            _require(
                item["ownerVerified"] is True
                and item["package"] == "ubiquity"
                and item["packageVersion"] == UBIQUITY_VERSION,
                "SOURCE_OWNER_UNVERIFIED",
            )
    _require(
        all(p in mapped["unreadablePaths"] for p in SOURCE_PATHS[4:6]),
        "PARTMAN_GAP_NOT_REPRODUCED",
    )
    return {
        "archiveSha256": ARCHIVE_SHA256,
        "codeMapSha256": MAP_SHA256,
        "matchesHistoricalArchiveDigest": True,
        "archiveProvenanceIndependentlyAttested": False,
        "sourceBodiesFromHistoricalZip": False,
        "sourceBodiesAvailable": False,
        "runtimeCallGraphAuthenticated": False,
        "firstPersistentMutationLocated": False,
        "nonMutatingPrecommitProven": False,
        "authorization": "DENY_NO_WRITER",
        "productionStorageWritesAuthorized": False,
        "stable": False,
    }


def parse_inode_metadata(text: str, path: str) -> dict:
    """Interpret one claimed inode record without following any symlink."""
    _require(type(text) is str and len(text) <= 8192, "METADATA_BOUNDS")
    _require(type(path) is str and path in METADATA_PATHS, "METADATA_PATH_NOT_ALLOWED")
    prefix = "squashfs-root/" + path
    records = []
    for line in text.splitlines():
        found = re.search(r"(?:^|\s)" + re.escape(prefix) + r"(?:\s+->\s+(.+))?$", line)
        if found:
            records.append((line.split()[0], found.group(1)))
    result = {"path": path, "sourceAuthenticated": False, "targetProvenanceAuthenticated": False}
    if len(records) != 1:
        return {**result, "type": "UNRESOLVED"}
    mode, target = records[0]
    if mode.startswith("l") and target:
        lexical = (
            posixpath.normpath(target)
            if target.startswith("/")
            else posixpath.normpath(posixpath.join(posixpath.dirname(path), target))
        )
        return {
            **result,
            "type": "SYMLINK_NOT_FOLLOWED",
            "targetText": target,
            "targetLexicalPathUnverified": lexical,
        }
    if mode.startswith("-") and target is None:
        return {**result, "type": "REGULAR_METADATA_ONLY"}
    return {**result, "type": "NONREGULAR_OR_UNRESOLVED"}
