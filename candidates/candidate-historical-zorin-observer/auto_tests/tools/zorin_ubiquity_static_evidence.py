"""Offline subset of the historical #344/#347 source-evidence contracts.

The archive gate checks a pinned historical ZIP digest, not its provenance.
Static Python/shell and inode-metadata inputs are otherwise caller-supplied
claims. This module does not mount media, execute installer code or grant writes.
"""

from __future__ import annotations

import ast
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
MAX_CALLS = 4096
WATCH = re.compile(
    r"(?i)(?:partman|parted|select_disk|write_line|read_line|write_part_entry|"
    r"remove_part_entry|commit|filesystem|format|mount|resize|grub|efiboot|"
    r"nvram|preseed|subprocess|popen|os\.system|\.write|\.flush|execute|"
    r"run_command|wipefs|sfdisk|mkfs|bootdev)"
)
SHELL_EFFECTS = re.compile(
    r"(?i)(?<![a-z0-9_-])(?:parted|partman|sfdisk|wipefs|mkfs(?:\.[a-z0-9_-]+)?|"
    r"resize2fs|ntfsresize|mount|umount|grub-install|efibootmgr|dd|mkswap|"
    r"fsck(?:\.[a-z0-9_-]+)?|pvcreate|lvcreate|blockdev|debconf|eval|commit|format)"
    r"(?![a-z0-9_-])"
)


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


def python_calls(data: bytes) -> dict:
    """Collect bounded static call names from untrusted bytes, never execute them."""
    _require(type(data) is bytes and 0 < len(data) <= MAX_BYTES, "PYTHON_SOURCE_BOUNDS")
    try:
        tree = ast.parse(data.decode("utf-8", "strict"))
    except (UnicodeError, SyntaxError, RecursionError) as exc:
        raise StaticEvidenceRefused("PYTHON_SOURCE_INVALID") from exc
    calls = []

    def name(node: ast.AST) -> str:
        parts = []
        while isinstance(node, ast.Attribute):
            parts.append(node.attr)
            _require(len(parts) <= 128, "PYTHON_ATTRIBUTE_DEPTH")
            node = node.value
        if not isinstance(node, ast.Name):
            return "<dynamic>"
        return ".".join([node.id, *reversed(parts)])

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            callee = name(node.func)
            if WATCH.search(callee):
                calls.append({"callee": callee, "line": node.lineno})
                _require(len(calls) <= MAX_CALLS, "CALLSITE_LIMIT_EXCEEDED")
    return {
        "method": "STATIC_AST",
        "calls": calls,
        "sourceAuthenticated": False,
        "runtimeReachabilityProven": False,
        "persistentWriteProven": False,
        "diskWritesAuthorized": False,
    }


def shell_references(data: bytes) -> dict:
    """Token references are neither executed commands nor an effect graph."""
    _require(type(data) is bytes and 0 < len(data) <= MAX_BYTES, "SHELL_SOURCE_BOUNDS")
    try:
        lines = data.decode("utf-8", "strict").splitlines()
    except UnicodeError as exc:
        raise StaticEvidenceRefused("SHELL_SOURCE_ENCODING") from exc
    references = []
    for number, line in enumerate(lines, 1):
        stripped = line.strip()
        if stripped and not stripped.startswith("#"):
            for match in SHELL_EFFECTS.finditer(stripped):
                references.append({"line": number, "token": match.group()})
                _require(len(references) <= 300, "SHELL_REFERENCE_LIMIT_EXCEEDED")
    return {
        "effectCandidates": references,
        "sourceAuthenticated": False,
        "runtimeEffectsAuthenticated": False,
        "firstPersistentWriteVerified": False,
        "diskWritesAuthorized": False,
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
