#!/usr/bin/env python3
"""Pinned upstream Bazzite/bootc documentation identity readback; DENY ONLY.

Ported cleanly from historical draft PR #320 with safe no-follow dir_fd reads
reused from ``bazzite_bootc_prewrite_source``. Source Git blob hashes prove
only identity against an upstream Git snapshot; they never attest a live guest,
Anaconda/bootc binary, or disk safety.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from bazzite_bootc_prewrite_source import Refusal as PrewriteRefusal
from bazzite_bootc_prewrite_source import _read_source, git_blob_id

BAZZITE_DOCS_SHA = "1a9b77a0633443424e9c939cf4bd50718d1c79a5"
BOOTC_DOCS_SHA = "0fe7b14f29f1a8e6868462a170b165611992e901"
NO_WRITE = (
    "installationAuthorized",
    "partitionWriteAuthorized",
    "gptMetadataWriteAuthorized",
    "windowsEspWriteAuthorized",
    "nvramWriteAuthorized",
    "secureBootEnrollmentAuthorized",
    "guestCommandChannelAuthorized",
)
# Verified against GitHub API at each immutable commit (reverified 2026-12-25).
SOURCE_PINS = {
    "modern": (
        "ublue-os/docs.bazzite.gg",
        BAZZITE_DOCS_SHA,
        "src/General/Installation_Guide/install-guide.md",
        "a9a2982a962ba6ea103779e6d375f5b4423ec7e1",
        "automatic partitioning as it is the only option available in the live ISO",
    ),
    "legacy": (
        "ublue-os/docs.bazzite.gg",
        BAZZITE_DOCS_SHA,
        "src/General/Installation_Guide/legacy-install.md",
        "81b71fa91c42d88a919e5aad46dbd2e4bd36f610",
        "new installer not supporting manual partitioning",
    ),
    "to-disk": (
        "bootc-dev/bootc",
        BOOTC_DOCS_SHA,
        "docs/src/man/bootc-install-to-disk.8.md",
        "0d59dc4244b5e086f68ee7f39b082411c4114063",
        "The entire device will be wiped",
    ),
    "to-filesystem": (
        "bootc-dev/bootc",
        BOOTC_DOCS_SHA,
        "docs/src/man/bootc-install-to-filesystem.8.md",
        "e476808a17a7ff79d54cf2ecbfea7e56ca9786ce",
        "prepared and mounted by an external tool or script",
    ),
    "to-existing-root": (
        "bootc-dev/bootc",
        BOOTC_DOCS_SHA,
        "docs/src/man/bootc-install-to-existing-root.8.md",
        "ff7059422187a1d985f05a4d82ab589beb11517a",
        "partition will be wiped",
    ),
}

ROUTE_CASES = (
    ("ISO45_CUSTOM_GPT_4_6", "modern", "INCOMPATIBLE_ROUTE"),
    ("ISO45_AUTOMATIC_WINDOWS", "modern", "BLOCKED_BY_SAFETY_CONTRACT"),
    ("LEGACY_BLIVET", "legacy", "BLOCKED_BY_SAFETY_CONTRACT"),
    ("BOOTC_TO_DISK", "to-disk", "INCOMPATIBLE_ROUTE"),
    ("BOOTC_TO_EXISTING_ROOT", "to-existing-root", "INCOMPATIBLE_ROUTE"),
    ("BOOTC_TO_FILESYSTEM", "to-filesystem", "BLOCKED_BY_SAFETY_CONTRACT"),
)


class Refusal(ValueError):
    """Source identity or safety classification invalid."""


git_blob = git_blob_id


def read_sources(root: Path) -> dict:
    """Read and pin all five upstream docs via safe no-follow dir_fd opens."""
    if root.is_symlink() or not root.is_dir():
        raise Refusal("Missing or redirected upstream source directory")
    names = {f"{name}.md" for name in SOURCE_PINS}
    if {p.name for p in root.iterdir()} != names:
        raise Refusal("Unexpected or absent upstream source")
    entries = {}
    for name, (repo, commit, path, blob, phrase) in SOURCE_PINS.items():
        file = root / f"{name}.md"
        if file.is_symlink():
            raise Refusal("Symlink source")
        try:
            text, measurement = _read_source(file, blob)
        except PrewriteRefusal as exc:
            reason = str(exc)
            if reason == "UPSTREAM_SOURCE_BLOB_MISMATCH":
                raise Refusal("Changed official Git blob") from exc
            raise Refusal(reason) from exc
        if phrase.casefold() not in text.casefold():
            raise Refusal("Official source missing required behavior")
        entries[name] = {
            "repo": repo,
            "commit": commit,
            "path": path,
            "gitBlob": blob,
            "sha256": measurement["sha256"],
            "bytes": measurement["bytes"],
            "runtimeAttested": False,
        }
    return entries


def classify(evidence: dict) -> dict:
    """Classify the six native Bazzite/bootc install routes; always deny-only."""
    if type(evidence) is not dict or set(evidence) != set(SOURCE_PINS):
        raise Refusal("Missing official sources")
    for name, (repo, commit, path, blob, _) in SOURCE_PINS.items():
        item = evidence[name]
        if type(item) is not dict or any(
            (
                type(item.get("repo")) is not str or item.get("repo") != repo,
                type(item.get("commit")) is not str or item.get("commit") != commit,
                type(item.get("path")) is not str or item.get("path") != path,
                type(item.get("gitBlob")) is not str or item.get("gitBlob") != blob,
                type(item.get("runtimeAttested")) is not bool
                or item.get("runtimeAttested") is not False,
            )
        ):
            raise Refusal("Substituted source or forged runtime approval")
    rows = [
        {
            "route": route,
            "source": source,
            "status": status,
            "nativeWriteSetObserved": False,
            "windowsPreservationProven": False,
            "bazziteRuntimeCompatibilityProven": False,
            **{key: False for key in NO_WRITE},
        }
        for route, source, status in ROUTE_CASES
    ]
    return {
        "schemaVersion": 1,
        "sources": evidence,
        "routes": rows,
        "guestAuthenticated": False,
        "anacondaDbusObserved": False,
        "bootcRuntimeProven": False,
        **{key: False for key in NO_WRITE},
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sources-dir", type=Path, required=True)
    args = parser.parse_args()
    try:
        decision = classify(read_sources(args.sources_dir))
    except (Refusal, OSError, ValueError, UnicodeError) as exc:
        parser.exit(3, f"REFUSED_SOURCE: {exc}\n")
    print(json.dumps(decision, sort_keys=True, indent=2))
    raise SystemExit(2)  # Success is a permanent denial, never authorization.


if __name__ == "__main__":
    main()
