#!/usr/bin/env python3
"""Deterministic, license-verified upstream/fork code importer for Gaslux dev."""

from __future__ import annotations

import hashlib
import re
from urllib.error import HTTPError

import gaslux_conflict_resolver as resolver
import gaslux_history_ast as history_ast
import gaslux_public_reuse_sources as reuse

COMPATIBLE_SPDX = frozenset({
    "GPL-3.0",
    "GPL-3.0-only",
    "GPL-3.0-or-later",
    "GPL-2.0",
    "GPL-2.0-only",
    "GPL-2.0-or-later",
    "MIT",
    "Apache-2.0",
})
IMPORT_PREFIX = "bot/gaslux-import-"
MAX_IMPORT_FILES = 6
MAX_IMPORT_BYTES = 131_072
SAFE_DELTA_PATTERNS = (
    re.compile(r"assets/live/libertix-[a-z0-9_-]{1,64}\.sh\Z"),
    re.compile(r"assets/live/gaslux_[a-z0-9_]{1,64}\.py\Z"),
    re.compile(r"auto_tests/tests/test_[a-z0-9_]{1,64}\.py\Z"),
)

# Pinned, reviewed reusable non-writer artifacts from Libertix and Hop forks.
CURATED_IMPORTS = (
    {
        "id": "libertix-arch-helpers",
        "repository": "nixopsec/libertix",
        "roles": ["cachyos"],
        "mappings": {
            "assets/live/libertix-arch-family.sh": "assets/live/libertix-arch-family.sh",
            "assets/live/libertix-grub-maintenance.sh": "assets/live/libertix-grub-maintenance.sh",
        },
    },
    {
        "id": "hop-calamares-vm",
        "repository": "Arjun-Ingole/hop",
        "roles": ["q4os", "cachyos"],
        "mappings": {
            "tools/vm/calamares/calamaresvm.py": "auto_tests/tools/hop_calamares_vm_ref.py",
        },
    },
)


def git_blob_sha(data: bytes) -> str:
    return hashlib.sha1(f"blob {len(data)}\0".encode("ascii") + data).hexdigest()


def verify_repo_license(repository: str, commit: str, get=reuse.public_get) -> dict | None:
    if not reuse.REPOSITORY.fullmatch(repository) or not history_ast.SHA.fullmatch(commit):
        return None
    metadata = get(repository, "")
    if metadata.get("full_name", "").casefold() != repository.casefold() or metadata.get("private") is not False:
        return None
    source_tree = get(repository, f"/git/trees/{commit}")
    if source_tree.get("truncated"):
        return None
    license_file = None
    try:
        license_file = get(repository, f"/license?ref={commit}")
    except HTTPError as exc:
        if exc.code != 404:
            raise
    verified = None
    if license_file is not None:
        lpath, lblob = license_file.get("path", ""), license_file.get("sha", "")
        spdx = (license_file.get("license") or {}).get("spdx_id")
        if spdx and spdx != "NOASSERTION" and reuse.ROOT_LICENSE.fullmatch(lpath):
            if any((i["path"], i["sha"], i["type"], i["mode"]) == (lpath, lblob, "blob", "100644")
                   for i in source_tree.get("tree", [])):
                history_ast.blob_bytes(lblob, license_file)
                verified = {"spdx": spdx, "path": lpath, "blob": lblob}
    if verified is None:
        verified = reuse._verify_fallback_license(repository, commit, source_tree, get)
    if verified is None or verified["spdx"] not in COMPATIBLE_SPDX:
        return None
    return verified


def _fetch_verified_blob(repository: str, commit: str, src_path: str, get=reuse.public_get) -> bytes:
    tree = get(repository, f"/git/trees/{commit}?recursive=1")
    if tree.get("truncated"):
        raise ValueError(f"Truncated tree for {repository}@{commit}")
    entry = next(
        (i for i in tree.get("tree", []) if i.get("path") == src_path and i.get("type") == "blob"),
        None,
    )
    if entry is None or not history_ast.SHA.fullmatch(entry.get("sha", "")):
        raise ValueError(f"Missing blob {src_path} in {repository}@{commit}")
    payload = get(repository, f"/git/blobs/{entry['sha']}")
    data = history_ast.blob_bytes(entry["sha"], payload)
    if len(data) > MAX_IMPORT_BYTES:
        raise ValueError(f"Oversized upstream blob {src_path}")
    return data


def _safe_delta_path(path: str) -> bool:
    return resolver.is_allowed_path(path) and any(p.fullmatch(path) for p in SAFE_DELTA_PATTERNS)


def build_curated_import(
    recipe: dict,
    *,
    source_entry: dict,
    live_bytes: dict[str, bytes | None],
    get=reuse.public_get,
) -> dict | None:
    """Build a verified, conflict-checked import payload for one curated recipe."""
    repo, sha = source_entry["repository"], source_entry["sha"]
    if repo.casefold() != recipe["repository"].casefold():
        return None
    lic = verify_repo_license(repo, sha, get=get)
    if lic is None:
        return None

    mappings: dict[str, str] = recipe["mappings"]
    if not 1 <= len(mappings) <= MAX_IMPORT_FILES:
        return None

    dest_paths = list(mappings.values())
    if all(live_bytes.get(dest) is not None for dest in dest_paths):
        # Already present in live dev tree; do not overwrite.
        return None

    base_map: dict[str, bytes | None] = {}
    src_map: dict[str, bytes | None] = {}
    live_subset: dict[str, bytes | None] = {}
    for src_path, dest_path in mappings.items():
        if not resolver.is_allowed_path(dest_path):
            return None
        if live_bytes.get(dest_path) is not None:
            continue
        raw = _fetch_verified_blob(repo, sha, src_path, get=get)
        resolver._validate_merged_bytes(dest_path, raw)
        base_map[dest_path] = None
        live_subset[dest_path] = None
        src_map[dest_path] = raw

    if not src_map:
        return None
    status, updates, strategies = resolver.resolve_patch_set(
        list(src_map.keys()),
        base_bytes=base_map,
        live_bytes=live_subset,
        source_bytes=src_map,
    )
    if status != "ready":
        return None
    return {
        "id": f"import-{recipe['id']}-{sha[:12]}",
        "source_id": recipe["id"],
        "repository": repo,
        "commit": sha,
        "roles": list(recipe["roles"]),
        "license": lic,
        "strategies": strategies,
        "updates": updates,
    }


def build_delta_import(
    scan_result: dict,
    *,
    live_bytes: dict[str, bytes | None],
    get=reuse.public_get,
) -> dict | None:
    """Convert an upstream delta_discovered scan into a bounded non-writer import."""
    if scan_result.get("state") != "delta_discovered":
        return None
    lic = scan_result.get("license") or {}
    if lic.get("spdx") not in COMPATIBLE_SPDX:
        return None
    repo = scan_result["repository"]
    baseline = scan_result["baseline"]
    head = scan_result["head"]
    eligible = [
        row["path"]
        for row in scan_result.get("files", [])
        if row.get("status") in {"added", "modified"} and _safe_delta_path(row["path"])
    ]
    if not 1 <= len(eligible) <= MAX_IMPORT_FILES:
        return None

    base_map: dict[str, bytes | None] = {}
    src_map: dict[str, bytes | None] = {}
    live_subset: dict[str, bytes | None] = {}
    for path in eligible:
        src_raw = _fetch_verified_blob(repo, head, path, get=get)
        resolver._validate_merged_bytes(path, src_raw)
        try:
            base_raw: bytes | None = _fetch_verified_blob(repo, baseline, path, get=get)
        except ValueError:
            base_raw = None
        base_map[path] = base_raw
        src_map[path] = src_raw
        live_subset[path] = live_bytes.get(path)

    status, updates, strategies = resolver.resolve_patch_set(
        eligible,
        base_bytes=base_map,
        live_bytes=live_subset,
        source_bytes=src_map,
    )
    if status != "ready":
        return None
    slug = re.sub(r"[^a-z0-9]+", "-", repo.lower()).strip("-")[:24]
    return {
        "id": f"import-delta-{slug}-{head[:12]}",
        "source_id": slug,
        "repository": repo,
        "commit": head,
        "roles": list(scan_result.get("roles", [])),
        "license": lic,
        "strategies": strategies,
        "updates": updates,
    }


def discover_imports(
    live_tree_paths: set[str] | dict[str, object],
    *,
    fetch_live_bytes=None,
    sources=None,
    get=reuse.public_get,
    scan_deltas: bool = False,
) -> list[dict]:
    """Discover eligible upstream/fork imports without touching protected paths."""
    if sources is None:
        sources = reuse.configured_sources()
    by_repo = {s["repository"].casefold(): s for s in sources}
    discovered: list[dict] = []

    for recipe in CURATED_IMPORTS:
        src_entry = by_repo.get(recipe["repository"].casefold())
        if not src_entry:
            continue
        dest_paths = list(recipe["mappings"].values())
        if all(dest in live_tree_paths for dest in dest_paths):
            continue
        live_map = {
            dest: (fetch_live_bytes(dest) if fetch_live_bytes and dest in live_tree_paths else None)
            for dest in dest_paths
        }
        try:
            candidate = build_curated_import(recipe, source_entry=src_entry, live_bytes=live_map, get=get)
        except (OSError, ValueError, KeyError, resolver.ConflictResolutionError):
            continue
        if candidate is not None:
            discovered.append(candidate)

    if scan_deltas:
        for src_entry in sources:
            try:
                scan = reuse.scan_source(src_entry, get=get)
                if scan.get("state") != "delta_discovered":
                    continue
                paths = [
                    row["path"]
                    for row in scan.get("files", [])
                    if row.get("status") in {"added", "modified"} and _safe_delta_path(row["path"])
                ]
                if not paths:
                    continue
                live_map = {
                    p: (fetch_live_bytes(p) if fetch_live_bytes and p in live_tree_paths else None)
                    for p in paths
                }
                candidate = build_delta_import(scan, live_bytes=live_map, get=get)
            except (OSError, ValueError, KeyError, resolver.ConflictResolutionError):
                continue
            if candidate is not None:
                discovered.append(candidate)

    return discovered
