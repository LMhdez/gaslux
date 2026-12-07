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
    re.compile(r"auto_tests/tools/[a-z][a-z0-9_]{0,60}\.py\Z"),
    re.compile(r"auto_tests/(?:tests/)?test_[a-z0-9_]{1,64}\.py\Z"),
)


def license_notice(repository, commit, record, updates, get=reuse.public_get, *, require_file_spdx=True):
    """Preserve the verified repository license notice for imported upstream artifacts."""
    spdx = record["spdx"]
    if spdx not in COMPATIBLE_SPDX or not history_ast.SHA.fullmatch(record.get("blob", "")):
        return None
    if require_file_spdx:
        declaration = re.compile(rb"^\s*#\s*SPDX-License-Identifier:\s*" + re.escape(spdx.encode()) + rb"\s*$", re.M)
        if not all(data and declaration.search(data[:4096]) for data in updates.values()):
            return None
    elif not reuse.ROOT_LICENSE.fullmatch(record.get("path", "")):
        return None
    sha = record["blob"]
    raw = history_ast.blob_bytes(sha, get(repository, f"/git/blobs/{sha}"))
    if b"\x00" in raw or len(raw) > 65536:
        return None
    slug = re.sub(r"[^a-z0-9-]+", "-", repository.lower()).strip("-")
    path = f"docs/upstream-licenses/{slug}-{commit[:12]}.txt"
    preface = f"Source: https://github.com/{repository}/tree/{commit}\nLicense: {spdx}\n\n".encode()
    return path, preface + raw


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
        "id": "libertix-arch-target",
        "repository": "nixopsec/libertix",
        "roles": ["cachyos"],
        "mappings": {
            "assets/live/configure-target-arch.sh": "assets/live/configure-target-arch.sh",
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


def _fetch_verified_blob(
    repository: str, commit: str, src_path: str, get=reuse.public_get, *,
    expected_sha: str | None = None, allow_missing: bool = False,
) -> bytes | None:
    tree = get(repository, f"/git/trees/{commit}?recursive=1")
    if tree.get("truncated"):
        raise ValueError(f"Truncated tree for {repository}@{commit}")
    entry = next(
        (i for i in tree.get("tree", []) if i.get("path") == src_path),
        None,
    )
    if entry is None and allow_missing:
        return None
    if (entry is None or entry.get("type") != "blob" or entry.get("mode") != "100644"
            or not history_ast.SHA.fullmatch(entry.get("sha", ""))
            or (expected_sha is not None and entry["sha"] != expected_sha)):
        raise ValueError(f"Unverified regular file {src_path} in {repository}@{commit}")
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
    mappings: dict[str, str] = recipe["mappings"]
    if not 1 <= len(mappings) <= MAX_IMPORT_FILES:
        return None

    dest_paths = list(mappings.values())
    if all(live_bytes.get(dest) is not None for dest in dest_paths):
        # Already present in live dev tree; do not overwrite.
        return None

    lic = verify_repo_license(repo, sha, get=get)
    if lic is None:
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
        "curated": True,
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
    files = scan_result.get("files", [])
    if not 1 <= len(files) <= MAX_IMPORT_FILES or any(
        row.get("status") not in {"added", "modified"} or not _safe_delta_path(row["path"])
        or not history_ast.SHA.fullmatch(row.get("blob", "")) for row in files
    ):
        return None
    eligible = [row["path"] for row in files]
    if len(set(eligible)) != len(eligible):
        return None

    base_map: dict[str, bytes | None] = {}
    src_map: dict[str, bytes | None] = {}
    live_subset: dict[str, bytes | None] = {}
    for row in files:
        path = row["path"]
        added = row["status"] == "added"
        src_raw = _fetch_verified_blob(repo, head, path, get=get, expected_sha=row["blob"])
        resolver._validate_merged_bytes(path, src_raw)
        base_raw = _fetch_verified_blob(repo, baseline, path, get=get, allow_missing=added)
        if added and base_raw is not None:
            return None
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


HOP_REPOS = frozenset({"arjun-ingole/hop", "leon-swains/hop"})
LIBERTIX_REPOS = frozenset({"ekimiateam/libertix", "nixopsec/libertix"})
HOP_FORBIDDEN_RE = re.compile(
    r"(?:engine/(?:Steps|Install|OtherLinux)\.ps1|src/(?:MainForm.*|Program|RestartCopy)\.cs)\Z"
)
HOP_ALLOWED_RULES = (
    (re.compile(r"engine/([A-Za-z0-9_.-]+\.ps1)\Z"), "auto_tests/upstream/hop/engine/{0}"),
    (re.compile(r"src/(DiskProbe|FileCheck|Firmware|NtfsMove)\.cs\Z"), "auto_tests/upstream/hop/src/{0}.cs"),
    (re.compile(r"tests/([A-Za-z0-9_.-]+\.ps1)\Z"), "auto_tests/upstream/hop/tests/{0}"),
    (re.compile(r"tools/shrink/([A-Za-z0-9_.-]+\.(?:py|sh))\Z"), "auto_tests/upstream/hop/shrink/{0}"),
    (re.compile(r"tools/vm/(hopvm|scenarios)\.py\Z"), "auto_tests/upstream/hop/vm/{0}.py"),
)
LIBERTIX_ALLOWED_RULES = (
    (re.compile(r"assets/live/((?:libertix|configure-target|gaslux)[A-Za-z0-9_.-]*\.(?:sh|py))\Z"), "assets/live/{0}"),
    (re.compile(r"Scripts/modules/(Libertix\.[A-Za-z0-9_.]+\.psm1)\Z"), "auto_tests/upstream/libertix/modules/{0}"),
)
NATIVE_UI_EXCLUDE_RE = re.compile(r"(?:^|/)(?:gui|gtk|qt|qml|ui_|mainform|po|locale)(?:/|_|\.)", re.I)


def _architecture_dest(repository: str, src_path: str) -> str | None:
    repo_cf = repository.casefold()
    if repo_cf in HOP_REPOS:
        if HOP_FORBIDDEN_RE.search(src_path):
            return None
        for rx, fmt in HOP_ALLOWED_RULES:
            m = rx.fullmatch(src_path)
            if m:
                dest = fmt.format(m[1])
                return dest if resolver.is_allowed_path(dest) else None
        return None
    if repo_cf in LIBERTIX_REPOS:
        for rx, fmt in LIBERTIX_ALLOWED_RULES:
            m = rx.fullmatch(src_path)
            if m:
                dest = fmt.format(m[1])
                return dest if resolver.is_allowed_path(dest) else None
        return None
    if NATIVE_UI_EXCLUDE_RE.search(src_path):
        return None
    if not (src_path.endswith(".py") or src_path.endswith(".sh")):
        return None
    slug = re.sub(r"[^a-z0-9]+", "-", repo_cf).strip("-")[:32]
    base = re.sub(r"[^A-Za-z0-9_.-]+", "_", src_path.rsplit("/", 1)[-1])
    dest = f"auto_tests/upstream/native/{slug}/{base}"
    return dest if resolver.is_allowed_path(dest) else None


CURATED_DESTINATIONS = frozenset(
    dest for recipe in CURATED_IMPORTS for dest in recipe["mappings"].values()
)


def build_architecture_import(
    source_entry: dict,
    *,
    live_tree_paths: set[str] | dict[str, object],
    fetch_live_bytes=None,
    get=reuse.public_get,
) -> dict | None:
    """Discover up to MAX_IMPORT_FILES architecture-aligned reusable modules from a pinned source."""
    repo, sha = source_entry["repository"], source_entry["sha"]
    tree = get(repo, f"/git/trees/{sha}?recursive=1")
    if tree.get("truncated"):
        return None
    candidates: list[tuple[str, str, str]] = []
    seen_dest: set[str] = set()
    for item in sorted(tree.get("tree", []), key=lambda r: r.get("path", "")):
        if item.get("type") != "blob" or item.get("mode") != "100644":
            continue
        src_path = item.get("path", "")
        dest_path = _architecture_dest(repo, src_path)
        if not dest_path or dest_path in CURATED_DESTINATIONS or dest_path in live_tree_paths or dest_path in seen_dest:
            continue
        seen_dest.add(dest_path)
        candidates.append((src_path, dest_path, item.get("sha", "")))
        if len(candidates) >= MAX_IMPORT_FILES:
            break
    if not candidates:
        return None
    lic = verify_repo_license(repo, sha, get=get)
    if lic is None:
        return None
    updates: dict[str, bytes] = {}
    strategies: dict[str, str] = {}
    for src_path, dest_path, blob_sha in candidates:
        if not history_ast.SHA.fullmatch(blob_sha):
            continue
        raw = history_ast.blob_bytes(blob_sha, get(repo, f"/git/blobs/{blob_sha}"))
        if len(raw) > MAX_IMPORT_BYTES:
            continue
        try:
            resolver._validate_merged_bytes(dest_path, raw)
        except resolver.ConflictResolutionError:
            continue
        updates[dest_path] = raw
        strategies[dest_path] = "add_absent"
    if not updates:
        return None
    slug = re.sub(r"[^a-z0-9]+", "-", repo.lower()).strip("-")[:32]
    return {
        "id": f"import-arch-{slug}-{sha[:12]}",
        "source_id": f"{slug}-modules",
        "repository": repo,
        "commit": sha,
        "roles": list(source_entry.get("roles", [])),
        "license": lic,
        "curated": True,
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

    for src_entry in sources:
        try:
            candidate = build_architecture_import(
                src_entry, live_tree_paths=live_tree_paths, fetch_live_bytes=fetch_live_bytes, get=get
            )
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
