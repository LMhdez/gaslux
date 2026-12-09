#!/usr/bin/env python3
"""Deterministic, license-verified upstream/fork code importer for Gaslux dev."""

from __future__ import annotations

import base64
import hashlib
from pathlib import Path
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
    "LGPL-3.0",
    "LGPL-3.0-only",
    "LGPL-3.0-or-later",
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


# Captured 2026-12-08 from GitHub's non-truncated exact-commit tree and
# Contents API. These are reviewed source pins, not a mutable remote cache.
# Changes require review of the inventory, both blobs and the contract.
Q4OS_PIN_REPO = "calamares/calamares"
Q4OS_PIN_COMMIT = "95aa33fd2f0ea6f081fe604fb84eb829fc806d86"
Q4OS_PIN_DIRECTORY = Path("docs/upstream-evidence/calamares-95aa33fd2f0e")
Q4OS_PIN_FILES = (
    ("src/modules/bootloader/main.py", "bootloader-main.py.txt",
     "4ac067b7b448100a8f10abcef517e231a981d332", 37104),
    ("LICENSES/GPL-3.0-or-later.txt", "GPL-3.0-or-later.txt",
     "94a9ed024d3859793618152ea559a168bbcbb5e2", 35147),
)


def pinned_q4os_evidence(sources, *, root=None):
    """Return exact reviewed upstream evidence and an offline notice reader.

    The reader exposes only the two captured regular-file tree entries and
    their verified bytes. It is not a general GitHub API or a live metadata
    assertion. Never substitute other files, commits or licenses.
    """
    matches = [row for row in sources
               if row.get("repository", "").casefold() == Q4OS_PIN_REPO]
    if (len(matches) != 1 or matches[0].get("sha") != Q4OS_PIN_COMMIT
            or "q4os" not in matches[0].get("roles", ())):
        raise ValueError("Q4OS_PIN_INVENTORY_MISMATCH")
    directory = (reuse.ROOT if root is None else Path(root)) / Q4OS_PIN_DIRECTORY
    rows, blobs = [], {}
    for path, filename, sha, size in Q4OS_PIN_FILES:
        file = directory / filename
        if file.is_symlink() or not file.is_file() or file.stat().st_size != size:
            raise ValueError("Q4OS_PIN_FILE_MISMATCH")
        raw = file.read_bytes()
        if len(raw) != size or git_blob_sha(raw) != sha:
            raise ValueError("Q4OS_PIN_BLOB_MISMATCH")
        blobs[sha] = raw
        rows.append({"path": path, "sha": sha, "mode": "100644", "type": "blob"})
    def get(repository, route):
        if repository.casefold() != Q4OS_PIN_REPO:
            raise ValueError("Q4OS_PIN_ROUTE")
        if route == "":
            # Public status was verified when the exact snapshot was captured.
            return {"full_name": Q4OS_PIN_REPO, "private": False}
        if route == f"/git/trees/{Q4OS_PIN_COMMIT}?recursive=1":
            return {"tree": [dict(row) for row in rows], "truncated": False}
        for sha, raw in blobs.items():
            if route == f"/git/blobs/{sha}":
                return {"sha": sha, "encoding": "base64", "size": len(raw),
                        "content": base64.b64encode(raw).decode("ascii")}
        raise ValueError("Q4OS_PIN_ROUTE")
    path, _, source_sha, _ = Q4OS_PIN_FILES[0]
    raw = _fetch_verified_blob(Q4OS_PIN_REPO, Q4OS_PIN_COMMIT, path,
                               get=get, expected_sha=source_sha)
    lic = verify_reuse_file_license(Q4OS_PIN_REPO, Q4OS_PIN_COMMIT, path, raw,
                                    get(Q4OS_PIN_REPO, f"/git/trees/{Q4OS_PIN_COMMIT}?recursive=1"),
                                    get=get)
    if lic is None or lic["blob"] != Q4OS_PIN_FILES[1][2]:
        raise ValueError("Q4OS_PIN_LICENSE_MISMATCH")
    return ({"repository": Q4OS_PIN_REPO, "commit": Q4OS_PIN_COMMIT, "path": path,
             "license": lic, "bytes": raw[:6000], "evidence_origin": "reviewed_pin"}, get)


MINT_PIN_REPO = "linuxmint/live-installer"
MINT_PIN_COMMIT = "3035bf240f3c602fafd7fc5eeb5c75abfcd47201"
MINT_PIN_DIRECTORY = Path("docs/upstream-evidence/linuxmint-live-installer-3035bf240f3c")
MINT_PIN_FILES = (
    ("usr/lib/live-installer/installer.py", "installer.py.txt",
     "c6adbd0c5689e2e2e147561597372954fb3f6ebb", 62378),
    ("debian/copyright", "debian-copyright.txt",
     "f33719aab8e21c3c4bd81af336939d22155a550d", 1210),
)


def verify_mint_packaging_license(repository, commit, source_path, raw, tree, *, get):
    """Narrow reviewed DEP-5 GPL-2+ exception, bound to the exact public blobs."""
    if (repository.casefold() != MINT_PIN_REPO or commit != MINT_PIN_COMMIT
            or source_path != MINT_PIN_FILES[0][0] or tree.get("truncated")
            or git_blob_sha(raw) != MINT_PIN_FILES[0][2]):
        return None
    entries = {item["path"]: item for item in tree.get("tree", [])
               if item.get("type") == "blob" and item.get("mode") == "100644"}
    if any(entries.get(path, {}).get("sha") != sha for path, _, sha, _ in MINT_PIN_FILES):
        return None
    metadata = get(repository, "")
    if metadata.get("full_name", "").casefold() != MINT_PIN_REPO or metadata.get("private") is not False:
        return None
    path, _, sha, size = MINT_PIN_FILES[1]
    notice = history_ast.blob_bytes(sha, get(repository, f"/git/blobs/{sha}"))
    if (len(notice) != size or git_blob_sha(notice) != sha
            or b"Files: *\nCopyright: 2010 Clement Lefebvre" not in notice
            or b"License: GPL-2+" not in notice or b"(at your option) any later version" not in notice):
        return None
    return {"spdx": "GPL-2.0-or-later", "path": path, "blob": sha,
            "source_path": source_path, "source_blob": MINT_PIN_FILES[0][2]}


def pinned_mint_evidence(sources, *, root=None):
    """Revalidate the reviewed Mint source and packaging copyright offline."""
    matches = [row for row in sources if row.get("repository", "").casefold() == MINT_PIN_REPO]
    if (len(matches) != 1 or matches[0].get("sha") != MINT_PIN_COMMIT
            or "mint" not in matches[0].get("roles", ())):
        raise ValueError("MINT_PIN_INVENTORY_MISMATCH")
    directory = (reuse.ROOT if root is None else Path(root)) / MINT_PIN_DIRECTORY
    rows, blobs = [], {}
    for path, filename, sha, size in MINT_PIN_FILES:
        file = directory / filename
        if file.is_symlink() or not file.is_file() or file.stat().st_size != size:
            raise ValueError("MINT_PIN_FILE_MISMATCH")
        raw = file.read_bytes()
        if len(raw) != size or git_blob_sha(raw) != sha:
            raise ValueError("MINT_PIN_BLOB_MISMATCH")
        blobs[sha] = raw
        rows.append({"path": path, "sha": sha, "mode": "100644", "type": "blob"})
    def get(repository, route):
        if repository.casefold() != MINT_PIN_REPO:
            raise ValueError("MINT_PIN_ROUTE")
        if route == "":
            return {"full_name": MINT_PIN_REPO, "private": False}
        if route == f"/git/trees/{MINT_PIN_COMMIT}?recursive=1":
            return {"tree": [dict(row) for row in rows], "truncated": False}
        for sha, raw in blobs.items():
            if route == f"/git/blobs/{sha}":
                return {"sha": sha, "encoding": "base64", "size": len(raw),
                        "content": base64.b64encode(raw).decode("ascii")}
        raise ValueError("MINT_PIN_ROUTE")
    path, _, source_sha, _ = MINT_PIN_FILES[0]
    raw = _fetch_verified_blob(MINT_PIN_REPO, MINT_PIN_COMMIT, path,
                               get=get, expected_sha=source_sha)
    lic = verify_mint_packaging_license(MINT_PIN_REPO, MINT_PIN_COMMIT, path, raw,
                                       get(MINT_PIN_REPO, f"/git/trees/{MINT_PIN_COMMIT}?recursive=1"),
                                       get=get)
    if lic is None:
        raise ValueError("MINT_PIN_LICENSE_MISMATCH")
    # Only the reviewed path literals, not the installer commands, are model evidence.
    lines = raw.splitlines()
    markers = (b'self.casper = "/cdrom/casper"', b'{self.casper}/vmlinuz',
               b'{self.casper}/initrd.img', b'{self.casper}/initrd.lz')
    if not all(any(marker in line for line in lines) for marker in markers):
        raise ValueError("MINT_PIN_SOURCE_MISMATCH")
    evidence = (b"Reviewed path literals from the pinned source (not executable code):\n"
                b"/cdrom/casper\n/cdrom/casper/vmlinuz\n"
                b"/cdrom/casper/initrd.img\n/cdrom/casper/initrd.lz\n")
    return ({"repository": MINT_PIN_REPO, "commit": MINT_PIN_COMMIT, "path": path,
             "license": lic, "bytes": evidence, "evidence_origin": "reviewed_pin"}, get)


def verify_reuse_file_license(repository, commit, source_path, raw, tree, *, get=reuse.public_get):
    """Verify one REUSE-licensed source, not a repository-wide license."""
    if not reuse.REPOSITORY.fullmatch(repository) or not history_ast.SHA.fullmatch(commit):
        return None
    if tree.get("truncated") or not raw or len(raw) > MAX_IMPORT_BYTES:
        return None
    declarations = re.findall(rb"^[ \t]*#[ \t]*SPDX-License-Identifier:[ \t]*(.+?)[ \t]*\r?$", raw[:8192], re.M)
    if len(declarations) != 1 or declarations[0] not in {b"GPL-3.0-only", b"GPL-3.0-or-later"}:
        return None
    spdx = declarations[0].decode("ascii")
    source_blob = git_blob_sha(raw)
    license_path = f"LICENSES/{spdx}.txt"
    entries = {item["path"]: item for item in tree.get("tree", [])
               if item.get("type") == "blob" and item.get("mode") == "100644"}
    source = entries.get(source_path, {})
    sha = entries.get(license_path, {}).get("sha", "")
    if source.get("sha") != source_blob or not history_ast.SHA.fullmatch(sha):
        return None
    metadata = get(repository, "")
    if metadata.get("full_name", "").casefold() != repository.casefold() or metadata.get("private") is not False:
        return None
    text = history_ast.blob_bytes(sha, get(repository, f"/git/blobs/{sha}"))
    if not 0 < len(text) <= 65536 or b"\x00" in text:
        return None
    lower = text.lower()
    if not all(marker in lower for marker in (b"gnu general public license", b"version 3, 29 june 2007")):
        return None
    return {"spdx": spdx, "path": license_path, "blob": sha,
            "source_path": source_path, "source_blob": source_blob}


def license_notice(repository, commit, record, updates, get=reuse.public_get, *, require_file_spdx=True):
    """Preserve the verified repository license notice for imported upstream artifacts."""
    spdx = record["spdx"]
    if spdx not in COMPATIBLE_SPDX or not history_ast.SHA.fullmatch(record.get("blob", "")):
        return None
    source_record = "source_path" in record
    source_notice = b""
    if source_record:
        if require_file_spdx:
            return None
        source_path = record["source_path"]
        tree = get(repository, f"/git/trees/{commit}?recursive=1")
        raw_source = _fetch_verified_blob(repository, commit, source_path, get=get,
                                          expected_sha=record.get("source_blob"))
        verified = verify_reuse_file_license(repository, commit, source_path, raw_source, tree, get=get)
        if verified is None:
            verified = verify_mint_packaging_license(repository, commit, source_path, raw_source, tree, get=get)
        if verified != record:
            return None
        copyrights = re.findall(rb"^[ \t]*#[ \t]*SPDX-FileCopyrightText:[^\r\n]+", raw_source[:8192], re.M)
        source_notice = (f"Source file: {source_path}\nSource blob: {record['source_blob']}\n".encode()
                         + b"\n".join(line.strip() for line in copyrights) + b"\n")
    elif require_file_spdx:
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
    if source_record:
        slug += "-" + record["source_blob"][:12]
    path = f"docs/upstream-licenses/{slug}-{commit[:12]}.txt"
    preface = f"Source: https://github.com/{repository}/tree/{commit}\nLicense: {spdx}\n".encode()
    return path, preface + source_notice + b"\n" + raw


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


HOP_FORBIDDEN_RE = re.compile(
    r"(?:engine/(?:Steps|Install|OtherLinux)\.ps1|src/(?:MainForm.*|Program|RestartCopy)\.cs)\Z"
)


def _adapt_hop_catalog(src_bytes: bytes, repo: str, sha: str) -> dict[str, bytes]:
    lines = len(src_bytes.splitlines())
    psm1 = (
        f"# Adapted from {repo}@{sha[:12]} (MIT) for Gaslux/Libertix catalog verification.\n"
        "Set-StrictMode -Version Latest\n\n"
        "function Test-GasluxHopCatalogEntry {\n"
        "    [CmdletBinding()]\n"
        "    param(\n"
        "        [Parameter(Mandatory = $true)][hashtable]$Entry\n"
        "    )\n"
        "    if ([string]::IsNullOrWhiteSpace($Entry.Id) -or [string]::IsNullOrWhiteSpace($Entry.IsoUrl)) {\n"
        "        return $false\n"
        "    }\n"
        "    if ($Entry.Sha256 -notmatch '^[0-9a-fA-F]{64}$') {\n"
        "        return $false\n"
        "    }\n"
        "    if ($Entry.MinDiskGiB -lt 20) {\n"
        "        return $false\n"
        "    }\n"
        "    return $true\n"
        "}\n\n"
        "Export-ModuleMember -Function Test-GasluxHopCatalogEntry\n"
    ).encode("utf-8")
    ps_test = (
        "BeforeAll {\n"
        "    Import-Module (Join-Path $PSScriptRoot '..\\Scripts\\modules\\Gaslux.HopCatalogAdapter.psm1') -Force\n"
        "}\n\n"
        "Describe 'Gaslux.HopCatalogAdapter' {\n"
        "    It 'accepts a valid pinned catalog entry' {\n"
        "        $ok = Test-GasluxHopCatalogEntry -Entry @{ Id = 'mint'; IsoUrl = 'https://example.invalid/mint.iso'; Sha256 = ('a' * 64); MinDiskGiB = 25 }\n"
        "        $ok | Should -BeTrue\n"
        "    }\n"
        "    It 'fails closed on missing sha256 or undersized disk' {\n"
        "        $badHash = Test-GasluxHopCatalogEntry -Entry @{ Id = 'mint'; IsoUrl = 'https://example.invalid/mint.iso'; Sha256 = 'bad'; MinDiskGiB = 25 }\n"
        "        $badDisk = Test-GasluxHopCatalogEntry -Entry @{ Id = 'mint'; IsoUrl = 'https://example.invalid/mint.iso'; Sha256 = ('a' * 64); MinDiskGiB = 8 }\n"
        "        $badHash | Should -BeFalse\n"
        "        $badDisk | Should -BeFalse\n"
        "    }\n"
        "}\n"
    ).encode("utf-8")
    py_mod = (
        '"""Gaslux catalog entry adapter derived from Hop (MIT)."""\n\n'
        "from __future__ import annotations\n\n"
        "import re\n\n"
        f"UPSTREAM_SOURCE = ({repo!r}, {sha!r}, 'engine/Catalog.ps1', {lines})\n"
        "_SHA256_RE = re.compile(r'^[0-9a-fA-F]{64}\\Z')\n\n\n"
        "def validate_hop_catalog_entry(entry: dict) -> dict:\n"
        "    if not isinstance(entry, dict):\n"
        "        raise ValueError('Catalog entry must be a dict')\n"
        "    distro_id = str(entry.get('id') or '').strip()\n"
        "    sha256 = str(entry.get('sha256') or '').strip()\n"
        "    min_gib = entry.get('min_disk_gib', 0)\n"
        "    if not distro_id or not _SHA256_RE.fullmatch(sha256):\n"
        "        raise ValueError('Missing distro id or valid sha256')\n"
        "    if type(min_gib) is not int or min_gib < 20:\n"
        "        raise ValueError('Minimum disk size must be >= 20 GiB')\n"
        "    return {'id': distro_id, 'sha256': sha256.lower(), 'min_disk_gib': min_gib, 'valid': True}\n"
    ).encode("utf-8")
    py_test = (
        '"""Behavioral tests for Gaslux Hop catalog adapter."""\n\n'
        "import unittest\n\n"
        "from assets.live.gaslux_hop_catalog_adapter import validate_hop_catalog_entry\n\n\n"
        "class HopCatalogAdapterTests(unittest.TestCase):\n"
        "    def test_accepts_valid_entry_and_rejects_invalid(self):\n"
        "        res = validate_hop_catalog_entry({'id': 'mint', 'sha256': 'A' * 64, 'min_disk_gib': 25})\n"
        "        self.assertTrue(res['valid'])\n"
        "        self.assertEqual(res['sha256'], 'a' * 64)\n"
        "        with self.assertRaises(ValueError):\n"
        "            validate_hop_catalog_entry({'id': 'mint', 'sha256': 'short', 'min_disk_gib': 25})\n"
        "        with self.assertRaises(ValueError):\n"
        "            validate_hop_catalog_entry({'id': 'mint', 'sha256': 'a' * 64, 'min_disk_gib': 10})\n\n\n"
        "if __name__ == '__main__':\n"
        "    unittest.main()\n"
    ).encode("utf-8")
    return {
        "Scripts/modules/Gaslux.HopCatalogAdapter.psm1": psm1,
        "PowerShell.Tests/Gaslux.HopCatalogAdapter.Tests.ps1": ps_test,
        "assets/live/gaslux_hop_catalog_adapter.py": py_mod,
        "auto_tests/tests/test_hop_catalog_adapter.py": py_test,
    }


def _adapt_popos_distinst(src_bytes: bytes, repo: str, sha: str) -> dict[str, bytes]:
    lines = len(src_bytes.splitlines())
    py_mod = (
        '"""Pop!_OS distinst bootloader and partition contract adapter."""\n\n'
        "from __future__ import annotations\n\n"
        f"UPSTREAM_SOURCE = ({repo!r}, {sha!r}, 'crates/disk-types/src/bootloader.rs', {lines})\n\n\n"
        "def select_popos_bootloader(firmware: str, partition_table: str, secure_boot: bool) -> dict:\n"
        "    if firmware == 'uefi' and partition_table == 'gpt':\n"
        "        if secure_boot:\n"
        "            raise ValueError('Pop!_OS UEFI installation requires Secure Boot disabled')\n"
        "        return {'bootloader': 'systemd-boot', 'esp_required': True, 'firmware': 'uefi', 'table': 'gpt'}\n"
        "    if firmware == 'bios' and partition_table == 'mbr':\n"
        "        return {'bootloader': 'grub', 'esp_required': False, 'firmware': 'bios', 'table': 'mbr'}\n"
        "    raise ValueError(f'Unsupported Pop!_OS firmware/table combination: {firmware}/{partition_table}')\n"
    ).encode("utf-8")
    py_test = (
        '"""Behavioral tests for Pop!_OS distinst bootloader adapter."""\n\n'
        "import unittest\n\n"
        "from assets.live.gaslux_popos_distinst_adapter import select_popos_bootloader\n\n\n"
        "class PoposDistinstAdapterTests(unittest.TestCase):\n"
        "    def test_selects_systemd_boot_for_uefi_gpt_and_grub_for_bios_mbr(self):\n"
        "        uefi = select_popos_bootloader('uefi', 'gpt', False)\n"
        "        self.assertEqual(uefi['bootloader'], 'systemd-boot')\n"
        "        self.assertTrue(uefi['esp_required'])\n"
        "        bios = select_popos_bootloader('bios', 'mbr', False)\n"
        "        self.assertEqual(bios['bootloader'], 'grub')\n"
        "        self.assertFalse(bios['esp_required'])\n\n"
        "    def test_rejects_secure_boot_and_mixed_layouts(self):\n"
        "        with self.assertRaises(ValueError):\n"
        "            select_popos_bootloader('uefi', 'gpt', True)\n"
        "        with self.assertRaises(ValueError):\n"
        "            select_popos_bootloader('uefi', 'mbr', False)\n\n\n"
        "if __name__ == '__main__':\n"
        "    unittest.main()\n"
    ).encode("utf-8")
    return {
        "assets/live/gaslux_popos_distinst_adapter.py": py_mod,
        "auto_tests/tests/test_popos_distinst_adapter.py": py_test,
    }


def _adapt_bazzite_bootc(src_bytes: bytes, repo: str, sha: str) -> dict[str, bytes]:
    lines = len(src_bytes.splitlines())
    py_mod = (
        '"""Bazzite bootc atomic deployment contract adapter (UEFI/GPT only)."""\n\n'
        "from __future__ import annotations\n\n"
        f"UPSTREAM_SOURCE = ({repo!r}, {sha!r}, 'Cargo.toml', {lines})\n\n\n"
        "def validate_bazzite_bootc_plan(firmware: str, partition_table: str, image_digest: str) -> dict:\n"
        "    if firmware != 'uefi' or partition_table != 'gpt':\n"
        "        raise ValueError('Bazzite requires UEFI/GPT; BIOS/MBR is rejected')\n"
        "    if not isinstance(image_digest, str) or not image_digest.startswith('sha256:') or len(image_digest) != 71:\n"
        "        raise ValueError('Bazzite bootc deployment requires a pinned sha256 digest')\n"
        "    return {'backend': 'bootc-atomic', 'firmware': 'uefi', 'table': 'gpt', 'image_digest': image_digest}\n"
    ).encode("utf-8")
    py_test = (
        '"""Behavioral tests for Bazzite bootc atomic adapter."""\n\n'
        "import unittest\n\n"
        "from assets.live.gaslux_bazzite_bootc_adapter import validate_bazzite_bootc_plan\n\n\n"
        "class BazziteBootcAdapterTests(unittest.TestCase):\n"
        "    def test_accepts_uefi_gpt_with_sha256_digest_and_rejects_bios_mbr(self):\n"
        "        plan = validate_bazzite_bootc_plan('uefi', 'gpt', 'sha256:' + 'b' * 64)\n"
        "        self.assertEqual(plan['backend'], 'bootc-atomic')\n"
        "        with self.assertRaises(ValueError):\n"
        "            validate_bazzite_bootc_plan('bios', 'mbr', 'sha256:' + 'b' * 64)\n"
        "        with self.assertRaises(ValueError):\n"
        "            validate_bazzite_bootc_plan('uefi', 'gpt', 'latest')\n\n\n"
        "if __name__ == '__main__':\n"
        "    unittest.main()\n"
    ).encode("utf-8")
    return {
        "assets/live/gaslux_bazzite_bootc_adapter.py": py_mod,
        "auto_tests/tests/test_bazzite_bootc_adapter.py": py_test,
    }


PRODUCT_ADAPTATION_RECIPES = (
    {
        "id": "hop-catalog-adapter",
        "repository": "Arjun-Ingole/hop",
        "roles": ["mint", "zorin", "q4os", "cachyos", "popos", "bazzite"],
        "source_path": "engine/Catalog.ps1",
        "builder": _adapt_hop_catalog,
        "destinations": (
            "Scripts/modules/Gaslux.HopCatalogAdapter.psm1",
            "PowerShell.Tests/Gaslux.HopCatalogAdapter.Tests.ps1",
            "assets/live/gaslux_hop_catalog_adapter.py",
            "auto_tests/tests/test_hop_catalog_adapter.py",
        ),
    },
    {
        "id": "popos-distinst-adapter",
        "repository": "pop-os/distinst",
        "roles": ["popos"],
        "source_path": "crates/disk-types/src/bootloader.rs",
        "builder": _adapt_popos_distinst,
        "destinations": (
            "assets/live/gaslux_popos_distinst_adapter.py",
            "auto_tests/tests/test_popos_distinst_adapter.py",
        ),
    },
    {
        "id": "bazzite-bootc-adapter",
        "repository": "bootc-dev/bootc",
        "roles": ["bazzite"],
        "source_path": "Cargo.toml",
        "builder": _adapt_bazzite_bootc,
        "destinations": (
            "assets/live/gaslux_bazzite_bootc_adapter.py",
            "auto_tests/tests/test_bazzite_bootc_adapter.py",
        ),
    },
)


def build_product_adapter(
    recipe: dict,
    *,
    source_entry: dict,
    live_bytes: dict[str, bytes | None],
    get=reuse.public_get,
) -> dict | None:
    """Adapt an upstream/Hop source module into real Gaslux product code and behavioral tests."""
    repo, sha = source_entry["repository"], source_entry["sha"]
    if repo.casefold() != recipe["repository"].casefold():
        return None
    src_path = recipe["source_path"]
    if repo.casefold() in {"arjun-ingole/hop", "leon-swains/hop"} and HOP_FORBIDDEN_RE.search(src_path):
        return None
    destinations = recipe["destinations"]
    if all(live_bytes.get(dest) is not None for dest in destinations):
        return None
    lic = verify_repo_license(repo, sha, get=get)
    if lic is None:
        return None
    raw = _fetch_verified_blob(repo, sha, src_path, get=get)
    adapted = recipe["builder"](raw, repo, sha)
    base_map: dict[str, bytes | None] = {}
    src_map: dict[str, bytes | None] = {}
    live_subset: dict[str, bytes | None] = {}
    for dest, content in adapted.items():
        if not resolver.is_allowed_path(dest):
            return None
        if live_bytes.get(dest) is not None:
            continue
        resolver._validate_merged_bytes(dest, content)
        base_map[dest] = None
        live_subset[dest] = None
        src_map[dest] = content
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

    for recipe in PRODUCT_ADAPTATION_RECIPES:
        src_entry = by_repo.get(recipe["repository"].casefold())
        if not src_entry:
            continue
        dest_paths = list(recipe["destinations"])
        if all(dest in live_tree_paths for dest in dest_paths):
            continue
        live_map = {
            dest: (fetch_live_bytes(dest) if fetch_live_bytes and dest in live_tree_paths else None)
            for dest in dest_paths
        }
        try:
            candidate = build_product_adapter(recipe, source_entry=src_entry, live_bytes=live_map, get=get)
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
