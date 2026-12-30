"""Read public GitHub deltas from the existing reuse inventory without credentials."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
import time
from urllib.error import HTTPError
from urllib.parse import quote
from urllib.request import ProxyHandler, Request, build_opener

sys.path.insert(0, str(Path(__file__).resolve().parent))
from gaslux_history_ast import NoRedirect, ROOT, SHA, blob_bytes, read_json  # noqa: E402


REPOSITORY = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9][A-Za-z0-9_.-]{0,99}\Z")
REF = re.compile(r"[A-Za-z0-9][A-Za-z0-9_./-]{0,150}\Z")
PATH = re.compile(r"[A-Za-z0-9_. /-]{1,512}\Z")
ROOT_LICENSE = re.compile(r"(?:LICEN[CS]E|COPYING)(?:[._-][A-Za-z0-9._-]+)?\Z", re.IGNORECASE)
FALLBACK_LICENSES = {
    "LICENSE-MIT": "MIT",
    "LICENSE-APACHE": "Apache-2.0",
    "COPYING": "GPL-3.0",
    "COPYING.GPLv3": "GPL-3.0",
    "debian/copyright": "Debian-copyright",
}
MAX_COMMITS = 25
MAX_RESPONSE = 2_000_000
_PUBLIC_GET_CACHE: dict[tuple[str, str], object] = {}
_IMMUTABLE_PUBLIC_RE = re.compile(
    r"^/git/(?:blobs|commits|trees)/[0-9a-f]{40}(?:\?recursive=1)?$"
    r"|^/license\?ref=[0-9a-f]{40}$"
)


def clear_public_cache():
    _PUBLIC_GET_CACHE.clear()


def _public_retry_delay(exc, attempt):
    if exc.code not in (403, 429, 500, 502, 503, 504):
        return None
    headers = getattr(exc, "headers", None) or {}
    retry_after = headers.get("Retry-After")
    if retry_after and str(retry_after).strip().isdigit():
        wait = float(int(str(retry_after).strip()))
        return wait if wait <= 15.0 else None
    remaining = str(headers.get("X-RateLimit-Remaining", "")).strip()
    reset = str(headers.get("X-RateLimit-Reset", "")).strip()
    if remaining == "0" and reset.isdigit():
        wait = float(int(reset) - int(time.time()) + 1)
        return max(1.0, wait) if wait <= 15.0 else None
    if exc.code == 403 and remaining != "0":
        return None
    return min(float(2 ** attempt), 8.0)


def public_get(repository, route, *, cache=True, use_proxy=False):
    if not REPOSITORY.fullmatch(repository) or (route and not route.startswith("/")):
        raise ValueError("Invalid source route")
    cacheable = bool(cache and _IMMUTABLE_PUBLIC_RE.fullmatch(route))
    key = (repository.casefold(), route)
    if cacheable and key in _PUBLIC_GET_CACHE:
        return json.loads(json.dumps(_PUBLIC_GET_CACHE[key]))
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "gaslux-public-reuse-discovery",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    request = Request("https://api.github.com/repos/" + repository + route, headers=headers)
    opener = build_opener(NoRedirect()) if use_proxy else build_opener(ProxyHandler({}), NoRedirect())
    for attempt in range(3):
        try:
            with opener.open(request, timeout=15) as response:
                raw = response.read(MAX_RESPONSE + 1)
            break
        except HTTPError as exc:
            delay = _public_retry_delay(exc, attempt)
            if delay is not None and attempt < 2:
                time.sleep(delay)
                continue
            raise
    if len(raw) > MAX_RESPONSE:
        raise ValueError("Oversized source response")
    parsed = json.loads(raw)
    if cache:
        _PUBLIC_GET_CACHE[key] = json.loads(json.dumps(parsed))
    return parsed


def _verify_fallback_license(repository, head, source_tree, get):
    for item in source_tree["tree"]:
        if item.get("type") == "blob" and item.get("mode") == "100644" and item.get("path") in FALLBACK_LICENSES:
            path, sha = item["path"], item["sha"]
            text = blob_bytes(sha, get(repository, f"/git/blobs/{sha}")).lower()
            spdx = FALLBACK_LICENSES[path]
            markers = {
                "GPL-3.0": (b"gnu general public license", b"version 3, 29 june 2007"),
                "MIT": (b"permission is hereby granted, free of charge", b"without restriction"),
                "Apache-2.0": (b"apache license", b"version 2.0, january 2004"),
            }
            if spdx in markers and all(marker in text for marker in markers[spdx]):
                return {"spdx": spdx, "path": path, "blob": sha}
    if any(item.get("type") == "tree" and item.get("path") == "debian" for item in source_tree["tree"]):
        deb_tree = get(repository, f"/git/trees/{head}:debian")
        if not deb_tree.get("truncated"):
            for item in deb_tree.get("tree", []):
                if item.get("type") == "blob" and item.get("mode") == "100644" and item.get("path") == "copyright":
                    return {"spdx": "Debian-copyright", "path": "debian/copyright", "blob": item["sha"]}
    return None


def scan_source(source, get=public_get):
    repository, baseline = source["repository"], source["sha"]
    if not REPOSITORY.fullmatch(repository) or not SHA.fullmatch(baseline):
        raise ValueError("Invalid pinned source identity")
    identify = {"repository": repository, "baseline": baseline, "roles": source["roles"]}
    metadata = get(repository, "")
    if metadata["full_name"].casefold() != repository.casefold() or metadata["private"] is not False:
        return {**identify, "state": "source_identity_unverified"}
    ref = source.get("ref", metadata["default_branch"])
    if not REF.fullmatch(ref) or ".." in ref or any(not part or part == "." for part in ref.split("/")):
        return {**identify, "state": "unverified_branch"}
    target_ref = "refs/heads/" + ref
    branch = get(repository, "/git/ref/heads/" + quote(ref, safe=""))
    head = branch["object"]["sha"]
    if branch["ref"] != target_ref or branch["object"]["type"] != "commit" or not SHA.fullmatch(head):
        return {**identify, "state": "unverified_branch"}
    identify.update(ref=ref, head=head)
    if head == baseline:
        return {**identify, "state": "unchanged"}

    comparison = get(repository, f"/compare/{baseline}...{head}?per_page={MAX_COMMITS}")
    if comparison["merge_base_commit"]["sha"] != baseline:
        return {**identify, "state": "baseline_diverged"}
    commits = [item["sha"] for item in comparison["commits"]]
    if (not 0 < comparison["ahead_by"] <= MAX_COMMITS or comparison["ahead_by"] != len(commits)
            or any(not SHA.fullmatch(sha) for sha in commits) or commits[-1] != head
            or len(comparison["files"]) >= 300):
        return {**identify, "state": "comparison_incomplete"}

    license_file = None
    try:
        license_file = get(repository, f"/license?ref={head}")
    except HTTPError as exc:
        if exc.code != 404:
            raise
    source_tree = get(repository, f"/git/trees/{head}")
    if source_tree["truncated"]:
        return {**identify, "state": "license_unverified"}
    verified_license = None
    if license_file is not None:
        license_path, license_blob = license_file["path"], license_file["sha"]
        license_id = (license_file.get("license") or {}).get("spdx_id")
        if license_id and license_id != "NOASSERTION":
            if (not ROOT_LICENSE.fullmatch(license_path)
                    or not any((item["path"], item["sha"], item["type"], item["mode"])
                               == (license_path, license_blob, "blob", "100644") for item in source_tree["tree"])):
                return {**identify, "state": "license_unverified"}
            blob_bytes(license_blob, license_file)
            verified_license = {"spdx": license_id, "path": license_path, "blob": license_blob}
    if verified_license is None:
        verified_license = _verify_fallback_license(repository, head, source_tree, get)
    if verified_license is None:
        return {**identify, "state": "license_unverified"}

    files = []
    for item in comparison["files"]:
        path, status, sha = item["filename"], item["status"], item["sha"]
        if not safe_path(path) or not SHA.fullmatch(sha):
            return {**identify, "state": "comparison_incomplete"}
        row = {"path": path, "status": status, "blob": sha}
        if status in {"renamed", "copied"}:
            previous = item.get("previous_filename", "")
            if not safe_path(previous):
                return {**identify, "state": "comparison_incomplete"}
            row["previous_path"] = previous
        files.append(row)
    files.sort(key=lambda row: row["path"])
    digest = hashlib.sha256(json.dumps(files, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    return {**identify, "state": "delta_discovered", "commits": commits, "files": files,
            "delta_identity": digest, "license": verified_license}


def safe_path(path):
    return bool(PATH.fullmatch(path) and all(part not in {"", ".", ".."} for part in path.split("/")))


def configured_sources():
    inventory = read_json(ROOT / "docs/GASLUX_BACKEND_REUSE_INVENTORY.json")
    return inventory["external_sources"]


def safe_scan(source):
    try:
        return scan_source(source)
    except (OSError, ValueError, KeyError) as exc:
        return {"repository": source["repository"], "state": "source_unavailable", "error": type(exc).__name__}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("repository", help="A repository already listed in the reuse inventory")
    args = parser.parse_args()
    sources = [source for source in configured_sources()
               if source["repository"].casefold() == args.repository.casefold()]
    if len(sources) != 1:
        parser.error("Repository must match exactly one existing source")
    print(json.dumps(safe_scan(sources[0]), sort_keys=True))


if __name__ == "__main__":
    main()
