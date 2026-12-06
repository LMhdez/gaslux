"""Read public GitHub deltas from the existing reuse inventory without credentials."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
from urllib.error import HTTPError
from urllib.parse import quote
from urllib.request import ProxyHandler, Request, build_opener

sys.path.insert(0, str(Path(__file__).resolve().parent))
from gaslux_history_ast import NoRedirect, ROOT, SHA, blob_bytes, read_json  # noqa: E402


REPOSITORY = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9][A-Za-z0-9_.-]{0,99}\Z")
REF = re.compile(r"[A-Za-z0-9][A-Za-z0-9_./-]{0,150}\Z")
PATH = re.compile(r"[A-Za-z0-9_. /-]{1,512}\Z")
ROOT_LICENSE = re.compile(r"(?:LICEN[CS]E|COPYING)(?:[._-][A-Za-z0-9._-]+)?\Z", re.IGNORECASE)
MAX_COMMITS = 25
MAX_RESPONSE = 2_000_000


def public_get(repository, route):
    if not REPOSITORY.fullmatch(repository) or (route and not route.startswith("/")):
        raise ValueError("Invalid source route")
    request = Request("https://api.github.com/repos/" + repository + route, headers={
        "Accept": "application/vnd.github+json",
        "User-Agent": "gaslux-public-reuse-discovery",
        "X-GitHub-Api-Version": "2022-11-28",
    })
    opener = build_opener(ProxyHandler({}), NoRedirect())
    with opener.open(request, timeout=15) as response:
        raw = response.read(MAX_RESPONSE + 1)
    if len(raw) > MAX_RESPONSE:
        raise ValueError("Oversized source response")
    return json.loads(raw)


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

    try:
        license_file = get(repository, f"/license?ref={head}")
    except HTTPError as exc:
        if exc.code != 404:
            raise
        return {**identify, "state": "license_unverified"}
    license_path, license_blob = license_file["path"], license_file["sha"]
    license_id = (license_file.get("license") or {}).get("spdx_id")
    if not license_id or license_id == "NOASSERTION" or not ROOT_LICENSE.fullmatch(license_path):
        return {**identify, "state": "license_unverified"}
    blob_bytes(license_blob, license_file)
    source_tree = get(repository, f"/git/trees/{head}")
    if source_tree["truncated"] or not any(
        (item["path"], item["sha"], item["type"], item["mode"])
        == (license_path, license_blob, "blob", "100644") for item in source_tree["tree"]
    ):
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
            "delta_identity": digest, "license": {"spdx": license_id, "path": license_path, "blob": license_blob}}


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
