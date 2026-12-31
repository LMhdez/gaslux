#!/usr/bin/env python3
"""Publish or resume one immutable Gaslux release using the Publisher app."""

import argparse
import hashlib
import json
import re
import subprocess
import time
from pathlib import Path


def gh(*args: str) -> str:
    return subprocess.check_output(["gh", *args], text=True)


def ensure_release(repo: str, tag: str, commit: str, channel: str, assets: list[Path]) -> None:
    if not re.fullmatch(r"[0-9a-f]{40}", commit) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9.-]{0,62}", tag):
        raise ValueError("Invalid release identity")
    if channel not in {"dev", "main"} or (channel == "dev" and tag != commit[:7]):
        raise ValueError("Release tag does not match the authorized channel and commit")

    expected = {}
    for path in assets:
        with path.open("rb") as stream:
            expected[path.name] = "sha256:" + hashlib.file_digest(stream, "sha256").hexdigest()
    if set(expected) != {"gaslux-installer-bios.iso", "gaslux-installer-uefi.iso", f"GASLUX-{tag}-windows-x64.zip"}:
        raise ValueError("Incomplete or unexpected release assets")

    def lookup() -> dict | None:
        pages = json.loads(gh("api", "--paginate", "--slurp", f"repos/{repo}/releases?per_page=100"))
        matches = [release for page in pages for release in page if release["tag_name"] == tag]
        if len(matches) > 1:
            raise RuntimeError("Multiple releases use the same tag")
        return matches[0] if matches else None

    def verify_tag(required: bool) -> None:
        # A draft can have no ref yet. Once the ref exists, use the peeled
        # identity for an annotated tag and the direct identity otherwise.
        refs = subprocess.check_output(
            ["git", "ls-remote", "origin", f"refs/tags/{tag}", f"refs/tags/{tag}^{{}}"],
            text=True,
        )
        observed = {ref: sha for sha, ref in (line.split() for line in refs.splitlines())}
        target = observed.get(f"refs/tags/{tag}^{{}}", observed.get(f"refs/tags/{tag}"))
        if (target is not None or required) and target != commit:
            raise RuntimeError("Release tag does not resolve to the authorized source revision")

    def verify_assets(release: dict) -> set[str]:
        if release["target_commitish"] != commit or release["prerelease"] != (channel == "dev"):
            raise RuntimeError("Existing release belongs to a different revision or channel")
        present = {}
        for asset in release["assets"]:
            name = asset["name"]
            if (
                name in present
                or name not in expected
                or asset["state"] != "uploaded"
                or asset.get("digest") != expected[name]
            ):
                raise RuntimeError(f"Existing release has a conflicting asset: {name}")
            present[name] = asset["digest"]
        missing = expected.keys() - present.keys()
        if missing and not release["draft"]:
            raise RuntimeError("Published release assets are incomplete")
        return missing

    def confirm_release(*, complete: bool = False, published: bool = False) -> dict:
        # GitHub can acknowledge a write before the release listing reflects it.
        # Retry reads only. A conflicting asset still fails immediately.
        for delay in (1, 2, 4, 8, 0):
            current = lookup()
            if current is not None:
                missing = verify_assets(current)
                if (not complete or not missing) and (not published or not current["draft"]):
                    return current
            if delay:
                time.sleep(delay)
        raise RuntimeError("GitHub did not confirm the expected release state")

    verify_tag(required=False)
    release = lookup()
    if release is None:
        prerelease = ["--prerelease"] if channel == "dev" else []
        gh("release", "create", tag, "--repo", repo, "--draft", "--target", commit,
           "--title", f"Gaslux {tag}", "--notes", f"Built and signed from commit {commit}.",
           *prerelease)
        release = confirm_release()
    missing = verify_assets(release)
    for path in assets:
        if path.name in missing:
            gh("release", "upload", tag, "--repo", repo, str(path))
    release = confirm_release(complete=True)
    verify_tag(required=not release["draft"])
    if release["draft"]:
        gh("release", "edit", tag, "--repo", repo, "--draft=false")
    release = confirm_release(complete=True, published=True)
    verify_tag(required=True)
    print(json.dumps({"tag": tag, "commit": commit, "release_id": release["id"], "assets": expected}))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", required=True)
    parser.add_argument("--tag", required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--channel", choices=("dev", "main"), required=True)
    parser.add_argument("assets", type=Path, nargs=3)
    args = parser.parse_args()
    ensure_release(args.repo, args.tag, args.commit, args.channel, args.assets)
