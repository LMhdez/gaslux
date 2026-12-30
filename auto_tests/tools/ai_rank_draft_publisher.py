#!/usr/bin/env python3
"""Privileged but narrowly allowlisted Draft PR publisher (not a code executor).

This file MUST only be run from the trusted 'dev' push workflow publisher job.
The unprivileged Ollama job provides evidence + candidate artifact; no token
is supplied to inference.  This job does NOT run model-generated Python.
"""

from __future__ import annotations

import ast
import base64
import hashlib
import json
import os
import re
import urllib.error
import urllib.request
from pathlib import Path

REPO = "LMhdez/gaslux"
BASE = "dev"
TARGET = "auto_tests/tools/rank_capture_changes.py"
API_ROOT = f"https://api.github.com/repos/{REPO}"
REPORT = Path("evidence/ai-rank-repair.json")
CANDIDATE = Path("evidence/ai-rank-candidate.py")
COMMITTED = re.compile(r"^[0-9a-f]{40}$")
FAULT = "return sorted(changes, reverse=False, key=lambda item: item[0])"
FIXED = "return sorted(changes, reverse=True, key=lambda item: item[0])"


def sha256(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def validate_patch(before: bytes, after: bytes) -> None:
    """Allow ONLY the known noncritical ranking reversal in one return line."""
    old = before.decode("utf-8", errors="strict")
    new = after.decode("utf-8", errors="strict")
    if len(new) > 12000 or old == new or len(old.splitlines()) != len(new.splitlines()):
        raise ValueError("One short same-line-count Python change required")
    if old.count(FAULT) != 1 or new.count(FIXED) != 1:
        raise ValueError("Unexpected source/target regression")
    if new != old.replace(FAULT, FIXED, 1):
        raise ValueError("Candidate differs from single allowed correction")
    old_tree, new_tree = ast.parse(old), ast.parse(new)
    functions = [
        x for x in old_tree.body if isinstance(x, ast.FunctionDef) and x.name == "ranked_changes"
    ]
    if len(functions) != 1:
        raise ValueError("Ambiguous ranked_changes function")
    returns = [x for x in ast.walk(functions[0]) if isinstance(x, ast.Return)]
    if len(returns) != 1 or not isinstance(returns[0].value, ast.Call):
        raise ValueError("Ranking return is ambiguous or not a call")
    statement = old.splitlines()[returns[0].lineno - 1].strip()
    if statement != FAULT:
        raise ValueError("Changed line is not exact ranking return")
    if not any(
        isinstance(x, ast.FunctionDef) and x.name == "ranked_changes" for x in new_tree.body
    ):
        raise ValueError("Ranking function removed")


def validate_evidence(report: dict, candidate: bytes, git_sha: str) -> None:
    if not COMMITTED.fullmatch(git_sha):
        raise ValueError("Invalid initiating dev SHA")
    if set(report.keys()) < {
        "model",
        "target",
        "source_sha256",
        "simulated",
        "passed",
        "status",
        "baseline_red",
        "candidate_sha256",
        "attempts",
    }:
        raise ValueError("Missing mandatory worker evidence")
    attempts = report["attempts"]
    if not (
        report["model"] == "qwen3.5:9b"
        and report["target"] == TARGET
        and report["simulated"] is False
        and report["passed"] is True
        and report["baseline_red"] is True
        and report["status"] == "candidate_green"
        and isinstance(attempts, list)
        and 1 <= len(attempts) <= 2
        and attempts[-1].get("passed") is True
    ):
        raise ValueError("No valid genuine failing-baseline/repair evidence")
    if not isinstance(report["source_sha256"], str) or not re.fullmatch(
        r"^[0-9a-f]{64}$", report["source_sha256"]
    ):
        raise ValueError("Invalid original source SHA-256")
    if not re.fullmatch(r"^[0-9a-f]{64}$", report.get("candidate_sha256", "")):
        raise ValueError("Bad candidate SHA-256")
    if sha256(candidate) != report["candidate_sha256"]:
        raise ValueError("Candidate artifact hash mismatch")


def request_json(
    method: str, route: str, payload: dict | None = None, *, allow_missing: bool = False
) -> dict | None:
    if not route.startswith("/") or "://" in route:
        raise ValueError("Only repository-scoped REST routes allowed")
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        API_ROOT + route,
        data=data,
        method=method,
        headers={
            "Authorization": "Bearer " + os.environ["GH_TOKEN"],
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            **({"Content-Type": "application/json"} if payload is not None else {}),
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as response:
            raw = response.read()
            if not raw:
                return {}  # GitHub DELETE returns HTTP 204 with no JSON body.
            value = json.loads(raw)
            if not isinstance(value, dict):
                raise ValueError("GitHub REST returned a non-object")
            return value
    except urllib.error.HTTPError as exc:
        if allow_missing and exc.code == 404:
            return None
        raise RuntimeError(f"GitHub {method} {route} returned HTTP {exc.code}") from exc


def decode_file_content(response: dict, description: str) -> bytes:
    if response.get("encoding") != "base64" or not isinstance(response.get("content"), str):
        raise ValueError(f"{description} is not a base64 GitHub file response")
    try:
        return base64.b64decode("".join(response["content"].split()), validate=True)
    except (ValueError, TypeError) as exc:
        raise ValueError(f"{description} has invalid base64 content") from exc


def verify_candidate_commit(base_sha: str, branch: str, commit_sha: str, candidate: bytes) -> None:
    if not COMMITTED.fullmatch(commit_sha):
        raise ValueError("Invalid candidate commit SHA")
    branch_ref = request_json("GET", f"/git/ref/heads/{branch}")
    if branch_ref.get("object", {}).get("sha") != commit_sha:
        raise RuntimeError("Proposal branch no longer points at the candidate commit")

    commit = request_json("GET", f"/git/commits/{commit_sha}")
    parents = commit.get("parents")
    if (
        commit.get("sha") != commit_sha
        or not isinstance(parents, list)
        or len(parents) != 1
        or parents[0].get("sha") != base_sha
    ):
        raise RuntimeError("Candidate commit does not have the exact expected parent")

    comparison = request_json("GET", f"/compare/{base_sha}...{commit_sha}")
    commits = comparison.get("commits")
    files = comparison.get("files")
    if (
        comparison.get("status") != "ahead"
        or comparison.get("ahead_by") != 1
        or comparison.get("behind_by") != 0
        or comparison.get("merge_base_commit", {}).get("sha") != base_sha
        or not isinstance(commits, list)
        or len(commits) != 1
        or commits[0].get("sha") != commit_sha
        or commits[0].get("parents", [{}])[0].get("sha") != base_sha
        or not isinstance(files, list)
        or len(files) != 1
    ):
        raise RuntimeError("Candidate branch history or complete diff is not the expected one")
    changed = files[0]
    patch = changed.get("patch")
    changed_lines = (
        [line[1:].strip() for line in patch.splitlines() if line.startswith(("+", "-"))]
        if isinstance(patch, str)
        else []
    )
    if (
        changed.get("filename") != TARGET
        or changed.get("status") != "modified"
        or changed.get("additions") != 1
        or changed.get("deletions") != 1
        or changed_lines != [FAULT, FIXED]
    ):
        raise RuntimeError("Candidate commit diff is not the exact allowed single-line change")

    committed_file = request_json("GET", f"/contents/{TARGET}?ref={commit_sha}")
    if decode_file_content(committed_file, "Candidate commit file") != candidate:
        raise RuntimeError("Candidate commit file content differs from the validated artifact")
    branch_ref = request_json("GET", f"/git/ref/heads/{branch}")
    if branch_ref.get("object", {}).get("sha") != commit_sha:
        raise RuntimeError("Proposal branch moved while its commit was being verified")


def verify_draft_pr(pr: dict, branch: str, base_sha: str, commit_sha: str) -> None:
    head = pr.get("head")
    base = pr.get("base")
    if (
        not isinstance(head, dict)
        or head.get("ref") != branch
        or head.get("sha") != commit_sha
        or not isinstance(head.get("repo"), dict)
        or head["repo"].get("full_name") != REPO
        or not isinstance(base, dict)
        or base.get("ref") != BASE
        or base.get("sha") != base_sha
        or not isinstance(base.get("repo"), dict)
        or base["repo"].get("full_name") != REPO
        or pr.get("draft") is not True
    ):
        raise RuntimeError("Draft PR does not point at the verified candidate and base")


def main() -> None:
    if (
        os.environ.get("GITHUB_EVENT_NAME") != "push"
        or (os.environ.get("GITHUB_REF") != "refs/heads/dev")
        or os.environ.get("GITHUB_REPOSITORY") != REPO
    ):
        raise RuntimeError("Publisher may only run on trusted dev pushes")
    sha = os.environ["GITHUB_SHA"]
    report = json.loads(REPORT.read_text(encoding="utf-8"))
    candidate = CANDIDATE.read_bytes()
    validate_evidence(report, candidate, sha)

    # Re-fetch base ref before content and again before any write. A stale
    # worker result must not be published against a newly advanced dev.
    ref = request_json("GET", f"/git/ref/heads/{BASE}")
    if ref["object"]["sha"] != sha:
        raise RuntimeError("dev advanced since worker start: fail closed")
    encoded = request_json("GET", f"/contents/{TARGET}?ref={sha}")
    if not isinstance(encoded.get("sha"), str) or not COMMITTED.fullmatch(encoded["sha"]):
        raise ValueError("GitHub did not return the exact base blob identity")
    base_content = decode_file_content(encoded, "Base file")
    if sha256(base_content) != report["source_sha256"]:
        raise RuntimeError("Worker source digest does not match exact dev base")
    validate_patch(base_content, candidate)
    latest = request_json("GET", f"/git/ref/heads/{BASE}")
    if latest["object"]["sha"] != sha:
        raise RuntimeError("dev moved during publisher validation")
    branch = f"bot/ai-rank-repair-{sha}"
    if request_json("GET", f"/git/ref/heads/{branch}", allow_missing=True):
        raise RuntimeError(f"Proposal branch {branch} already exists; inspect branch and PR")

    created_ref = request_json(
        "POST",
        "/git/refs",
        {
            "ref": f"refs/heads/{branch}",
            "sha": sha,
        },
    )
    if (
        created_ref.get("ref") != f"refs/heads/{branch}"
        or created_ref.get("object", {}).get("sha") != sha
    ):
        raise RuntimeError("GitHub did not create the proposal ref at the exact base SHA")
    branch_ref = request_json("GET", f"/git/ref/heads/{branch}")
    if branch_ref.get("object", {}).get("sha") != sha:
        raise RuntimeError("Proposal ref moved before the candidate update")
    try:
        update = request_json(
            "PUT",
            f"/contents/{TARGET}",
            {
                "message": "fix(observer): propose locally generated ranking correction",
                "content": base64.b64encode(candidate).decode("ascii"),
                "sha": encoded["sha"],
                "branch": branch,
            },
        )
        created_commit = update.get("commit", {}).get("sha")
        if not created_commit or not COMMITTED.fullmatch(created_commit):
            raise RuntimeError("GitHub did not return the candidate commit identity")
    except Exception:
        print(f"File update failed or was uncertain; inspect proposal branch {branch} manually")
        raise
    try:
        verify_candidate_commit(sha, branch, created_commit, candidate)
        latest = request_json("GET", f"/git/ref/heads/{BASE}")
        if latest["object"]["sha"] != sha:
            raise RuntimeError("dev moved before Draft PR creation")
    except Exception:
        print(f"Candidate verification failed; inspect proposal branch {branch} manually")
        raise
    try:
        pr = request_json(
            "POST",
            "/pulls",
            {
                "head": f"{REPO.split('/')[0]}:{branch}",
                "base": BASE,
                "draft": True,
                "maintainer_can_modify": False,
                "title": "fix(observer): proposed bounded AI ranking repair",
                "body": (
                    "Generated by Qwen3.5 9B on a GitHub-hosted CPU runner, no API credits. "
                    "The unprivileged worker observed RED before the patch and GREEN after. "
                    "The trusted separate publisher independently revalidated the exact "
                    "base SHA, candidate commit parent, branch ref, complete one-file diff "
                    "and candidate file bytes. "
                    "DRAFT ONLY. Exact-head CI and independent Safety review required; "
                    "no automatic merge, installer/disk/boot authority or release promotion."
                ),
            },
        )
        verify_draft_pr(pr, branch, sha, created_commit)
        pr_number = pr.get("number")
        if not isinstance(pr_number, int) or pr_number <= 0:
            raise RuntimeError("GitHub did not return the candidate Draft PR number")
        current_pr = request_json("GET", f"/pulls/{pr_number}")
        verify_draft_pr(current_pr, branch, sha, created_commit)
        if current_pr.get("number") != pr_number:
            raise RuntimeError("GitHub PR readback returned a different PR number")
        latest_ref = request_json("GET", f"/git/ref/heads/{branch}")
        latest_base = request_json("GET", f"/git/ref/heads/{BASE}")
        if (
            latest_ref.get("object", {}).get("sha") != created_commit
            or latest_base.get("object", {}).get("sha") != sha
        ):
            raise RuntimeError("Proposal ref or dev base moved during Draft PR creation")
        url = current_pr.get("html_url")
        if not isinstance(url, str) or url != f"https://github.com/{REPO}/pull/{pr_number}":
            raise RuntimeError("GitHub returned an unexpected Draft PR URL")
        print("Created Draft PR:", url)
    except Exception:
        print(f"PR creation failed or was uncertain; inspect proposal branch {branch} manually")
        raise


if __name__ == "__main__":
    main()
