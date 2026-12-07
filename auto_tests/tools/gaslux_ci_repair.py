#!/usr/bin/env python3
"""Deterministic, fail-closed CI failure diagnosis and repair for dev PRs."""

from __future__ import annotations

import ast
import re
from typing import Callable

import gaslux_conflict_resolver as resolver

DEV_CI_WORKFLOW = ".github/workflows/gaslux-dev-autonomy-ci.yml"
REPAIR_PREFIX = "bot/gaslux-repair-"
MAX_LOG_BYTES = 65_536
TEST_FILE_RE = re.compile(r"auto_tests/tests/test_[a-z0-9_]{1,80}\.py\Z")
UNUSED_IMPORT_RE = re.compile(r"`([A-Za-z_][A-Za-z0-9_.]*)` imported but unused")


def classify_failure(
    *,
    mergeable_state: str | None = None,
    failed_jobs: list[str] | None = None,
    log_text: str = "",
    pr_paths: list[str] | set[str] = (),
    dev_ci_bytes: bytes | None = None,
) -> list[str]:
    """Classify deterministic, safe-to-repair CI or mergeability causes."""
    kinds: list[str] = []
    if mergeable_state in {"behind", "dirty"}:
        kinds.append("behind_or_conflict")

    lowered = log_text.lower()
    if (
        "would reformat" in lowered
        or "ruff format" in lowered
        or "ruff check" in lowered
        or "w291" in lowered
        or "w293" in lowered
        or "w292" in lowered
        or "f401" in lowered
        or "e302" in lowered
    ):
        kinds.append("ruff_format_or_lint")

    if dev_ci_bytes is not None:
        extracted = resolver._extract_workflow_tests(dev_ci_bytes)
        if extracted is not None:
            registered = set(extracted[1])
            for path in sorted(pr_paths):
                if TEST_FILE_RE.fullmatch(path) and path not in registered:
                    if "missing_test_registration" not in kinds:
                        kinds.append("missing_test_registration")

    if not kinds and failed_jobs:
        kinds.append("unrepairable")
    return kinds


def _clean_python_format(raw: bytes, log_text: str = "") -> bytes:
    text = raw.decode("utf-8")
    unused = set(UNUSED_IMPORT_RE.findall(log_text))
    lines = text.splitlines()
    cleaned_lines: list[str] = []
    for line in lines:
        stripped = line.rstrip(" \t")
        if unused:
            import_match = re.fullmatch(r"import\s+([A-Za-z_][A-Za-z0-9_.]*)", stripped)
            if import_match and import_match.group(1) in unused:
                continue
        cleaned_lines.append(stripped)
    out = "\n".join(cleaned_lines).rstrip("\n") + "\n"
    ast.parse(out)
    return out.encode("utf-8")


def _register_missing_tests(dev_ci_bytes: bytes, test_paths: list[str]) -> bytes | None:
    extracted = resolver._extract_workflow_tests(dev_ci_bytes)
    if extracted is None:
        return None
    head, items, tail = extracted
    merged = list(items)
    seen = set(merged)
    changed = False
    for path in sorted(test_paths):
        if TEST_FILE_RE.fullmatch(path) and path not in seen:
            merged.append(path)
            seen.add(path)
            changed = True
    if not changed:
        return None
    body = "\n".join(f"            {item}" for item in merged)
    return f"{head}{body}{tail}".encode("utf-8")


def repair_candidate(
    *,
    pr_files: dict[str, bytes | None],
    base_files: dict[str, bytes | None],
    live_files: dict[str, bytes | None],
    mergeable_state: str | None = None,
    failed_jobs: list[str] | None = None,
    log_text: str = "",
) -> dict:
    """Attempt deterministic repair of a failing dev candidate PR.

    Never weakens assertions, edits protected files, or bypasses checks.
    """
    paths = sorted(pr_files.keys())
    if any(not resolver.is_allowed_path(path) for path in paths):
        return {"repairable": False, "reason": "protected_path_in_pr", "updates": {}}

    kinds = classify_failure(
        mergeable_state=mergeable_state,
        failed_jobs=failed_jobs,
        log_text=log_text,
        pr_paths=paths,
        dev_ci_bytes=live_files.get(DEV_CI_WORKFLOW),
    )
    if not kinds or "unrepairable" in kinds:
        return {
            "repairable": False,
            "reason": "no_deterministic_repair",
            "kinds": kinds,
            "updates": {},
        }

    status, updates, strategies = resolver.resolve_patch_set(
        paths,
        base_bytes=base_files,
        live_bytes=live_files,
        source_bytes=pr_files,
    )
    if status == "conflict":
        return {
            "repairable": False,
            "reason": "conflict_unresolved",
            "kinds": kinds,
            "diagnostics": strategies,
            "updates": {},
        }

    repaired: dict[str, bytes | None] = dict(updates)
    applied: list[str] = []
    if status == "ready" and "behind_or_conflict" in kinds:
        applied.append("rebased_onto_live_dev")

    if "ruff_format_or_lint" in kinds:
        for path in paths:
            if not path.endswith(".py"):
                continue
            current = repaired.get(path, live_files.get(path))
            if current is None:
                continue
            try:
                formatted = _clean_python_format(current, log_text=log_text)
                resolver._validate_merged_bytes(path, formatted)
            except (UnicodeDecodeError, SyntaxError, resolver.ConflictResolutionError):
                return {
                    "repairable": False,
                    "reason": "format_repair_failed",
                    "kinds": kinds,
                    "updates": {},
                }
            if formatted != live_files.get(path):
                repaired[path] = formatted
        if "ruff_format_or_lint" not in applied:
            applied.append("ruff_format_or_lint")

    if "missing_test_registration" in kinds:
        dev_ci = live_files.get(DEV_CI_WORKFLOW)
        if dev_ci is not None:
            new_tests = [p for p in paths if TEST_FILE_RE.fullmatch(p) and repaired.get(p, live_files.get(p)) is not None]
            updated_ci = _register_missing_tests(dev_ci, new_tests)
            if updated_ci is not None:
                repaired[DEV_CI_WORKFLOW] = updated_ci
                applied.append("missing_test_registration")

    if not repaired:
        return {
            "repairable": False,
            "reason": "already_matches_live_dev" if status == "present" else "no_effective_change",
            "kinds": kinds,
            "updates": {},
        }

    return {
        "repairable": True,
        "kinds": kinds,
        "applied": applied,
        "strategies": strategies,
        "updates": repaired,
    }


def fetch_failed_job_logs(
    api: Callable[[str, str], object],
    run_id: int,
    attempt: int,
    *,
    fetch_raw: Callable[[str], bytes] | None = None,
) -> tuple[list[str], str]:
    """Return failing job names and bounded diagnostic text for one Actions run."""
    jobs_payload = api("GET", f"/actions/runs/{run_id}/attempts/{attempt}/jobs?per_page=100")
    failed_jobs: list[str] = []
    chunks: list[str] = []
    for job in jobs_payload.get("jobs", []):
        conclusion = job.get("conclusion")
        if conclusion in (None, "success"):
            continue
        name = str(job.get("name") or job.get("id") or "unknown")
        failed_jobs.append(name)
        if fetch_raw is not None and type(job.get("id")) is int:
            try:
                raw = fetch_raw(f"/actions/jobs/{job['id']}/logs")
                chunks.append(raw[-MAX_LOG_BYTES:].decode("utf-8", errors="ignore"))
            except OSError:
                continue
    return failed_jobs, "\n".join(chunks)[-MAX_LOG_BYTES:]
