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
TEST_FILE_RE = re.compile(r"auto_tests/(?:tests/)?test_[a-z0-9_]{1,80}\.py\Z")
SAFE_SHELL_CHECK_RE = re.compile(r"assets/live/(?:libertix-[a-z0-9_-]{1,64}|configure-target-arch)\.sh\Z")


def _extract_workflow_shell_checks(dev_ci_bytes: bytes) -> list[str] | None:
    extracted = resolver._extract_workflow_tests(dev_ci_bytes)
    if extracted is None:
        return None
    split = resolver._split_workflow_head(extracted[0])
    if split is None:
        return None
    checks: list[str] = []
    for line in split[1]:
        if line.startswith("bash -n "):
            checks.append(line.removeprefix("bash -n ").strip())
    return checks


def _register_missing_shell_checks(dev_ci_bytes: bytes, sh_paths: list[str]) -> bytes | None:
    extracted = resolver._extract_workflow_tests(dev_ci_bytes)
    if extracted is None:
        return None
    head, items, tail = extracted
    split = resolver._split_workflow_head(head)
    if split is None:
        return None
    pre, sh_lines, post = split
    if not sh_lines:
        return None
    merged = list(sh_lines)
    seen = set(merged)
    changed = False
    for path in sorted(sh_paths):
        entry = f"bash -n {path}"
        if SAFE_SHELL_CHECK_RE.fullmatch(path) and entry not in seen:
            merged.append(entry)
            seen.add(entry)
            changed = True
    if not changed:
        return None
    sh_block = "".join(f"          {item}\n" for item in merged)
    body = "\n".join(f"            {item}" for item in items)
    return f"{pre}{sh_block}{post}{body}{tail}".encode("utf-8")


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
    ):
        kinds.append("ruff_format_or_lint")

    if any(code in lowered for code in ("e302", "e303", "e305")):
        kinds.append("ruff_blank_lines")

    if dev_ci_bytes is not None:
        extracted = resolver._extract_workflow_tests(dev_ci_bytes)
        if extracted is not None:
            registered = set(extracted[1])
            for path in sorted(pr_paths):
                if TEST_FILE_RE.fullmatch(path) and path not in registered:
                    if "missing_test_registration" not in kinds:
                        kinds.append("missing_test_registration")
        sh_registered = _extract_workflow_shell_checks(dev_ci_bytes)
        if sh_registered is not None:
            sh_set = set(sh_registered)
            for path in sorted(pr_paths):
                if SAFE_SHELL_CHECK_RE.fullmatch(path) and path not in sh_set:
                    if "missing_shell_check_registration" not in kinds:
                        kinds.append("missing_shell_check_registration")

    if any(
        token in lowered
        for token in ("crlf", "carriage return", "\\r\\n", "$'\\r'", "syntax error: unexpected end of file")
    ):
        kinds.append("crlf_line_endings")

    if not kinds and failed_jobs:
        kinds.append("unrepairable")
    return kinds


def _clean_python_format(raw: bytes) -> bytes:
    text = raw.decode("utf-8").replace("\r\n", "\n")
    out = "\n".join(line.rstrip(" \t") for line in text.splitlines()).rstrip("\n") + "\n"
    if ast.dump(ast.parse(text)) != ast.dump(ast.parse(out)):
        raise resolver.ConflictResolutionError("Formatting repair changed Python semantics")
    return out.encode("utf-8")


def _normalize_top_level_blank_lines(raw: bytes) -> bytes:
    """Normalize blank lines around top-level defs/classes (E302/E303/E305) with AST proof."""
    text = raw.decode("utf-8").replace("\r\n", "\n")
    tree = ast.parse(text)
    lines = text.splitlines()
    if not tree.body or not lines:
        return raw

    def _start_line(node: ast.stmt) -> int:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and node.decorator_list:
            return min(d.lineno for d in node.decorator_list)
        return node.lineno

    def _is_def_or_class(node: ast.stmt) -> bool:
        return isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))

    insert_at: dict[int, int] = {}
    for prev, curr in zip(tree.body, tree.body[1:]):
        if not (_is_def_or_class(prev) or _is_def_or_class(curr)):
            continue
        prev_end = getattr(prev, "end_lineno", prev.lineno)
        curr_start = _start_line(curr)
        gap_lines = lines[prev_end : curr_start - 1]
        if any(line.strip() for line in gap_lines):
            # Comments sit between statements; avoid shifting comment association.
            continue
        insert_at[prev_end] = curr_start - 1

    out_lines: list[str] = []
    idx = 0
    while idx < len(lines):
        out_lines.append(lines[idx])
        line_no = idx + 1
        if line_no in insert_at:
            out_lines.extend(["", ""])
            idx = insert_at[line_no]
            continue
        idx += 1

    out = "\n".join(out_lines).rstrip("\n") + "\n"
    if ast.dump(ast.parse(text)) != ast.dump(ast.parse(out)):
        raise resolver.ConflictResolutionError("Blank-line repair changed Python semantics")
    return out.encode("utf-8")


def _clean_crlf(raw: bytes) -> bytes:
    return raw.replace(b"\r\n", b"\n")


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
        formatted_any = False
        for path in paths:
            if not path.endswith(".py"):
                continue
            current = repaired.get(path, live_files.get(path))
            if current is None:
                continue
            try:
                formatted = _clean_python_format(current)
                resolver._validate_merged_bytes(path, formatted)
            except (UnicodeDecodeError, SyntaxError, resolver.ConflictResolutionError):
                return {
                    "repairable": False,
                    "reason": "format_repair_failed",
                    "kinds": kinds,
                    "updates": {},
                }
            formatted_any |= formatted != current
            if formatted != live_files.get(path):
                repaired[path] = formatted
        if formatted_any:
            applied.append("ruff_format_or_lint")

    if "ruff_blank_lines" in kinds:
        normalized_any = False
        for path in paths:
            if not path.endswith(".py"):
                continue
            current = repaired.get(path, live_files.get(path))
            if current is None:
                continue
            try:
                normalized = _normalize_top_level_blank_lines(current)
                resolver._validate_merged_bytes(path, normalized)
            except (UnicodeDecodeError, SyntaxError, resolver.ConflictResolutionError):
                return {
                    "repairable": False,
                    "reason": "blank_line_repair_failed",
                    "kinds": kinds,
                    "updates": {},
                }
            normalized_any |= normalized != current
            if normalized != live_files.get(path):
                repaired[path] = normalized
        if normalized_any:
            applied.append("ruff_blank_lines")

    if "crlf_line_endings" in kinds:
        cleaned_any = False
        for path in paths:
            if not path.endswith((".py", ".sh")):
                continue
            current = repaired.get(path, live_files.get(path))
            if current is None or b"\r\n" not in current:
                continue
            cleaned = _clean_crlf(current)
            try:
                resolver._validate_merged_bytes(path, cleaned)
            except (UnicodeDecodeError, SyntaxError, resolver.ConflictResolutionError):
                return {
                    "repairable": False,
                    "reason": "crlf_repair_failed",
                    "kinds": kinds,
                    "updates": {},
                }
            if cleaned != current:
                cleaned_any = True
                if cleaned != live_files.get(path):
                    repaired[path] = cleaned
        if cleaned_any:
            applied.append("crlf_line_endings")

    if "missing_test_registration" in kinds:
        dev_ci = repaired.get(DEV_CI_WORKFLOW) or live_files.get(DEV_CI_WORKFLOW)
        if dev_ci is not None:
            new_tests = [p for p in paths if TEST_FILE_RE.fullmatch(p) and repaired.get(p, live_files.get(p)) is not None]
            updated_ci = _register_missing_tests(dev_ci, new_tests)
            if updated_ci is not None:
                repaired[DEV_CI_WORKFLOW] = updated_ci
                applied.append("missing_test_registration")

    if "missing_shell_check_registration" in kinds:
        dev_ci = repaired.get(DEV_CI_WORKFLOW) or live_files.get(DEV_CI_WORKFLOW)
        if dev_ci is not None:
            new_sh = [p for p in paths if SAFE_SHELL_CHECK_RE.fullmatch(p) and repaired.get(p, live_files.get(p)) is not None]
            updated_ci = _register_missing_shell_checks(dev_ci, new_sh)
            if updated_ci is not None:
                repaired[DEV_CI_WORKFLOW] = updated_ci
                applied.append("missing_shell_check_registration")

    if not repaired or not applied:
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
        if conclusion in (None, "success", "skipped", "neutral"):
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
