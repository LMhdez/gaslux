#!/usr/bin/env python3
"""Deterministic, fail-closed conflict resolution for non-writer dev candidates."""

from __future__ import annotations

import ast
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

MAX_FILE_BYTES = 262_144
DEV_CI_WORKFLOW = ".github/workflows/gaslux-dev-autonomy-ci.yml"
PATH_RE = re.compile(r"[A-Za-z0-9_./-]{1,256}\Z")
PROTECTED_PREFIXES = (
    ".github/workflows/gaslux-agent-",
    "schemas/",
    "Pages/",
    "Models/",
    "BootGuardian/",
)
PROTECTED_FILES = frozenset({
    "AGENTS.md",
    "AI_POLICY.md",
    "LICENSE",
    "Libertix.csproj",
    "Libertix.sln",
    "Libertix.Tests/Libertix.Tests.csproj",
    "release-config.json",
})
FORBIDDEN_AUTHORITY_KEYS = frozenset({
    "installationAuthorized",
    "releaseEligible",
    "sourceAuthenticityVerified",
    "writeAuthorized",
    "merge_authorized",
})
PRODUCT_CODE_PREFIXES = (
    "Installation/",
    "Scripts/",
    "Libertix.Tests/",
    "PowerShell.Tests/",
    "assets/live/",
    "auto_tests/",
)
CS_FORBIDDEN_LITERAL_RE = re.compile(
    r"\b(?:installationAuthorized|releaseEligible|BypassPreflight)\s*=\s*true\b",
    re.IGNORECASE,
)


class ConflictResolutionError(ValueError):
    """Raised when a conflict cannot be safely resolved deterministically."""


def is_allowed_path(path: str) -> bool:
    if not PATH_RE.fullmatch(path) or ".." in path.split("/") or path.startswith("/"):
        return False
    if path in PROTECTED_FILES or any(path.startswith(p) for p in PROTECTED_PREFIXES):
        return False
    if path.endswith((".psd1", ".xaml", ".csproj", ".sln")):
        return False
    if path.endswith((".cs", ".ps1", ".psm1")):
        return any(path.startswith(p) for p in PRODUCT_CODE_PREFIXES)
    return True


def _check_python_safety(raw: bytes, path: str) -> None:
    tree = ast.parse(raw.decode("utf-8"))
    if path.startswith("assets/live/"):
        for node in ast.walk(tree):
            if isinstance(node, ast.Dict):
                for key, value in zip(node.keys, node.values):
                    if (
                        isinstance(key, ast.Constant)
                        and key.value in FORBIDDEN_AUTHORITY_KEYS
                        and not (isinstance(value, ast.Constant) and value.value is False)
                    ):
                        raise ConflictResolutionError(
                            f"Refusing non-false authority literal {key.value!r} in {path}"
                        )


def _check_balanced_braces(text: str, path: str) -> None:
    depth = 0
    for ch in text:
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth < 0:
                raise ConflictResolutionError(f"Unbalanced closing brace in {path}")
    if depth != 0:
        raise ConflictResolutionError(f"Unbalanced braces in {path}")


def _validate_merged_bytes(path: str, raw: bytes) -> None:
    if len(raw) > MAX_FILE_BYTES:
        raise ConflictResolutionError(f"Merged output exceeds byte bound for {path}")
    if b"\x00" in raw:
        raise ConflictResolutionError(f"NUL byte in {path}")
    if path.endswith(".py"):
        _check_python_safety(raw, path)
    elif path.endswith(".json"):
        json.loads(raw.decode("utf-8"))
    elif path.endswith(".cs"):
        text = raw.decode("utf-8")
        if not text.strip():
            raise ConflictResolutionError(f"Empty C# file: {path}")
        if CS_FORBIDDEN_LITERAL_RE.search(text):
            raise ConflictResolutionError(f"Forbidden authority literal in {path}")
        _check_balanced_braces(text, path)
    elif path.endswith((".ps1", ".psm1")):
        text = raw.decode("utf-8")
        if not text.strip():
            raise ConflictResolutionError(f"Empty PowerShell file: {path}")
        _check_balanced_braces(text, path)
    elif path.endswith(".sh"):
        with tempfile.TemporaryDirectory(prefix="gaslux-sh-check-") as td:
            target = Path(td) / "check.sh"
            target.write_bytes(raw)
            res = subprocess.run(
                ["bash", "-n", str(target)],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=10,
            )
            if res.returncode != 0:
                raise ConflictResolutionError(f"Merged shell script failed bash -n: {path}")


def _stmt_key(node: ast.stmt) -> str | None:
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        return f"def:{node.name}"
    if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
        return f"assign:{node.targets[0].id}"
    return None


def _stmt_dump(node: ast.stmt) -> str:
    return ast.dump(node, include_attributes=False)


def _resolve_python_ast_append(path: str, base: bytes, live: bytes, source: bytes) -> bytes | None:
    """Merge disjoint top-level Python definitions added relative to base."""
    try:
        base_text = base.decode("utf-8")
        live_text = live.decode("utf-8")
        src_text = source.decode("utf-8")
        base_mod = ast.parse(base_text)
        live_mod = ast.parse(live_text)
        src_mod = ast.parse(src_text)
    except (UnicodeDecodeError, SyntaxError):
        return None

    base_count = len(base_mod.body)
    if len(live_mod.body) < base_count or len(src_mod.body) < base_count:
        return None
    for idx in range(base_count):
        if _stmt_dump(base_mod.body[idx]) != _stmt_dump(src_mod.body[idx]):
            return None
        if _stmt_dump(base_mod.body[idx]) != _stmt_dump(live_mod.body[idx]):
            return None

    live_by_key: dict[str, ast.stmt] = {}
    for stmt in live_mod.body:
        key = _stmt_key(stmt)
        if key:
            live_by_key[key] = stmt

    src_lines = src_text.splitlines(keepends=True)
    to_append: list[str] = []
    for stmt in src_mod.body[base_count:]:
        key = _stmt_key(stmt)
        if key is None:
            return None
        existing = live_by_key.get(key)
        if existing is not None:
            if _stmt_dump(existing) == _stmt_dump(stmt):
                continue
            return None
        start = stmt.lineno - 1
        if getattr(stmt, "decorator_list", None):
            start = min(d.lineno - 1 for d in stmt.decorator_list)
        end = stmt.end_lineno
        if end is None:
            return None
        snippet = "".join(src_lines[start:end]).rstrip("\n") + "\n"
        to_append.append(snippet)

    if not to_append:
        return live
    merged_text = live_text.rstrip("\n") + "\n\n\n" + "\n\n".join(to_append)
    if not merged_text.endswith("\n"):
        merged_text += "\n"
    return merged_text.encode("utf-8")


def _extract_workflow_tests(raw: bytes) -> tuple[str, list[str], str] | None:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    head, marker, tail = text.partition("tests=(\n")
    if not marker:
        return None
    body, end_marker, rest = tail.partition("\n          )")
    if not end_marker:
        return None
    items = [line.strip() for line in body.splitlines() if line.strip()]
    return head + marker, items, end_marker + rest


def _split_workflow_head(head: str) -> tuple[str, list[str], str] | None:
    lines = head.splitlines(keepends=True)
    start = next((idx for idx, line in enumerate(lines) if line.lstrip().startswith("bash -n ")), None)
    if start is None:
        return head, [], ""
    end = start
    while end < len(lines) and lines[end].lstrip().startswith("bash -n "):
        end += 1
    checks = [line.strip() for line in lines[start:end] if line.strip()]
    return "".join(lines[:start]), checks, "".join(lines[end:])


def _resolve_dev_ci_workflow(base: bytes, live: bytes, source: bytes) -> bytes | None:
    parsed = (_extract_workflow_tests(base), _extract_workflow_tests(live), _extract_workflow_tests(source))
    if any(p is None for p in parsed):
        return None
    (b_head, b_items, b_tail), (l_head, l_items, l_tail), (s_head, s_items, s_tail) = parsed  # type: ignore[misc]
    if b_tail != l_tail or b_tail != s_tail:
        return None
    b_split, l_split, s_split = (
        _split_workflow_head(b_head),
        _split_workflow_head(l_head),
        _split_workflow_head(s_head),
    )
    if b_split is None or l_split is None or s_split is None:
        return None
    (b_pre, b_sh, b_post), (l_pre, l_sh, l_post), (s_pre, s_sh, s_post) = b_split, l_split, s_split
    if b_pre != l_pre or b_pre != s_pre or b_post != l_post or b_post != s_post:
        return None
    if not set(b_sh) <= set(l_sh) or not set(b_sh) <= set(s_sh):
        return None
    if not set(b_items) <= set(l_items) or not set(b_items) <= set(s_items):
        return None
    merged_sh = list(l_sh)
    seen_sh = set(merged_sh)
    for item in s_sh:
        if item not in seen_sh:
            merged_sh.append(item)
            seen_sh.add(item)
    merged_items = list(l_items)
    seen = set(merged_items)
    for item in s_items:
        if item not in seen:
            merged_items.append(item)
            seen.add(item)
    sh_block = "".join(f"          {item}\n" for item in merged_sh)
    body = "\n".join(f"            {item}" for item in merged_items)
    return f"{l_pre}{sh_block}{l_post}{body}{l_tail}".encode("utf-8")


def _sandbox_merge_file(base: bytes, live: bytes, source: bytes) -> bytes | None:
    """Run sandboxed git merge-file -p on text files; return None on any conflict."""
    if b"\x00" in base or b"\x00" in live or b"\x00" in source:
        return None
    with tempfile.TemporaryDirectory(prefix="gaslux-merge-") as td:
        root = Path(td)
        home = root / "home"
        home.mkdir()
        ours_p, base_p, theirs_p = root / "ours", root / "base", root / "theirs"
        ours_p.write_bytes(live)
        base_p.write_bytes(base)
        theirs_p.write_bytes(source)
        local_git = shutil.which("git") if os.name == "nt" else "/usr/bin/git"
        if not local_git:
            return None
        env = {
            "PATH": "/usr/bin:/bin",
            "HOME": str(home),
            "XDG_CONFIG_HOME": str(home),
            "LANG": "C",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_TERMINAL_PROMPT": "0",
        }
        if os.name == "nt":
            env["SYSTEMROOT"] = os.environ.get("SYSTEMROOT", "C:\\Windows")
        cmd = [
            local_git,
            "merge-file",
            "-p",
            "--diff3",
            str(ours_p),
            str(base_p),
            str(theirs_p),
        ]
        if Path("/usr/bin/prlimit").is_file():
            cmd = [
                "/usr/bin/prlimit",
                "--as=536870912",
                "--cpu=10",
                "--nofile=64",
                f"--fsize={MAX_FILE_BYTES + 1024}",
                "--",
                *cmd,
            ]
        try:
            proc = subprocess.run(cmd, cwd=root, env=env, stdin=subprocess.DEVNULL,
                                  capture_output=True, timeout=15)
        except (OSError, subprocess.TimeoutExpired):
            return None
        if proc.returncode != 0:
            return None
        merged = proc.stdout
        if len(merged) > MAX_FILE_BYTES:
            return None
        if b"<<<<<<<" in merged or b"=======" in merged or b">>>>>>>" in merged:
            return None
        return merged


def resolve_file(path: str, base: bytes | None, live: bytes | None, source: bytes | None) -> tuple[str, bytes | None]:
    """Resolve one file across (base, live, source).

    Returns (strategy, resulting_bytes_or_None_for_delete).
    Raises ConflictResolutionError when the change is unsafe or unresolvable.
    """
    if not is_allowed_path(path):
        raise ConflictResolutionError(f"Path not eligible for automatic conflict resolution: {path}")
    for label, content in (("base", base), ("live", live), ("source", source)):
        if content is not None and len(content) > MAX_FILE_BYTES:
            raise ConflictResolutionError(f"{label} exceeds size limit for {path}")

    if live == source:
        return "present", live
    if live == base:
        if source is not None:
            _validate_merged_bytes(path, source)
        return "clean", source
    if source == base:
        return "unchanged", live
    if base is None or live is None or source is None:
        raise ConflictResolutionError(f"Cannot 3-way merge creation/deletion conflict at {path}")

    merged: bytes | None = None
    strategy = ""
    if path == DEV_CI_WORKFLOW:
        merged = _resolve_dev_ci_workflow(base, live, source)
        strategy = "resolved_workflow"
    if merged is None and path.endswith(".py"):
        merged = _resolve_python_ast_append(path, base, live, source)
        strategy = "resolved_ast"
    if merged is None:
        merged = _sandbox_merge_file(base, live, source)
        strategy = "resolved_three_way"
    if merged is None:
        raise ConflictResolutionError(f"Unresolvable 3-way conflict in {path}")
    _validate_merged_bytes(path, merged)
    return strategy, merged


def resolve_patch_set(
    paths: list[str] | set[str],
    *,
    base_bytes: dict[str, bytes | None],
    live_bytes: dict[str, bytes | None],
    source_bytes: dict[str, bytes | None],
) -> tuple[str, dict[str, bytes | None], dict[str, str]]:
    """Resolve a set of paths against current dev bytes.

    Returns (status, resolved_updates, strategies_by_path) where status is one of:
    'present', 'ready', 'conflict'.
    """
    updates: dict[str, bytes | None] = {}
    strategies: dict[str, str] = {}
    for path in sorted(paths):
        try:
            strategy, result = resolve_file(
                path,
                base_bytes.get(path),
                live_bytes.get(path),
                source_bytes.get(path),
            )
        except ConflictResolutionError as exc:
            return "conflict", {}, {path: str(exc)}
        strategies[path] = strategy
        if result != live_bytes.get(path):
            updates[path] = result
    if not updates:
        return "present", {}, strategies
    return "ready", updates, strategies
