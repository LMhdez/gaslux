"""Read-only, regular-file GPT comparison derived from #259/#272.

This does not launch QEMU, create an export, prove chronology or authenticate
the source of either file. Both snapshots are local diagnostic observations.
"""

from __future__ import annotations

import hashlib
import os
import stat
from dataclasses import dataclass
from pathlib import Path

from libertix_disk_identity_gate import (
    DiskIdentityError,
    assert_snapshot_matches,
    inspect_gpt_fd,
    read_header,
)

_MAX_BYTES = 512 * 1024 * 1024


class GptSnapshotRefused(ValueError):
    """Local identity, GPT or comparison could not be established."""


def _require(condition: bool, code: str) -> None:
    if not condition:
        raise GptSnapshotRefused(code)


def _identity(st: os.stat_result) -> tuple[int, ...]:
    return (
        st.st_dev,
        st.st_ino,
        st.st_size,
        st.st_mtime_ns,
        st.st_ctime_ns,
        st.st_nlink,
        st.st_mode,
        st.st_uid,
    )


@dataclass(frozen=True)
class HostGptCapture:
    path: Path
    workspace: Path
    identity: tuple[int, ...]
    snapshot: dict
    gpt_sha256: str


def capture_host_gpt(path: Path, workspace: Path) -> HostGptCapture:
    """Observe a named owned regular file, using one pinned read-only FD."""
    _require(
        isinstance(path, Path)
        and isinstance(workspace, Path)
        and path.is_absolute()
        and workspace.is_absolute()
        and path.parent == workspace
        and path.name in ("host.raw", "immediate.raw")
        and hasattr(os, "O_NOFOLLOW")
        and hasattr(os, "O_DIRECTORY"),
        "PATH_UNSAFE",
    )
    try:
        parent = workspace.lstat()
        _require(
            stat.S_ISDIR(parent.st_mode)
            and not workspace.is_symlink()
            and workspace.resolve(strict=True) == workspace
            and parent.st_uid == os.getuid()
            and parent.st_mode & 0o077 == 0,
            "WORKSPACE_UNSAFE",
        )
        root_fd = os.open(workspace, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            _require(_identity(parent) == _identity(os.fstat(root_fd)), "WORKSPACE_CHANGED")
            before = os.stat(path.name, dir_fd=root_fd, follow_symlinks=False)
            _require(
                stat.S_ISREG(before.st_mode)
                and before.st_uid == os.getuid()
                and before.st_nlink == 1
                and 68 * 512 <= before.st_size <= _MAX_BYTES
                and before.st_size % 512 == 0,
                "FILE_UNSAFE",
            )
            fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=root_fd)
            try:
                opened = os.fstat(fd)
                _require(_identity(before) == _identity(opened), "FILE_CHANGED")
                snapshot = inspect_gpt_fd(fd, logical_sector_size=512)
                sectors = opened.st_size // 512
                first = read_header(fd, 512, 1, sectors)
                last = read_header(fd, 512, sectors - 1, sectors)
                digest = hashlib.sha256()
                for block in (
                    first["header_bytes"],
                    first["entries"],
                    last["header_bytes"],
                    last["entries"],
                ):
                    digest.update(block)
                _require(
                    _identity(before)
                    == _identity(os.fstat(fd))
                    == _identity(os.stat(path.name, dir_fd=root_fd, follow_symlinks=False)),
                    "FILE_CHANGED",
                )
                _require(
                    _identity(parent)
                    == _identity(os.fstat(root_fd))
                    == _identity(workspace.lstat()),
                    "WORKSPACE_CHANGED",
                )
                return HostGptCapture(
                    path, workspace, _identity(before), snapshot, digest.hexdigest()
                )
            finally:
                os.close(fd)
        finally:
            os.close(root_fd)
    except GptSnapshotRefused:
        raise
    except (OSError, ValueError, DiskIdentityError) as exc:
        raise GptSnapshotRefused("OBSERVATION_INCOMPLETE") from exc


def compare_immediate(baseline: HostGptCapture, immediate: Path) -> dict:
    """Refuse stale identity or differing GPT without claiming fresh export."""
    _require(
        type(baseline) is HostGptCapture
        and baseline.path.name == "host.raw"
        and isinstance(immediate, Path)
        and immediate.name == "immediate.raw"
        and immediate.parent == baseline.workspace,
        "BASELINE_INVALID",
    )
    original = capture_host_gpt(baseline.path, baseline.workspace)
    _require(
        original.identity == baseline.identity and original.gpt_sha256 == baseline.gpt_sha256,
        "BASELINE_CHANGED",
    )
    current = capture_host_gpt(immediate, baseline.workspace)
    _require(current.identity[:2] != baseline.identity[:2], "STALE_BASELINE_REUSED")
    final = capture_host_gpt(baseline.path, baseline.workspace)
    _require(
        final.identity == baseline.identity and final.gpt_sha256 == baseline.gpt_sha256,
        "BASELINE_CHANGED",
    )
    try:
        assert_snapshot_matches(baseline.snapshot, current.snapshot)
    except (ValueError, DiskIdentityError) as exc:
        raise GptSnapshotRefused("GPT_MISMATCH") from exc
    _require(current.gpt_sha256 == baseline.gpt_sha256, "GPT_BYTES_MISMATCH")
    return {
        "gptBytesMatch": True,
        "distinctLocalFilesObserved": True,
        "freshExportAuthenticated": False,
        "qemuTerminationAuthenticated": False,
        "guestOriginAuthenticated": False,
        "inputAuthorized": False,
        "diskWritesAuthorized": False,
        "productionInstallationAuthorized": False,
        "classification": "NOT_INDEPENDENT",
    }
