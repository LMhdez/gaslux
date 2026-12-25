"""Shared strict validation and safe FD I/O primitives for Gaslux distro backends.

Read-only helper module with zero disk-mutation or authorization authority.
Callers pass their own exception type and error messages so backend-specific
contracts remain unchanged while eliminating duplicated safety logic.
"""

from __future__ import annotations

import errno
import fcntl
import os
import re
import stat
from pathlib import Path

UUID_RE = re.compile(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\Z")
FAT_UUID_RE = re.compile(r"[0-9A-F]{4}-[0-9A-F]{4}\Z")
SHA256_RE = re.compile(r"[0-9a-f]{64}\Z")
BOOTNUM_RE = re.compile(r"[0-9A-Fa-f]{4}\Z")

_CASPER_ALLOWED_KERNELS = frozenset({"casper/vmlinuz", "casper/vmlinuz.efi"})
_CASPER_ALLOWED_INITRDS = frozenset(
    {
        "casper/initrd",
        "casper/initrd.img",
        "casper/initrd.lz",
        "casper/initrd.gz",
        "casper/initrd.zstd",
    }
)


def require_strict_str(
    value: object, message: str, *, exc_type: type[Exception] = ValueError
) -> str:
    if type(value) is not str:
        raise exc_type(message)
    return value


def require_strict_bool(
    value: object, message: str, *, exc_type: type[Exception] = ValueError
) -> bool:
    if type(value) is not bool:
        raise exc_type(message)
    return value


def require_strict_int(
    value: object, message: str, *, exc_type: type[Exception] = ValueError
) -> int:
    if type(value) is not int:
        raise exc_type(message)
    return value


def require_strict_dict(
    value: object, message: str, *, exc_type: type[Exception] = ValueError
) -> dict:
    if type(value) is not dict:
        raise exc_type(message)
    return value


def require_strict_list(
    value: object, message: str, *, exc_type: type[Exception] = ValueError
) -> list:
    if type(value) is not list:
        raise exc_type(message)
    return value


def normalize_relative_path(
    path: object,
    *,
    exc_type: type[Exception] = ValueError,
) -> str:
    """Normalize a relative artifact/ESP path or fail closed on traversal/control chars."""
    if type(path) is not str or not path:
        raise exc_type("Invalid artifact path")
    if path != path.strip():
        raise exc_type("Artifact path must not contain leading or trailing whitespace")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in path):
        raise exc_type("Artifact path contains control or NUL characters")
    unified = path.replace("\\", "/")
    if unified.startswith("/") or unified.endswith("/"):
        raise exc_type("Artifact path must be relative without leading or trailing slash")
    segments = unified.split("/")
    for segment in segments:
        if segment in {"", ".", ".."}:
            raise exc_type("Artifact path contains empty or traversal segment")
    return "/".join(segments).lower()


def reject_opath_fd(
    fd: int,
    *,
    exc_type: type[Exception] = ValueError,
    opath_message: str = "O_PATH descriptor is not readable",
    mode_message: str = "descriptor is not readable",
) -> None:
    """Reject Linux ``O_PATH`` and non-readable file descriptors."""
    flags = fcntl.fcntl(fd, fcntl.F_GETFL)
    o_path = getattr(os, "O_PATH", 0)
    if o_path and (flags & o_path):
        raise exc_type(opath_message)
    if (flags & os.O_ACCMODE) not in {os.O_RDONLY, os.O_RDWR}:
        raise exc_type(mode_message)


def read_regular_owned_file(
    path: Path,
    *,
    max_bytes: int,
    max_bytes_inclusive: bool = True,
    canonical: bool = False,
    check_owner: bool = False,
    exc_type: type[Exception] = ValueError,
    label: str = "artifact",
) -> bytes:
    """Read a single-link regular file via ``O_NOFOLLOW`` with D-337-01 exact-byte checks."""
    if not isinstance(path, Path) or not path.is_absolute() or ".." in path.parts:
        raise exc_type(f"{label} path must be absolute without traversal")
    if canonical and path.resolve() != path:
        raise exc_type(f"{label} is not a canonical path")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags)
    except OSError as error:
        if error.errno == errno.ELOOP:
            raise exc_type(f"symlinked {label} refused") from error
        raise exc_type(f"missing or unreadable {label}") from error
    try:
        reject_opath_fd(fd, exc_type=exc_type, opath_message=f"O_PATH {label} fd refused")
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
            raise exc_type(f"{label} must be a single-link regular file")
        if check_owner and before.st_uid != os.geteuid():
            raise exc_type(f"{label} is not owned by the current user")
        within_limit = (
            0 < before.st_size <= max_bytes
            if max_bytes_inclusive
            else 0 < before.st_size < max_bytes
        )
        if not within_limit:
            raise exc_type(f"{label} size invalid")
        chunks: list[bytes] = []
        remaining = before.st_size
        while remaining > 0:
            block = os.read(fd, min(remaining, 65536))
            if not block:
                raise exc_type(f"{label} short read")
            chunks.append(block)
            remaining -= len(block)
        after = os.fstat(fd)
        if (
            before.st_dev,
            before.st_ino,
            before.st_size,
            before.st_mtime_ns,
            before.st_ctime_ns,
        ) != (
            after.st_dev,
            after.st_ino,
            after.st_size,
            after.st_mtime_ns,
            after.st_ctime_ns,
        ):
            raise exc_type(f"{label} changed during read")
        return b"".join(chunks)
    finally:
        os.close(fd)


def write_private_file(
    directory: Path,
    name: str,
    data: bytes,
    *,
    exc_type: type[Exception] = ValueError,
    label: str = "private staging file",
) -> Path:
    """Create a ``0o600`` file exclusively inside ``directory`` with full-write verification."""
    dest = directory / name
    fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        view = memoryview(data)
        written = 0
        while written < len(data):
            chunk = os.write(fd, view[written:])
            if chunk <= 0:
                raise exc_type(f"short write to {label}")
            written += chunk
    finally:
        os.close(fd)
    return dest


def casper_boot_paths(metadata: object) -> tuple[str, str]:
    """Validate Casper kernel/initrd paths shared by Linux Mint and Zorin OS live media."""
    if type(metadata) is not dict or set(metadata) != {"kernel", "initrd"}:
        raise ValueError
    kernel = metadata["kernel"]
    initrd = metadata["initrd"]
    if type(kernel) is not str or type(initrd) is not str:
        raise ValueError
    if kernel not in _CASPER_ALLOWED_KERNELS or initrd not in _CASPER_ALLOWED_INITRDS:
        raise ValueError
    return (kernel, initrd)
