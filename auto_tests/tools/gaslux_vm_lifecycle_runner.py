#!/usr/bin/env python3
"""Disposable multi-phase QEMU lifecycle runner for Gaslux VM acceptance.

Reuses gaslux_vm_boot_harness safety and firmware invariants while executing
real disposable QCOW2 overlay phases:
  1. base_windows_boot
  2. linux_install_handoff (with SHA-256 verified read-only ISO)
  3. installed_linux_boot
  4. windows_return_boot
  5. update_and_reboot
  6. uninstall_and_rollback

Safety invariants (per AGENTS.md):
- Refuses /dev/* paths and non-regular files for overlays, ISOs, seed disks, and firmware vars.
- Hard-rejects unsupported firmware/distro combinations (e.g. bazzite + bios-mbr).
- Never marks a phase verified unless QEMU actually ran and matched all required serial markers.
- Never sets full_lifecycle_verified=True unless every phase in LIFECYCLE_PHASES is verified.
"""
from __future__ import annotations

import argparse
import base64
from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import select
import shutil
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any
import uuid

TOOLS_DIR = Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import gaslux_vm_boot_harness as boot_harness  # noqa: E402
from gaslux_vm_boot_harness import HarnessError  # noqa: E402
import gaslux_vm_guest_seed as guest_seed  # noqa: E402
import gaslux_qemu_checkpoint_controller as checkpoint_controller  # noqa: E402


@dataclass(frozen=True)
class LifecyclePhase:
    name: str
    default_markers: tuple[str, ...]
    requires_iso: bool = False
    boot_from_cdrom: bool = False


LIFECYCLE_PHASES: tuple[LifecyclePhase, ...] = (
    LifecyclePhase("base_windows_boot", ("GASLUX_WIN_READY",)),
    LifecyclePhase("linux_install_handoff", ("GASLUX_INSTALL_OK",), requires_iso=True, boot_from_cdrom=True),
    LifecyclePhase("installed_linux_boot", ("GASLUX_LINUX_BOOT_OK",)),
    LifecyclePhase("windows_return_boot", ("GASLUX_WINDOWS_RETURN_OK",)),
    LifecyclePhase("update_and_reboot", ("GASLUX_UPDATE_REBOOT_OK",)),
    LifecyclePhase("uninstall_and_rollback", ("GASLUX_ROLLBACK_OK",)),
)

VALID_PLATFORMS = ("windows10-bios-mbr", "windows10-uefi-gpt", "windows11-uefi-gpt")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
RUN_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
BOOT_NUM_RE = re.compile(r"^Boot([0-9A-Fa-f]{4})\*?\s+(.+)$")
SHELL_ECHO_RE = re.compile(r"^(?:[\w.@:-]+[~/$#]*\s*[#$>]\s+|(?:echo|printf)\s+)")
GPT_ESP_TYPE = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"
WINDOWS_SERIAL_LIMIT = 8 * 1024 * 1024


@dataclass(frozen=True)
class OwnedImageChain:
    workspace: Path
    overlay: Path
    backing: Path
    overlay_identity: tuple[int, int]
    backing_identity: tuple[int, int]
    backing_sha256: str
    virtual_size: int


def _qcow2_header(stream, file_size: int, expected_backing: Path | None) -> int:
    """Inspect only the first QCOW2 cluster, without opening referenced paths."""
    header = stream.read(104)
    if len(header) < 72 or header[:4] != b"QFI\xfb":
        raise HarnessError("Invalid QCOW2 header")
    version = struct.unpack_from(">I", header, 4)[0]
    offset = struct.unpack_from(">Q", header, 8)[0]
    length = struct.unpack_from(">I", header, 16)[0]
    cluster_bits = struct.unpack_from(">I", header, 20)[0]
    virtual_size = struct.unpack_from(">Q", header, 24)[0]
    crypt_method = struct.unpack_from(">I", header, 32)[0]
    if version not in (2, 3) or not 9 <= cluster_bits <= 21 or not virtual_size or crypt_method:
        raise HarnessError("Unsupported QCOW2 header")
    cluster_size = 1 << cluster_bits
    if file_size < cluster_size:
        raise HarnessError("Truncated QCOW2 first cluster")
    header_length = 72
    if version == 3:
        if len(header) < 104:
            raise HarnessError("Truncated QCOW2 v3 header")
        incompatible, compatible, autoclear = struct.unpack_from(">QQQ", header, 72)
        header_length = struct.unpack_from(">I", header, 100)[0]
        if (incompatible or compatible & ~1 or autoclear & ~1
                or header_length < 104 or header_length % 8):
            raise HarnessError("Unsupported QCOW2 features")
    if header_length + 8 > cluster_size:
        raise HarnessError("Invalid QCOW2 header length")
    if expected_backing is None:
        if offset or length:
            raise HarnessError("Backing image must not have a backing file")
        end = cluster_size
    else:
        if not offset or not 0 < length <= 1023 or offset + length > cluster_size:
            raise HarnessError("Invalid QCOW2 backing reference")
        end = offset
    if end < header_length + 8:
        raise HarnessError("Invalid QCOW2 extension area")
    stream.seek(0)
    cluster = stream.read(cluster_size)
    if len(cluster) != cluster_size:
        raise HarnessError("Truncated QCOW2 first cluster")
    if expected_backing is not None and cluster[offset:offset + length] != os.fsencode(expected_backing):
        raise HarnessError("QCOW2 backing path does not match the owned image")
    cursor = header_length
    backing_format = None
    seen: set[int] = set()
    while cursor + 8 <= end:
        kind, size = struct.unpack_from(">II", cluster, cursor)
        cursor += 8
        if kind == 0:
            if size:
                raise HarnessError("Invalid QCOW2 extension terminator")
            break
        padded = (size + 7) & ~7
        if kind in seen or cursor + padded > end or kind not in (0xE2792ACA, 0x6803F857, 0x23852875):
            raise HarnessError("Unsupported or malformed QCOW2 extension")
        seen.add(kind)
        if kind == 0xE2792ACA:
            backing_format = cluster[cursor:cursor + size]
        cursor += padded
    else:
        raise HarnessError("Missing QCOW2 extension terminator")
    if backing_format != (b"qcow2" if expected_backing is not None else None):
        raise HarnessError("Unexpected QCOW2 backing format")
    return virtual_size


def _private_chain_workspace(overlay: Path, backing: Path) -> tuple[Path, int]:
    if os.name != "posix" or not hasattr(os, "O_NOFOLLOW"):
        raise HarnessError("Owned image-chain validation requires POSIX file ownership")
    if not overlay.is_absolute() or not backing.is_absolute() or overlay.parent != backing.parent:
        raise HarnessError("Image chain must use absolute paths in one private workspace")
    workspace = overlay.parent
    if (workspace.resolve(strict=True) != workspace or overlay == backing
            or any("," in str(path) or "\n" in str(path) for path in (overlay, backing))):
        raise HarnessError("Invalid image-chain workspace or path")
    info = workspace.stat()
    uid = os.getuid()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != uid or stat.S_IMODE(info.st_mode) != 0o700:
        raise HarnessError("Image-chain workspace must be owned and mode 0700")
    return workspace, uid


@contextmanager
def _owned_chain_file(path: Path, uid: int):
    flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags)
    try:
        opened = os.fstat(fd)
        current = path.lstat()
        if (not stat.S_ISREG(opened.st_mode) or opened.st_uid != uid or opened.st_nlink != 1
                or (opened.st_dev, opened.st_ino) != (current.st_dev, current.st_ino)):
            raise HarnessError("Image-chain file is not an owned, single-link regular file")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            yield stream, opened
        after = os.fstat(fd)
        current = path.lstat()
        if ((after.st_dev, after.st_ino) != (current.st_dev, current.st_ino)
                or after.st_nlink != 1 or after.st_uid != uid
                or (after.st_size, after.st_mtime_ns, after.st_ctime_ns)
                != (opened.st_size, opened.st_mtime_ns, opened.st_ctime_ns)):
            raise HarnessError("Image-chain file changed during inspection")
    finally:
        os.close(fd)


def _capture_owned_backing(overlay: Path, backing: Path):
    workspace, uid = _private_chain_workspace(overlay, backing)
    with _owned_chain_file(backing, uid) as (base_stream, base_stat):
        base_size = _qcow2_header(base_stream, base_stat.st_size, None)
        base_stream.seek(0)
        digest = hashlib.sha256()
        for chunk in iter(lambda: base_stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return workspace, uid, (base_stat.st_dev, base_stat.st_ino), digest.hexdigest(), base_size


def capture_owned_image_chain(overlay: Path, backing: Path) -> OwnedImageChain:
    workspace, uid, base_identity, base_hash, base_size = _capture_owned_backing(overlay, backing)
    with _owned_chain_file(overlay, uid) as (overlay_stream, overlay_stat):
        overlay_size = _qcow2_header(overlay_stream, overlay_stat.st_size, backing)
    if overlay_size != base_size:
        raise HarnessError("Overlay and backing virtual sizes differ")
    return OwnedImageChain(
        workspace, overlay, backing,
        (overlay_stat.st_dev, overlay_stat.st_ino), base_identity, base_hash, base_size,
    )


def revalidate_owned_image_chain(witness: OwnedImageChain) -> None:
    current = capture_owned_image_chain(witness.overlay, witness.backing)
    if current != witness:
        raise HarnessError("Owned image chain changed during guest execution")


CHECKPOINT_SCHEMA = "gaslux-vm-owned-state-checkpoint-v1"


@dataclass(frozen=True)
class OwnedStateCheckpoint:
    """Digest of the stopped guest's mutable state: overlay plus disposable OVMF vars."""

    overlay_sha256: str
    overlay_size: int
    ovmf_vars_sha256: str | None
    ovmf_vars_size: int | None

    def receipt(self) -> dict[str, Any]:
        return {
            "schema": CHECKPOINT_SCHEMA,
            "overlay_sha256": self.overlay_sha256,
            "overlay_size": self.overlay_size,
            "ovmf_vars_sha256": self.ovmf_vars_sha256,
            "ovmf_vars_size": self.ovmf_vars_size,
        }


def _checkpoint_digest(path: Path, label: str) -> tuple[str, int]:
    if not path.is_absolute() or path.is_symlink():
        raise HarnessError(f"{label} checkpoint requires an absolute, non-symlink file")
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError as exc:
        raise HarnessError(f"{label} checkpoint target is unavailable") from exc
    try:
        opened = os.fstat(fd)
        current = path.lstat()
        if (not stat.S_ISREG(opened.st_mode)
                or (opened.st_dev, opened.st_ino) != (current.st_dev, current.st_ino)):
            raise HarnessError(f"{label} checkpoint target is not an owned regular file")
        if os.name == "posix" and opened.st_uid != os.getuid():
            raise HarnessError(f"{label} checkpoint target is not owned by this user")
        digest = hashlib.sha256()
        with os.fdopen(fd, "rb", closefd=False) as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
        after = os.fstat(fd)
        current = path.lstat()
        if ((after.st_dev, after.st_ino) != (current.st_dev, current.st_ino)
                or (after.st_size, after.st_mtime_ns, after.st_ctime_ns)
                != (opened.st_size, opened.st_mtime_ns, opened.st_ctime_ns)):
            raise HarnessError(f"{label} checkpoint target changed while hashing")
    finally:
        os.close(fd)
    return digest.hexdigest(), opened.st_size


def capture_owned_state_checkpoint(overlay: Path, ovmf_vars: Path | None) -> OwnedStateCheckpoint:
    """Capture the cut of a stopped guest before any offline audit accepts it."""
    overlay_sha256, overlay_size = _checkpoint_digest(overlay, "overlay")
    if ovmf_vars is None:
        return OwnedStateCheckpoint(overlay_sha256, overlay_size, None, None)
    vars_sha256, vars_size = _checkpoint_digest(ovmf_vars, "OVMF vars")
    return OwnedStateCheckpoint(overlay_sha256, overlay_size, vars_sha256, vars_size)


def verify_owned_state_checkpoint(
    checkpoint: OwnedStateCheckpoint, overlay: Path, ovmf_vars: Path | None
) -> None:
    if capture_owned_state_checkpoint(overlay, ovmf_vars) != checkpoint:
        raise HarnessError("Owned overlay/OVMF checkpoint changed after the cut")


def create_owned_overlay(overlay: Path, backing: Path) -> None:
    workspace, _, base_identity, base_hash, base_size = _capture_owned_backing(overlay, backing)
    fd = os.open(overlay, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    try:
        info = os.fstat(fd)
        overlay_identity = (info.st_dev, info.st_ino)
    finally:
        os.close(fd)
    subprocess.run(["qemu-img", "create", "-f", "qcow2", "-b", str(backing),
                    "-F", "qcow2", str(overlay)], check=True, stdout=subprocess.DEVNULL)
    chain = capture_owned_image_chain(overlay, backing)
    if (chain.workspace != workspace or chain.overlay_identity != overlay_identity
            or chain.backing_identity != base_identity or chain.backing_sha256 != base_hash
            or chain.virtual_size != base_size):
        raise HarnessError("Image chain changed during overlay creation")


def _allocate_vnc_display() -> int:
    for display in range(10, 90):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            try:
                probe.bind(("127.0.0.1", 5900 + display))
            except OSError:
                continue
        return display
    raise HarnessError("No free loopback VNC display for the Windows product phase")


def prepare_owned_windows_collector(
    overlay: Path,
    backing: Path,
    collector: Path,
    run_id: str,
    *,
    product_exe: Path | None = None,
    product_launcher_script: Path | None = None,
    product_launcher_config: Path | None = None,
    product_filepool: Path | None = None,
    product_sha256: str | None = None,
) -> None:
    if not RUN_ID_RE.fullmatch(run_id):
        raise HarnessError("Windows collector coordination requires a safe run ID")
    validate_regular_file_path(collector, "collector", must_exist=True)
    product_paths = (product_exe, product_launcher_script, product_launcher_config,
                     product_filepool, product_sha256)
    if any(item is not None for item in product_paths):
        if any(item is None for item in product_paths):
            raise HarnessError("Product injection requires exe, launcher, config, filepool and SHA-256")
        validate_regular_file_path(product_exe, "product_exe", must_exist=True)
        validate_regular_file_path(product_launcher_script, "product_launcher_script", must_exist=True)
        validate_regular_file_path(product_launcher_config, "product_launcher_config", must_exist=True)
        if not product_filepool.is_dir() or product_filepool.is_symlink():
            raise HarnessError("Product filepool must be a directory")
        if not PRODUCT_SHA256_RE.fullmatch(product_sha256):
            raise HarnessError("Invalid product SHA-256 for injection")
    chain = capture_owned_image_chain(overlay, backing)
    command = [
        "virt-customize", "--no-network", "--format", "qcow2", "-a", str(overlay),
        "--upload", f"{collector}:/Windows/GasluxIntegrity.ps1",
    ]
    firstboot = (
        "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass "
        "-File C:\\Windows\\GasluxIntegrity.ps1 -Phase baseline -ScheduleReturn "
        f"-ShutdownAfterCollection -RequireHostPhaseRequest -RunId {run_id}"
    )
    if product_exe is not None:
        command.extend([
            "--upload", f"{product_exe}:/GasluxProduct/Libertix.exe",
            "--upload", f"{product_launcher_script}:/GasluxProduct/launch_libertix_elevated.ps1",
            "--upload", f"{product_launcher_config}:/GasluxProduct/launch-config.json",
            "--upload", f"{product_filepool}:/GasluxProduct/filepool",
        ])
        firstboot += (
            " -RunProduct -ProductExe C:\\GasluxProduct\\Libertix.exe"
            " -ProductLauncherScript C:\\GasluxProduct\\launch_libertix_elevated.ps1"
            " -ProductLauncherConfig C:\\GasluxProduct\\launch-config.json"
            f" -ProductSha256 {product_sha256}"
        )
    command.extend(["--firstboot-command", firstboot])
    subprocess.run(command, check=True)
    revalidate_owned_image_chain(chain)


class SerialConsole:
    """Interactive QEMU serial console with full byte-preserving log capture.

    Reuses the proven pattern from origin/dev:auto_tests/tools/gaslux_nobara_vm_lifecycle.py.
    """

    def __init__(
        self, proc: subprocess.Popen[bytes], log_path: Path, *, max_bytes: int | None = None
    ) -> None:
        self.proc = proc
        self.log_path = log_path
        self.log_fh = log_path.open("ab")
        self.buf = bytearray()
        self.max_bytes = max_bytes

    def _record(self, chunk: bytes) -> None:
        if self.max_bytes is not None and len(self.buf) + len(chunk) > self.max_bytes:
            raise HarnessError("Serial output exceeds the configured limit")
        self.log_fh.write(chunk)
        self.log_fh.flush()
        self.buf.extend(chunk)

    def read_until(
        self,
        patterns: tuple[bytes, ...] | list[bytes],
        timeout_s: float = 300.0,
    ) -> bytes:
        if self.proc.stdout is None:
            raise HarnessError("SerialConsole requires stdout=subprocess.PIPE")
        fd = self.proc.stdout.fileno()
        deadline = time.monotonic() + max(0.0, timeout_s)
        while time.monotonic() < deadline:
            for pat in patterns:
                idx = self.buf.find(pat)
                if idx != -1:
                    return bytes(self.buf[idx : idx + len(pat)])
            remaining = max(0.0, min(0.5, deadline - time.monotonic()))
            rlist, _, _ = select.select([fd], [], [], remaining)
            if rlist:
                chunk = os.read(fd, 4096)
                if not chunk:
                    break
                self._record(chunk)
            elif self.proc.poll() is not None:
                break
        tail = self.buf[-2000:].decode("utf-8", errors="replace")
        raise TimeoutError(
            f"Timed out after {timeout_s}s waiting for {patterns!r}. Tail:\n{tail}"
        )

    def sendline(self, line: str) -> None:
        if self.proc.stdin is None:
            raise HarnessError("SerialConsole requires stdin=subprocess.PIPE")
        self.proc.stdin.write((line + "\n").encode("utf-8"))
        self.proc.stdin.flush()

    def clear_buf(self) -> None:
        self.buf.clear()

    def drain(self, timeout_s: float = 0.5) -> None:
        if self.proc.stdout is None:
            return
        fd = self.proc.stdout.fileno()
        deadline = time.monotonic() + max(0.0, timeout_s)
        while time.monotonic() < deadline:
            rlist, _, _ = select.select([fd], [], [], 0.05)
            if not rlist:
                if self.proc.poll() is not None:
                    break
                continue
            chunk = os.read(fd, 4096)
            if not chunk:
                break
            self._record(chunk)

    def drain_until_eof(
        self, timeout_s: float = 100.0, stop_event: threading.Event | None = None
    ) -> None:
        if self.proc.stdout is None:
            raise HarnessError("Serial drain requires a QEMU stdout pipe")
        fd = self.proc.stdout.fileno()
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            if stop_event is not None and stop_event.is_set():
                raise HarnessError("Serial drain interrupted before EOF")
            readable, _, _ = select.select(
                [fd], [], [], max(0.0, min(0.5, deadline - time.monotonic()))
            )
            if not readable:
                continue
            chunk = os.read(fd, 4096)
            if not chunk:
                return
            self._record(chunk)
        raise HarnessError("Serial stream did not reach EOF")

    def close(self) -> None:
        if not self.log_fh.closed:
            try:
                self.log_fh.flush()
            finally:
                self.log_fh.close()


def request_windows_collector_phase(
    console: SerialConsole, phase: str, run_id: str, *, timeout_s: float,
    return_after_request: bool = False,
) -> None:
    if phase not in {"baseline", "return", "post_uninstall"} or not RUN_ID_RE.fullmatch(run_id):
        raise HarnessError("Invalid Windows collector phase or run ID")
    deadline = time.monotonic() + timeout_s

    def await_line(line: str) -> None:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("Windows collector phase request timed out")
        encoded = line.encode("ascii")
        try:
            matched = console.read_until(
                (encoded + b"\n", encoded + b"\r\n",
                 b"GASLUX_COLLECTOR_ERROR=", b"GASLUX_COLLECTOR_DEFERRED="),
                timeout_s=remaining,
            )
        except TimeoutError as exc:
            raise TimeoutError("Windows collector phase marker timed out") from exc
        if matched.startswith((b"GASLUX_COLLECTOR_ERROR=", b"GASLUX_COLLECTOR_DEFERRED=")):
            raise HarnessError("Windows collector failed or deferred")
        lines = bytes(console.buf).decode("utf-8", errors="replace").splitlines()
        if (lines.count(line) != 1 or any(
            item.startswith(("GASLUX_COLLECTOR_ERROR=", "GASLUX_COLLECTOR_DEFERRED="))
            for item in lines
        )):
            raise HarnessError("Missing or ambiguous Windows collector phase marker")

    await_line(f"GASLUX_COLLECTOR_WAIT={phase}:{run_id}")
    console.sendline(f"GASLUX_COLLECTOR_REQUEST={phase}:{run_id}")
    if return_after_request:
        return
    await_line(f"GASLUX_SHUTDOWN_REQUEST={phase}")


def validate_regular_file_path(path: Path, label: str, *, must_exist: bool = True) -> None:
    raw = str(path)
    if raw.startswith("/dev/"):
        raise HarnessError(f"Refusing block/device path for {label}: {raw}")
    if not must_exist:
        return
    if not path.exists():
        raise HarnessError(f"{label} file does not exist: {raw}")
    if not stat.S_ISREG(path.stat().st_mode):
        raise HarnessError(f"{label} path is not a regular file: {raw}")


def verify_iso_sha256(iso_path: Path, expected_sha256: str) -> str:
    expected = expected_sha256.strip().lower()
    if not SHA256_RE.fullmatch(expected):
        raise HarnessError(f"Invalid expected ISO SHA-256 digest: {expected_sha256!r}")
    validate_regular_file_path(iso_path, "iso", must_exist=True)
    actual = boot_harness.sha256_file(iso_path)
    if actual != expected:
        raise HarnessError(f"ISO SHA-256 mismatch for {iso_path}: expected {expected}, got {actual}")
    return actual


def validate_snapshot_tmpdir(overlay: Path, live_efi_disk: Path, raw_tmpdir: str | None) -> Path:
    """Require the QEMU snapshot directory to belong to the image workspace."""
    if not raw_tmpdir:
        raise HarnessError("TMPDIR is required for the live EFI snapshot")
    tmpdir = Path(raw_tmpdir)
    if (not overlay.is_absolute() or not live_efi_disk.is_absolute() or not tmpdir.is_absolute()
            or overlay.is_symlink() or live_efi_disk.is_symlink() or tmpdir.is_symlink()
            or not tmpdir.is_dir()):
        raise HarnessError("Invalid live EFI snapshot workspace or TMPDIR")
    workspace = overlay.parent.resolve(strict=True)
    if (live_efi_disk.resolve(strict=True).parent != workspace
            or tmpdir.resolve(strict=True).parent != workspace
            or tmpdir.resolve(strict=True) != tmpdir):
        raise HarnessError("Live EFI snapshot TMPDIR must be an owned workspace child")
    if os.name == "posix":
        tmpstat = tmpdir.stat()
        if tmpstat.st_uid != os.getuid() or stat.S_IMODE(tmpstat.st_mode) != 0o700:
            raise HarnessError("Live EFI snapshot TMPDIR must be owned and mode 0700")
    return tmpdir


def validate_qmp_socket_path(path: Path) -> None:
    if os.name == "posix" and len(os.fsencode(str(path))) >= 108:
        raise HarnessError("QMP Unix socket path exceeds the Linux sun_path limit")


def build_live_boot_grub_cfg(distro: str, *, kernel: str, initrd: str, boot_args: str) -> str:
    """Build deterministic serial-enabled GRUB config for live ISO bootstrap only."""
    return (
        "serial --unit=0 --speed=115200 --word=8 --parity=no --stop=1\n"
        "terminal_input serial\n"
        "terminal_output serial\n"
        "set timeout=0\n"
        "set default=0\n"
        f"menuentry 'Gaslux {distro} live bootstrap' {{\n"
        "  insmod iso9660\n"
        "  insmod part_gpt\n"
        "  insmod search_fs_file\n"
        f"  search --no-floppy --file --set=source /{kernel}\n"
        f"  linux ($source)/{kernel} {boot_args} "
        "console=tty0 console=ttyS0,115200n8 systemd.log_target=console "
        "systemd.unit=multi-user.target systemd.wants=serial-getty@ttyS0.service\n"
        f"  initrd ($source)/{initrd}\n"
        "}\n"
    )


def build_live_boot_efi_disk(distro: str, iso_path: Path, work_dir: Path) -> Path:
    """Create a disposable GPT EFI disk that deterministically boots a verified live ISO.

    Reuses the Casper/Nobara pattern from origin/dev:gaslux_candidate_live_boot.sh
    and gaslux_nobara_vm_lifecycle.py. Intended ONLY for linux_install_handoff;
    must NEVER be attached during native installed Linux or Windows boot phases.
    """
    validate_regular_file_path(iso_path, "iso", must_exist=True)
    for tool in ("sgdisk", "mkfs.vfat", "mmd", "mcopy", "grub-mkstandalone"):
        if shutil.which(tool) is None:
            raise HarnessError(f"Missing required tool for live EFI bootstrap: {tool}")

    key = distro.strip().lower()
    if key == "nobara":
        kernel = "images/pxeboot/vmlinuz"
        initrd = "images/pxeboot/initrd.img"
        boot_args = "root=live:LABEL=Nobara-44 rd.live.image ro"
    elif key in ("mint", "zorin"):
        kernel = "casper/vmlinuz"
        initrd = "casper/initrd.lz"
        boot_args = "boot=casper live-media-path=/casper"
    elif key == "popos":
        raise HarnessError("Pop!_OS live EFI bootstrap requires per-build casper discovery from mounted ISO")
    else:
        raise HarnessError(f"No live EFI bootstrap recipe configured for distro: {distro!r}")

    grub_cfg = work_dir / f"live-boot-{key}.cfg"
    grub_cfg.write_text(
        build_live_boot_grub_cfg(key, kernel=kernel, initrd=initrd, boot_args=boot_args),
        encoding="utf-8",
    )
    boot_efi = work_dir / "BOOTX64.EFI"
    subprocess.run(
        [
            "grub-mkstandalone",
            "--format=x86_64-efi",
            f"--output={boot_efi}",
            f"boot/grub/grub.cfg={grub_cfg}",
        ],
        check=True,
    )
    efi_disk = work_dir / f"live-efi-{key}.img"
    efi_part = work_dir / f"live-efi-{key}.part"
    subprocess.run(["truncate", "-s", "128M", str(efi_disk)], check=True)
    subprocess.run(
        [
            "sgdisk",
            "--zap-all",
            "--new=1:2048:+64M",
            "--typecode=1:EF00",
            "--change-name=1:GASLUXLIVE",
            str(efi_disk),
        ],
        check=True,
    )
    subprocess.run(["truncate", "-s", "64M", str(efi_part)], check=True)
    subprocess.run(["mkfs.vfat", "-F", "32", "-n", "GASLUXLIVE", str(efi_part)], check=True)
    subprocess.run(["mmd", "-i", str(efi_part), "::/EFI", "::/EFI/BOOT"], check=True)
    subprocess.run(["mcopy", "-i", str(efi_part), str(boot_efi), "::/EFI/BOOT/BOOTX64.EFI"], check=True)
    subprocess.run(
        ["dd", f"if={efi_part}", f"of={efi_disk}", "bs=512", "seek=2048", "conv=notrunc", "status=none"],
        check=True,
    )
    efi_part.unlink(missing_ok=True)
    return efi_disk


def select_boot_entry_number(efibootmgr_output: str, target_substring: str) -> str:
    """Deterministically resolve exactly one UEFI BootXXXX number from `efibootmgr -v`."""
    needle = target_substring.strip().lower()
    if not needle:
        raise HarnessError("Boot entry selector cannot be empty")
    matches: list[str] = []
    for raw_line in efibootmgr_output.splitlines():
        match = BOOT_NUM_RE.match(raw_line.strip())
        if not match:
            continue
        boot_num, desc = match.group(1).upper(), match.group(2)
        if needle in desc.lower():
            matches.append(boot_num)
    if len(matches) != 1:
        raise HarnessError(
            f"Expected exactly 1 UEFI boot entry matching {target_substring!r}, found {len(matches)}: {matches}"
        )
    return matches[0]


def parse_transaction_ledger(ledger_text: str) -> dict[str, Any]:
    """Validate a guest ledger observation, without authenticating its origin."""
    def reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"duplicate JSON key: {key}")
            result[key] = value
        return result

    try:
        data = json.loads(ledger_text, object_pairs_hook=reject_duplicate_keys)
    except (ValueError, TypeError, RecursionError) as exc:
        raise HarnessError(f"Invalid installation ledger JSON: {exc}") from exc
    live_dir = TOOLS_DIR.parent.parent / "assets" / "live"
    validator_path = live_dir / "libertix-installation-state.py"
    try:
        spec = importlib.util.spec_from_file_location("gaslux_live_state_validator", validator_path)
        if spec is None or spec.loader is None:
            raise ImportError("cannot load canonical installation-state validator")
        validator = importlib.util.module_from_spec(spec)
        sys.path.insert(0, str(live_dir))
        try:
            spec.loader.exec_module(validator)
        finally:
            sys.path.remove(str(live_dir))
        state = validator.validate_state(data)
    except Exception as exc:
        raise HarnessError(
            f"Invalid or unavailable canonical installation ledger validator: {exc}"
        ) from exc
    if state["status"] != "succeeded" or state["phase"] != "complete":
        raise HarnessError("Installation ledger is not in the succeeded/complete state")
    return state


def load_verified_checkpoint(
    checkpoint_dir: Path,
    *,
    run_id: str,
    candidate_head: str | None,
    platform: str | None,
    distro: str,
    iso_sha256: str | None,
) -> checkpoint_controller.PreLinuxCheckpoint:
    """Load and verify the pre-Linux cut; any gap keeps the handoff closed."""
    if not candidate_head or not platform or not iso_sha256:
        raise checkpoint_controller.CheckpointError(
            "checkpoint_binding_inputs_missing",
            f"head={candidate_head} platform={platform} iso={iso_sha256}",
        )
    checkpoint = checkpoint_controller.load_verified_checkpoint(checkpoint_dir)
    checkpoint_controller.verify_pre_linux_checkpoint(
        checkpoint,
        run_id=run_id,
        candidate_head=candidate_head,
        platform=platform,
        distro=distro,
        iso_sha256=iso_sha256,
    )
    return checkpoint


PRODUCT_PROVENANCE_SCHEMA = "gaslux-product-provenance-v1"
PRODUCT_SHA256_RE = re.compile(r"[0-9a-f]{64}\Z")
PRODUCT_TRANSACTION_RE = re.compile(r"[0-9a-f]{32}\Z")
PRODUCT_ACK_TIMEOUT_SECONDS = 240.0


def load_product_inputs(
    *,
    product_exe: Path | None,
    provenance_path: Path | None,
    launcher_config: Path | None,
    filepool_dir: Path | None,
    candidate_head: str | None,
) -> dict[str, Any] | None:
    """Verify the compiled product against its build manifest and candidate SHA."""
    if product_exe is None and provenance_path is None and launcher_config is None:
        return None
    if product_exe is None or provenance_path is None or launcher_config is None:
        raise HarnessError("Product execution requires --product-exe, --product-provenance and --product-config")
    if filepool_dir is None:
        raise HarnessError("Product execution requires --product-filepool")
    validate_regular_file_path(product_exe, "product_exe", must_exist=True)
    validate_regular_file_path(provenance_path, "product_provenance", must_exist=True)
    validate_regular_file_path(launcher_config, "product_config", must_exist=True)
    if not filepool_dir.is_dir() or filepool_dir.is_symlink():
        raise HarnessError("Product filepool must be an owned directory")
    try:
        manifest = json.loads(provenance_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise HarnessError("Product provenance manifest is not valid JSON") from exc
    if (not isinstance(manifest, dict)
            or manifest.get("schema") != PRODUCT_PROVENANCE_SCHEMA):
        raise HarnessError("Product provenance schema is invalid")
    head = manifest.get("candidateHead")
    if not isinstance(head, str) or not SHA40_RE.fullmatch(head) or head != candidate_head:
        raise HarnessError("Product provenance candidate head does not match --candidate-head")
    expected_sha = manifest.get("productSha256")
    expected_size = manifest.get("productSizeBytes")
    if (not isinstance(expected_sha, str) or not PRODUCT_SHA256_RE.fullmatch(expected_sha)
            or not isinstance(expected_size, int) or expected_size <= 0):
        raise HarnessError("Product provenance digest or size is invalid")
    actual_sha = boot_harness.sha256_file(product_exe)
    actual_size = product_exe.stat().st_size
    if actual_sha != expected_sha or actual_size != expected_size:
        raise HarnessError("Product executable does not match its provenance manifest")
    try:
        config = json.loads(launcher_config.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise HarnessError("Product launcher config is not valid JSON") from exc
    unattended = config.get("unattended") if isinstance(config, dict) else None
    if (not isinstance(unattended, dict) or unattended.get("schemaVersion") != 1
            or not isinstance(unattended.get("distribution"), str)
            or not isinstance(unattended.get("linuxUsername"), str)
            or not isinstance(unattended.get("linuxPassword"), str)
            or len(unattended.get("linuxPassword", "")) < 8
            or not isinstance(unattended.get("computerName"), str)
            or not isinstance(unattended.get("linuxSizeGiB"), int)
            or unattended.get("linuxSizeGiB") <= 0):
        raise HarnessError("Product launcher config lacks a valid unattended configuration")
    if config.get("task_name") != "GasluxProductRun" or not config.get("local_filepool"):
        raise HarnessError("Product launcher config is not bound to the harness task and local filepool")
    return {
        "exe": product_exe,
        "provenance": provenance_path,
        "launcher_config": launcher_config,
        "filepool": filepool_dir,
        "sha256": actual_sha,
        "size_bytes": actual_size,
        "candidate_head": head,
        "manifest": manifest,
    }


def decode_product_document(kind: str, encoded: str) -> dict[str, Any]:
    if kind not in {"plan", "state"} or not encoded or len(encoded) > 2_000_000:
        raise HarnessError("Invalid product document marker")
    try:
        raw = base64.b64decode(encoded, validate=True)
        value = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise HarnessError(f"Product {kind} document is not valid JSON") from exc
    if not isinstance(value, dict):
        raise HarnessError(f"Product {kind} document is not an object")
    return value


def _qmp_snapshot_overlay(monitor: Any, overlay: Path, run_id: str) -> Path:
    snapshot = overlay.parent / f"pre-linux-barrier-{run_id}.qcow2"
    if snapshot.exists() or snapshot.is_symlink():
        raise HarnessError("Pre-Linux snapshot overlay already exists")
    sock, reader = monitor
    checkpoint_controller.qmp_send(sock, reader, "stop")
    try:
        checkpoint_controller.qmp_send(
            sock, reader, "blockdev-snapshot-sync",
            {"device": "gaslux-osdisk", "snapshot-file": str(snapshot),
             "format": "qcow2", "mode": "external"},
        )
    except Exception:
        try:
            checkpoint_controller.qmp_send(sock, reader, "cont")
        except Exception:
            pass
        raise
    return snapshot


def drive_windows_product_phase(
    *,
    console: SerialConsole,
    proc: subprocess.Popen[Any],
    monitor: Any,
    serial_log: Path,
    run_id: str,
    timeout_s: float,
    overlay: Path,
    checkpoint_dir: Path,
    checkpoint_kwargs: dict[str, Any],
    process_identity: checkpoint_controller.ProcessIdentity | None,
    product_sha256: str,
    vnc_port: int | None,
) -> dict[str, Any]:
    """Relay product status, capture the checkpoint barrier and return host docs."""
    position = 0
    partial = ""
    last_sequence = 0
    transaction_id: str | None = None
    documents: dict[str, dict[str, Any]] = {}
    checkpoint_ack: dict[str, Any] | None = None
    checkpoint_obj: Any = None
    snapshot_overlay: Path | None = None
    checkpoint_id: str | None = None
    reboot_ready = False
    complete = False
    deadline = time.monotonic() + timeout_s
    stages = {
        "compatibility-running", "compatibility-passed",
        "configuration-distribution-applied", "configuration-disk-size-applied",
        "configuration-sharing-applied", "configuration-account-applied",
        "warning-ready", "installation-started", "checkpoint-required",
        "reboot-ready", "failed",
    }

    def abort(reason: str) -> None:
        try:
            console.sendline("GASLUX_PRODUCT_ABORT=" + reason[:80])
        except Exception:
            pass

    def accept_warning_over_vnc() -> None:
        if vnc_port is None:
            raise HarnessError("Product warning requires a VNC endpoint")
        time.sleep(0.25)
        with socket.create_connection(("127.0.0.1", vnc_port), timeout=10) as sock:
            checkpoint_controller.vnc_console_client(sock, timeout=10)
            checkpoint_controller.vnc_send_key(sock, 0xFF09, True)  # Tab -> Yes
            checkpoint_controller.vnc_send_key(sock, 0xFF09, False)
            time.sleep(0.15)
            checkpoint_controller.vnc_send_key(sock, 0xFF0D, True)  # Enter
            checkpoint_controller.vnc_send_key(sock, 0xFF0D, False)

    while time.monotonic() < deadline:
        if serial_log.is_file():
            data = serial_log.read_bytes()
            if len(data) > position:
                chunk = data[position:]
                position = len(data)
                partial += chunk.decode("utf-8", errors="replace")
                lines = partial.split("\n")
                partial = lines.pop()
                for raw_line in lines:
                    line = raw_line.strip("\r")
                    if not line.startswith("GASLUX_"):
                        continue
                    if line.startswith(("GASLUX_COLLECTOR_ERROR=", "GASLUX_PRODUCT_ERROR=")):
                        abort("product-error")
                        raise HarnessError(f"Windows product/collector error: {line}")
                    if line.startswith("GASLUX_PRODUCT_EXE_SHA256="):
                        observed_sha = line.split("=", 1)[1]
                        if observed_sha != product_sha256:
                            abort("product-hash-mismatch")
                            raise HarnessError("Guest product executable SHA-256 does not match provenance")
                        continue
                    if line.startswith("GASLUX_PRODUCT_STATUS_V1="):
                        encoded = line.split("=", 1)[1]
                        try:
                            status = json.loads(base64.b64decode(encoded, validate=True).decode("utf-8"))
                        except (ValueError, UnicodeDecodeError) as exc:
                            abort("status-invalid")
                            raise HarnessError("Product status is not valid JSON") from exc
                        if (not isinstance(status, dict) or status.get("schemaVersion") != 1
                                or not isinstance(status.get("sequence"), int)
                                or status.get("sequence") != last_sequence + 1
                                or status.get("stage") not in stages
                                or not isinstance(status.get("transactionId"), str)
                                or not PRODUCT_TRANSACTION_RE.fullmatch(status["transactionId"])):
                            abort("status-contract")
                            raise HarnessError("Product status violates the unattended contract")
                        if transaction_id is not None and status["transactionId"] != transaction_id:
                            abort("transaction-changed")
                            raise HarnessError("Product transaction id changed between stages")
                        transaction_id = status["transactionId"]
                        stage = status["stage"]
                        if stage == "failed":
                            abort("product-failed")
                            raise HarnessError(
                                "Product reported failure: " + str(status.get("errorCode")))
                        ack = {"schemaVersion": 1, "sequence": status["sequence"],
                               "transactionId": transaction_id}
                        if stage == "checkpoint-required":
                            if checkpoint_obj is not None or process_identity is None:
                                abort("checkpoint-duplicate")
                                raise HarnessError("Checkpoint barrier lacks a single stable QEMU identity")
                            if overlay != checkpoint_kwargs["overlay"]:
                                abort("checkpoint-overlay")
                                raise HarnessError("Checkpoint barrier overlay changed unexpectedly")
                            try:
                                snapshot_overlay = _qmp_snapshot_overlay(monitor, overlay, run_id)
                                checkpoint_obj = checkpoint_controller.capture_pre_linux_checkpoint(
                                    overlay=overlay,
                                    checkpoint_dir=checkpoint_dir,
                                    run_id=run_id,
                                    candidate_head=checkpoint_kwargs["candidate_head"],
                                    platform=checkpoint_kwargs["platform"],
                                    distro=checkpoint_kwargs["distro"],
                                    iso_sha256=checkpoint_kwargs["iso_sha256"],
                                    ovmf_vars=checkpoint_kwargs["ovmf_vars"],
                                    ovmf_code=checkpoint_kwargs["ovmf_code"],
                                    process=process_identity,
                                    transport={
                                        "qmp": {
                                            "socket": str(checkpoint_kwargs["qmp_socket"]),
                                            "peer_pid": process_identity.pid,
                                            "peer_uid": process_identity.uid,
                                            "start_time_ticks": process_identity.start_time_ticks,
                                        },
                                        "vnc": {"used": False}, "ssh": {"used": False},
                                    },
                                    source_sha256=checkpoint_kwargs.get("source_sha256"),
                                )
                                checkpoint_controller.verify_pre_linux_checkpoint(
                                    checkpoint_obj,
                                    run_id=run_id,
                                    candidate_head=checkpoint_kwargs["candidate_head"],
                                    platform=checkpoint_kwargs["platform"],
                                    distro=checkpoint_kwargs["distro"],
                                    iso_sha256=checkpoint_kwargs["iso_sha256"],
                                )
                            except Exception as exc:
                                try:
                                    checkpoint_controller.qmp_send(*monitor, "cont")
                                except Exception:
                                    pass
                                abort("checkpoint-failed")
                                raise HarnessError(
                                    f"Pre-Linux checkpoint capture failed: {type(exc).__name__}: {exc}"
                                ) from exc
                            finally:
                                try:
                                    checkpoint_controller.qmp_send(*monitor, "cont")
                                except Exception:
                                    pass
                            checkpoint_id = checkpoint_obj.checkpoint_id
                            ack["checkpointId"] = checkpoint_id
                            checkpoint_ack = {"schemaVersion": 1,
                                              "sequence": status["sequence"],
                                              "transactionId": transaction_id,
                                              "checkpointId": checkpoint_id}
                        time.sleep(0.15)
                        encoded_ack = base64.b64encode(
                            json.dumps(ack, separators=(",", ":")).encode("utf-8")
                        ).decode("ascii")
                        console.sendline("GASLUX_PRODUCT_ACK_V1=" + encoded_ack)
                        last_sequence = status["sequence"]
                        if stage == "warning-ready":
                            accept_warning_over_vnc()
                        if stage == "reboot-ready":
                            reboot_ready = True
                        continue
                    if line.startswith("GASLUX_PRODUCT_DOCUMENT_V1="):
                        payload = line.split("=", 1)[1]
                        kind, separator, encoded = payload.partition(":")
                        if not separator:
                            raise HarnessError("Malformed product document marker")
                        documents[kind] = decode_product_document(kind, encoded)
                        continue
                    if line.startswith("GASLUX_PRODUCT_COMPLETE="):
                        complete = True
                        continue
                    if line == "GASLUX_SHUTDOWN_REQUEST=baseline" and reboot_ready and complete:
                        break
                else:
                    continue
                break
        if proc.poll() is not None:
            raise HarnessError("QEMU exited before the product completed its checkpoint barrier")
        time.sleep(0.1)
    else:
        abort("timeout")
        raise HarnessError("Timed out driving the Windows product phase")
    if (transaction_id is None or checkpoint_obj is None or checkpoint_ack is None
            or snapshot_overlay is None or not reboot_ready or not complete
            or set(documents) != {"plan", "state"}):
        abort("incomplete")
        raise HarnessError("Product phase ended without complete transaction documents and checkpoint")
    plan = documents["plan"]
    state = documents["state"]
    if plan.get("planId") != transaction_id or state.get("planId") != transaction_id:
        abort("binding-mismatch")
        raise HarnessError("Product plan/state are not bound to the unattended transaction")
    return {
        "transaction_id": transaction_id,
        "checkpoint_id": checkpoint_id,
        "checkpoint": checkpoint_obj,
        "snapshot_overlay": snapshot_overlay,
        "plan": plan,
        "state": state,
        "acknowledgement": checkpoint_ack,
    }


def build_phase_qemu_command(
    *,
    overlay: Path,
    firmware: str,
    kvm_available: bool,
    memory_mb: int,
    cpus: int,
    serial_log: Path,
    ovmf_code: Path | None = None,
    ovmf_vars_copy: Path | None = None,
    qmp_socket: Path | None = None,
    iso_path: Path | None = None,
    seed_disk: Path | None = None,
    live_efi_disk: Path | None = None,
    boot_from_cdrom: bool = False,
    snapshot: bool = False,
    serial_stdio: bool = False,
    pre_linux_checkpoint: Any | None = None,
    require_pre_linux_checkpoint: bool = False,
    vnc_display: int | None = None,
) -> list[str]:
    boot_harness.validate_overlay_path(overlay) if overlay.exists() else validate_regular_file_path(
        overlay, "overlay", must_exist=False
    )
    if live_efi_disk is not None and not boot_from_cdrom:
        raise HarnessError("Refusing to attach live_efi_disk during a native installed boot phase")
    accel = "kvm" if kvm_available else "tcg,thread=multi"
    cpu_model = "host" if kvm_available else "max"

    cmd: list[str] = [
        "qemu-system-x86_64",
        "-name",
        f"gaslux-lifecycle-{firmware}",
        "-accel",
        accel,
        "-cpu",
        cpu_model,
        "-smp",
        str(cpus),
        "-m",
        str(memory_mb),
        "-display",
        "none",
        "-vga",
        "std",
        "-monitor",
        "none",
        "-serial",
        "stdio" if serial_stdio else f"file:{serial_log}",
    ]
    if snapshot:
        cmd.append("-snapshot")
    if vnc_display is not None:
        if not isinstance(vnc_display, int) or not 0 <= vnc_display < 100:
            raise HarnessError("Invalid VNC display number")
        cmd.extend(["-vnc", f"127.0.0.1:{vnc_display}"])

    if firmware == "uefi-gpt":
        if ovmf_code is None or ovmf_vars_copy is None:
            raise HarnessError("uefi-gpt firmware requires OVMF code and disposable OVMF vars copy.")
        osdisk_boot = ",bootindex=3" if live_efi_disk is not None else ""
        cmd.extend(
            [
                "-machine",
                "q35",
                "-drive",
                f"if=pflash,format=raw,readonly=on,file={ovmf_code}",
                "-drive",
                f"if=pflash,format=raw,file={ovmf_vars_copy}",
                "-drive",
                f"if=none,id=osdisk,node-name=gaslux-osdisk,file={overlay},format=qcow2",
                "-device",
                f"ide-hd,drive=osdisk,bus=ide.0{osdisk_boot}",
            ]
        )
        if live_efi_disk is not None:
            validate_regular_file_path(live_efi_disk, "live_efi_disk", must_exist=False)
            # IDE disks require a writable top layer; discard it after the handoff.
            cmd.extend(
                [
                    "-drive",
                    f"if=none,id=liveefi,file={live_efi_disk},format=raw,snapshot=on",
                    "-device",
                    "ide-hd,drive=liveefi,bus=ide.3,bootindex=1",
                ]
            )
        if iso_path is not None:
            validate_regular_file_path(iso_path, "iso", must_exist=False)
            iso_boot = (
                ",bootindex=2"
                if live_efi_disk is not None
                else (",bootindex=1" if boot_from_cdrom else "")
            )
            cmd.extend(
                [
                    "-drive",
                    f"if=none,id=installiso,file={iso_path},media=cdrom,readonly=on",
                    "-device",
                    f"ide-cd,drive=installiso,bus=ide.1{iso_boot}",
                ]
            )
    else:
        cmd.extend(
            [
                "-machine",
                "pc",
                "-drive",
                f"if=ide,index=0,media=disk,format=qcow2,file={overlay}",
            ]
        )
        if iso_path is not None:
            validate_regular_file_path(iso_path, "iso", must_exist=False)
            cmd.extend(
                [
                    "-drive",
                    f"if=ide,index=1,media=cdrom,readonly=on,file={iso_path}",
                ]
            )
        if boot_from_cdrom:
            cmd.extend(["-boot", "order=d,once=d"])

    if seed_disk is not None:
        validate_regular_file_path(seed_disk, "seed_disk", must_exist=False)
        # IDE hard disks require a writable top layer. QEMU discards this
        # drive's writes on exit, even when the OS overlay must persist.
        if firmware == "uefi-gpt":
            cmd.extend(
                [
                    "-drive",
                    f"if=none,id=seeddisk,file={seed_disk},format=raw,snapshot=on",
                    "-device",
                    "ide-hd,drive=seeddisk,bus=ide.2",
                ]
            )
        else:
            cmd.extend(
                [
                    "-drive",
                    f"if=ide,index=2,media=disk,format=raw,snapshot=on,file={seed_disk}",
                ]
            )

    if qmp_socket is not None:
        validate_qmp_socket_path(qmp_socket)
        cmd.extend(["-qmp", f"unix:{qmp_socket},server,nowait"])

    if require_pre_linux_checkpoint:
        checkpoint_controller.assert_guest_media_gated(
            cmd,
            [path for path in (iso_path, live_efi_disk) if path is not None],
            checkpoint_verified=pre_linux_checkpoint is not None,
        )

    return cmd


def offline_bcd(overlay: Path, esp_hash: str) -> str:
    """Inspect the original hive on the stopped VM's ESP, never an export."""
    validate_regular_file_path(overlay, "overlay", must_exist=True)
    import guestfs

    guest = guestfs.GuestFS(python_return_dict=True)
    try:
        guest.add_drive_opts(str(overlay), format="qcow2", readonly=True)
        guest.launch()
        disk, = guest.list_devices()
        esps = [part for part in guest.list_partitions()
                if guest.part_get_gpt_type(disk, guest.part_to_partnum(part)).lower()
                == GPT_ESP_TYPE]
        if len(esps) != 1:
            raise HarnessError(f"Expected one offline ESP, found {len(esps)}")
        guest.mount_ro(esps[0], "/")
        boot = guest.case_sensitive_path("/EFI/Microsoft/Boot/bootmgfw.efi")
        if guest.checksum("sha256", boot) != esp_hash:
            raise HarnessError("Offline ESP differs from guest boot manager")
        hive = guest.case_sensitive_path("/EFI/Microsoft/Boot/BCD")
        if guest.filesize(hive) < 4096 or guest.pread(hive, 4, 0) != b"regf":
            raise HarnessError("Invalid BCD registry hive")
        digest = guest.checksum("sha256", hive)
        if not guest_seed.SHA256_RE.fullmatch(digest):
            raise HarnessError("Invalid offline BCD checksum")
        return digest
    finally:
        try:
            guest.shutdown()
        finally:
            guest.close()


def offline_windows_identity(overlay: Path) -> dict[str, str]:
    """Read Windows client identity from the stopped overlay, not from serial."""
    validate_regular_file_path(overlay, "overlay", must_exist=True)
    import guestfs

    guest = guestfs.GuestFS(python_return_dict=True)
    hive_open = False
    try:
        guest.add_drive_opts(str(overlay), format="qcow2", readonly=True)
        guest.launch()
        roots = guest.inspect_os()
        if len(roots) != 1 or guest.inspect_get_type(roots[0]) != "windows":
            raise HarnessError("Expected exactly one offline Windows installation")
        guest.mount_ro(roots[0], "/")
        systemroot = guest.inspect_get_windows_systemroot(roots[0])
        if (not systemroot.startswith("/") or "\\" in systemroot
                or any(part in (".", "..") for part in systemroot.split("/"))):
            raise HarnessError("Invalid offline Windows system root")

        def registry_value(hive: str, keys: tuple[str, ...], name: str, *, integer: bool = False):
            nonlocal hive_open
            path = guest.case_sensitive_path(f"{systemroot}/System32/config/{hive}")
            guest.hivex_open(path)
            hive_open = True
            try:
                node = guest.hivex_root()
                for key in keys:
                    node = guest.hivex_node_get_child(node, key)
                    if not node:
                        raise HarnessError("Missing offline Windows registry key")
                value = guest.hivex_node_get_value(node, name)
                if not value:
                    raise HarnessError("Missing offline Windows registry value")
                if guest.hivex_value_type(value) != (4 if integer else 1):
                    raise HarnessError("Unexpected offline Windows registry value type")
                if integer:
                    raw = guest.hivex_value_value(value)
                    if not isinstance(raw, bytes) or len(raw) != 4:
                        raise HarnessError("Invalid offline Windows registry DWORD")
                    return int.from_bytes(raw, "little")
                return guest.hivex_value_string(value)
            finally:
                guest.hivex_close()
                hive_open = False

        version_key = ("Microsoft", "Windows NT", "CurrentVersion")
        build = registry_value("SOFTWARE", version_key, "CurrentBuildNumber")
        edition = registry_value("SOFTWARE", version_key, "EditionID")
        control = registry_value("SYSTEM", ("Select",), "Current", integer=True)
        if not isinstance(control, int) or not 1 <= control <= 999:
            raise HarnessError("Invalid offline Windows control set")
        product = registry_value(
            "SYSTEM", (f"ControlSet{control:03d}", "Control", "ProductOptions"), "ProductType"
        )
        if (not isinstance(build, str) or not re.fullmatch(r"[1-9][0-9]{4,5}", build)
                or not isinstance(edition, str)
                or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", edition)
                or not isinstance(product, str) or product.casefold() != "winnt"):
            raise HarnessError("Invalid offline Windows client identity")
        return {"build": build, "edition": edition}
    finally:
        if hive_open:
            guest.hivex_close()
        try:
            guest.shutdown()
        finally:
            guest.close()


def verify_windows_identity(
    serial_text: str, overlay: Path, *, platform: str, run_id: str, phase: str,
    baseline: dict[str, str] | None = None,
) -> dict[str, str]:
    """Compare a phase-bound guest claim to a read-only offline registry observation."""
    try:
        claim = guest_seed.parse_windows_identity_observation(
            serial_text, run_id=run_id, phase=phase
        )
    except ValueError as exc:
        raise HarnessError("Invalid Windows identity claim") from exc
    if platform not in VALID_PLATFORMS:
        raise HarnessError("Invalid requested Windows platform")
    if phase != "baseline" and baseline is None:
        raise HarnessError("Missing baseline Windows identity")
    offline = offline_windows_identity(overlay)
    if (claim["build"] != offline["build"]
            or claim["edition"].casefold() != offline["edition"].casefold()):
        raise HarnessError("Guest and offline Windows identity disagree")
    build = int(offline["build"])
    if ((platform.startswith("windows10-") and not 19041 <= build < 22000)
            or (platform.startswith("windows11-") and build < 22000)):
        raise HarnessError("Windows build does not match requested platform")
    if baseline is not None and offline != baseline:
        raise HarnessError("Windows identity changed since baseline")
    return offline


@contextmanager
def windows_monitor(path: Path, proc: subprocess.Popen[Any]):
    """Subscribe to the launched QEMU's monitor before collection."""
    if os.name != "posix" or not hasattr(socket, "SO_PEERCRED") or not hasattr(os, "getuid"):
        raise HarnessError("QMP process identity requires Linux peer credentials")
    if not isinstance(proc.pid, int) or proc.pid <= 0 or proc.poll() is not None:
        raise HarnessError("QEMU process is not running")
    deadline = time.monotonic() + 15
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(15)
        while True:
            try:
                sock.connect(str(path))
                break
            except (FileNotFoundError, ConnectionRefusedError):
                if time.monotonic() >= deadline:
                    raise
                time.sleep(0.05)
        try:
            peer = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
            pid, uid, _ = struct.unpack("3i", peer)
        except (OSError, struct.error) as exc:
            raise HarnessError("Cannot verify QMP peer credentials") from exc
        if pid != proc.pid or uid != os.getuid() or proc.poll() is not None:
            raise HarnessError("QMP peer is not the launched QEMU process")
        with sock.makefile("rb") as reader:
            if "QMP" not in json.loads(reader.readline()):
                raise HarnessError("Invalid QMP greeting")
            sock.sendall(b'{"execute":"qmp_capabilities"}\n')
            if "return" not in json.loads(reader.readline()):
                raise HarnessError("QMP subscription failed")
            yield sock, reader


def qmp_screendump(monitor, output_path: Path) -> bool:
    """Capture a best-effort QMP screendump on boot/timeout failure."""
    sock, reader = monitor
    try:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps({"execute": "screendump", "arguments": {"filename": str(output_path)}}) + "\n"
        sock.settimeout(5)
        sock.sendall(payload.encode("utf-8"))
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            line = reader.readline()
            if not line:
                return False
            msg = json.loads(line)
            if "return" in msg:
                return output_path.is_file()
            if "error" in msg:
                return False
    except (OSError, ValueError):
        return False
    return False


def confirm_guest_shutdown(
    proc: subprocess.Popen[Any],
    monitor,
    *,
    timeout_seconds: float = 90.0,
    expect_reset: bool = False,
) -> dict:
    """Confirm explicit guest-initiated shutdown (or expected RESET) via QMP.

    Rejects forced terminations, host signals, QMP disconnects, unexpected resets,
    timeouts, and non-zero QEMU exits. Never sends system_powerdown + quit together.
    """
    sock, reader = monitor
    deadline = time.monotonic() + timeout_seconds
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError(f"No guest shutdown within {int(timeout_seconds)} seconds")
        sock.settimeout(remaining)
        line = reader.readline()
        if not line:
            raise HarnessError("QMP disconnected without guest shutdown")
        event = json.loads(line)
        evt_name = event.get("event")
        if evt_name == "RESET":
            if expect_reset:
                return event
            raise HarnessError("Guest restarted unexpectedly (QMP RESET)")
        if evt_name != "SHUTDOWN":
            continue
        data = event.get("data", {})
        if data.get("guest") is not True or data.get("reason") != "guest-shutdown":
            raise HarnessError(f"Unexpected QMP shutdown: {data}")
        rc = proc.wait(timeout=max(0, deadline - time.monotonic()))
        if rc != 0:
            raise HarnessError(f"QEMU exited abnormally after guest shutdown (rc={rc})")
        return event


def confirm_windows_shutdown(proc: subprocess.Popen[Any], monitor) -> dict:
    """Only guest power-off followed by normal QEMU exit permits offline access."""
    return confirm_guest_shutdown(proc, monitor, timeout_seconds=90.0, expect_reset=False)


def confirm_windows_shutdown_with_console(proc, monitor, console: SerialConsole) -> dict:
    stop = threading.Event()
    errors: list[Exception] = []

    def drain() -> None:
        try:
            console.drain_until_eof(stop_event=stop)
        except Exception as exc:
            errors.append(exc)

    thread = threading.Thread(target=drain, daemon=True)
    thread.start()
    try:
        event = confirm_windows_shutdown(proc, monitor)
        thread.join(timeout=10)
        if thread.is_alive():
            raise HarnessError("Serial stream did not close after QEMU shutdown")
        if errors:
            raise HarnessError(f"Serial stream drain failed: {type(errors[0]).__name__}")
        return event
    finally:
        stop.set()
        thread.join(timeout=2)


def verify_windows_shutdown_request(serial_text: str, phase: str, ready_marker: str) -> None:
    """Require the collector's phase-specific request after its completion marker."""
    lines = serial_text.splitlines()
    request = f"GASLUX_SHUTDOWN_REQUEST={phase}"
    if (lines.count(ready_marker) != 1
            or lines.count(request) != 1
            or lines.index(request) <= lines.index(ready_marker)
            or any(line.startswith("GASLUX_COLLECTOR_ERROR=") for line in lines)):
        raise HarnessError("Missing or failed guest shutdown request")


def post_uninstall_offline_bcd(
    proc, monitor, serial_log: Path, overlay: Path, console: SerialConsole | None = None,
    owned_chain: OwnedImageChain | None = None,
) -> str:
    if console is None:
        confirm_windows_shutdown(proc, monitor)
    else:
        confirm_windows_shutdown_with_console(proc, monitor, console)
    text = serial_log.read_text(encoding="utf-8", errors="replace")
    verify_windows_shutdown_request(text, "post_uninstall", "GASLUX_WINDOWS_UNINSTALL_OK")
    hashes = guest_seed.parse_windows_integrity_markers(text)
    if "esp" not in hashes:
        raise HarnessError("Missing or ambiguous post-uninstall ESP hash")
    if owned_chain is not None:
        if owned_chain.overlay != overlay:
            raise HarnessError("Image-chain witness does not match the offline overlay")
        revalidate_owned_image_chain(owned_chain)
    return offline_bcd(overlay, hashes["esp"])


def wait_for_serial_markers(
    serial_log: Path,
    required_markers: tuple[str, ...],
    *,
    timeout_seconds: float,
    proc: subprocess.Popen[Any] | None = None,
    poll_interval: float = 1.0,
    require_windows_integrity: bool = False,
) -> tuple[bool, list[str], list[str]]:
    deadline = time.monotonic() + max(0.0, timeout_seconds)
    matched: list[str] = []
    missing = list(required_markers)
    while True:
        text = serial_log.read_text(encoding="utf-8", errors="replace") if serial_log.exists() else ""
        lines = {
            raw.strip("\r")
            for raw in text.splitlines()
            if not SHELL_ECHO_RE.match(raw.strip("\r"))
        }
        matched = [marker for marker in required_markers if marker in lines]
        missing = [marker for marker in required_markers if marker not in lines]
        if require_windows_integrity:
            integrity = guest_seed.parse_windows_integrity_markers(text)
            missing.extend(
                f"windows_integrity:{field}"
                for field in guest_seed.GUEST_FIELDS
                if field not in integrity
            )
            if any(line.startswith("GASLUX_COLLECTOR_ERROR=") for line in lines):
                return False, matched, missing + ["windows_collector_failed"]
        if not missing:
            return True, matched, []
        if proc is not None and proc.poll() is not None:
            return False, matched, missing
        if time.monotonic() >= deadline:
            return False, matched, missing
        time.sleep(poll_interval)


def _package_name(distro: str) -> str:
    key = distro.strip().lower()
    if key == "nobara":
        return "nobara-release"
    if key in ("mint", "zorin", "popos", "q4os"):
        return "base-files"
    raise HarnessError(f"No package update command configured for distro: {distro!r}")


def _package_update_command(distro: str) -> str:
    """Pick a genuine available upgrade; never force a downgrade or a fixture."""
    key = distro.strip().lower()
    if key == "nobara":
        return (
            "dnf -q check-update --refresh >/dev/null 2>&1; "
            "PKG_NAME=$(dnf -q check-update 2>/dev/null | awk 'NF >= 3 && $1 ~ /^[A-Za-z0-9]/ {print $1}' | "
            "LC_ALL=C sort -u | head -n 1); "
            "if [ -z \"$PKG_NAME\" ]; then echo 'No genuine RPM update is available'; UPDATE_RC=1; "
            "PKG_BEFORE=; PKG_AFTER=; else "
            "PKG_BEFORE=$(rpm -q --qf '%{VERSION}-%{RELEASE}' \"$PKG_NAME\" 2>/dev/null || echo ''); "
            "dnf -y upgrade --setopt=retries=2 --setopt=timeout=30 \"$PKG_NAME\"; "
            "UPDATE_RC=$?; "
            "PKG_AFTER=$(rpm -q --qf '%{VERSION}-%{RELEASE}' \"$PKG_NAME\" 2>/dev/null || echo ''); fi"
        )
    if key not in ("mint", "zorin", "popos", "q4os"):
        raise HarnessError(f"No package update command configured for distro: {distro!r}")
    return (
        "DEBIAN_FRONTEND=noninteractive apt-get update -qq >/dev/null 2>&1; "
        "PKG_NAME=$(apt list --upgradable 2>/dev/null | awk -F/ 'NR > 1 && $1 !~ /^Listing/ {print $1}' | "
        "LC_ALL=C sort -u | head -n 1); "
        "if [ -z \"$PKG_NAME\" ]; then echo 'No genuine APT upgrade is available'; UPDATE_RC=1; "
        "PKG_BEFORE=; PKG_AFTER=; else "
        "PKG_BEFORE=$(dpkg-query -W -f='${Version}' \"$PKG_NAME\" 2>/dev/null || echo ''); "
        "DEBIAN_FRONTEND=noninteractive apt-get -y --only-upgrade install \"$PKG_NAME\"; "
        "UPDATE_RC=$?; "
        "PKG_AFTER=$(dpkg-query -W -f='${Version}' \"$PKG_NAME\" 2>/dev/null || echo ''); fi"
    )


def _drive_linux_phase(
    *,
    phase_name: str,
    console: SerialConsole,
    distro: str,
    run_id: str,
    linux_user: str,
    linux_password: str,
    timeout_s: float,
    previous_boot_id: str | None = None,
    expected_root_uuid: str | None = None,
    pkg_before: str | None = None,
    pkg_after: str | None = None,
    pkg_name: str | None = None,
) -> dict[str, Any]:
    """Actively drive an interactive Linux guest lifecycle phase over serial.

    Uses split printf format strings (e.g. ``printf 'GASLUX_%s=%s\\n' KEY val``)
    so serial TTY echo of the command itself can never satisfy ``read_until``.
    """
    os_release_id = guest_seed.expected_os_release_id(distro)
    info: dict[str, Any] = {"os_release_id": os_release_id}

    console.read_until([b"login:"], timeout_s=min(timeout_s, 300.0))
    if phase_name == "linux_install_handoff":
        live_user = "liveuser" if distro.strip().lower() == "nobara" else "mint"
        console.sendline(live_user)
        console.read_until([b"$ ", b"# ", b"Password:"], timeout_s=30.0)
        console.clear_buf()
        console.sendline("sudo -i")
        console.read_until([b"# "], timeout_s=30.0)
        console.clear_buf()
        console.sendline(
            "mkdir -p /mnt/seed && mount -o ro LABEL=GASLUXSEED /mnt/seed && "
            f"GASLUX_RUN_ID={run_id} LIBERTIX_FIRMWARE_MODE=uefi "
            "bash /usr/local/lib/libertix/libertix-install-main.sh; "
            'RC=$?; '
            'if [ -f /run/libertix/installation-state.json ]; then '
            "printf 'GASLUX_%s=%s\\n' LEDGER_JSON \"$(tr -d '\\r\\n' < /run/libertix/installation-state.json)\"; "
            'fi; '
            "printf 'GASLUX_%s=%s\\n' INSTALLER_RC \"$RC\"; "
            "if [ \"$RC\" -eq 0 ]; then printf 'GASLUX_%s\\n' INSTALL_OK; fi"
        )
        console.read_until([b"GASLUX_INSTALLER_RC="], timeout_s=timeout_s)
        console.drain(1.0)
        text = console.log_path.read_text(encoding="utf-8", errors="replace")
        kv, _ = guest_seed.parse_kv_markers(text)
        rc = kv.get("GASLUX_INSTALLER_RC", "")
        info["installer_exit_code"] = rc
        if rc != "0":
            raise HarnessError(f"Installer exited non-zero: {rc!r}")
        marker_ok, _, marker_missing = wait_for_serial_markers(
            console.log_path, ("GASLUX_INSTALL_OK",), timeout_seconds=0
        )
        if not marker_ok:
            raise HarnessError(f"Install handoff success marker missing: {marker_missing}")
        ledger_raw = kv.get("GASLUX_LEDGER_JSON")
        if not ledger_raw:
            raise HarnessError("Installation ledger missing from install handoff")
        ledger = parse_transaction_ledger(ledger_raw)
        info["ledger_status"] = ledger.get("status")
        info["plan_id"] = ledger.get("planId")
        info["ledger_source"] = "guest_serial_untrusted"
        console.sendline("systemctl poweroff || poweroff")
        return info

    console.sendline(linux_user)
    try:
        tok = console.read_until([b"Password:", b"$ ", b"# "], timeout_s=30.0)
        if b"Password:" in tok:
            console.sendline(linux_password)
            console.read_until([b"$ ", b"# "], timeout_s=30.0)
    except TimeoutError as exc:
        raise HarnessError(f"Failed to log in to installed Linux as {linux_user!r}") from exc
    console.clear_buf()
    console.sendline("sudo -i")
    console.read_until([b"# "], timeout_s=30.0)
    console.clear_buf()
    console.sendline("mkdir -p /mnt/seed && mount -o ro LABEL=GASLUXSEED /mnt/seed 2>/dev/null || true")
    console.read_until([b"# "], timeout_s=30.0)
    console.clear_buf()

    if phase_name == "installed_linux_boot":
        console.sendline(
            f"GASLUX_RUN_ID={run_id} sh /mnt/seed/collect-linux-evidence.sh first_boot {os_release_id}; "
            "printf 'GASLUX_%s=%s\\n' COLLECT_RC \"$?\"; "
            "efibootmgr -v | tee /tmp/efi-entries.txt; "
            "printf 'GASLUX_%s\\n' EFI_LIST_DONE"
        )
        console.read_until([b"GASLUX_EFI_LIST_DONE"], timeout_s=min(timeout_s, 120.0))
        console.drain(0.5)
        text = console.log_path.read_text(encoding="utf-8", errors="replace")
        ok, kv, errs = guest_seed.verify_linux_boot_evidence(
            text,
            expected_distro=distro,
            expected_root_uuid=expected_root_uuid,
            run_id=run_id,
        )
        if not ok:
            raise HarnessError(f"Installed Linux boot verification failed: {errs}")
        win_boot_num = select_boot_entry_number(text, "Windows Boot Manager")
        info["root_uuid"] = kv["GASLUX_ROOT_UUID"]
        info["boot_id"] = kv["GASLUX_BOOT_ID"]
        info["windows_boot_num"] = win_boot_num
        console.sendline(f"efibootmgr --bootnext {win_boot_num} && (systemctl poweroff || poweroff)")
        return info

    if phase_name == "update_apply":
        update_cmd = _package_update_command(distro)
        console.sendline(
            f"printf 'GASLUX_%s=%s\\n' RUN_ID '{run_id}'; "
            f"{update_cmd}; "
            "printf 'GASLUX_%s=%s\\n' PKG_BEFORE \"$PKG_BEFORE\"; "
            "printf 'GASLUX_%s=%s\\n' PKG_NAME \"$PKG_NAME\"; "
            "printf 'GASLUX_%s=%s\\n' PKG_AFTER \"$PKG_AFTER\"; "
            "printf 'GASLUX_%s=%s\\n' UPDATE_RC \"$UPDATE_RC\""
        )
        console.read_until([b"GASLUX_UPDATE_RC="], timeout_s=timeout_s)
        console.drain(0.5)
        text = console.log_path.read_text(encoding="utf-8", errors="replace")
        kv, kv_errors = guest_seed.parse_kv_markers(text, run_id=run_id)
        if kv_errors:
            raise HarnessError(f"Invalid update-apply serial markers: {kv_errors}")
        info["update_exit_code"] = kv.get("GASLUX_UPDATE_RC", "")
        info["pkg_before"] = kv.get("GASLUX_PKG_BEFORE", "")
        info["pkg_after"] = kv.get("GASLUX_PKG_AFTER", "")
        info["pkg_name"] = kv.get("GASLUX_PKG_NAME", "")
        if info["update_exit_code"] != "0":
            raise HarnessError(f"Package update exited non-zero: {info['update_exit_code']!r}")
        if not info["pkg_name"]:
            raise HarnessError("No genuine package update candidate was selected")
        if not info["pkg_before"] or not info["pkg_after"] or info["pkg_after"] == info["pkg_before"]:
            raise HarnessError("Package update did not change installed version")
        console.sendline("systemctl poweroff || poweroff")
        return info

    if phase_name in ("update_verify", "update_and_reboot"):
        if not previous_boot_id or not expected_root_uuid:
            raise HarnessError(f"{phase_name} requires previous_boot_id and expected_root_uuid")
        if not pkg_before or not pkg_after or pkg_before == pkg_after:
            raise HarnessError(f"{phase_name} requires changed pkg_before/pkg_after versions")
        if not pkg_name or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9+._-]{0,127}", pkg_name):
            raise HarnessError(f"{phase_name} requires the selected package name")
        console.sendline(
            f"GASLUX_RUN_ID={run_id} GASLUX_PREV_BOOT_ID={previous_boot_id} "
            f'GASLUX_PKG_BEFORE="{pkg_before}" GASLUX_PKG_AFTER="{pkg_after}" '
            f"GASLUX_PKG_NAME={pkg_name} "
            f"GASLUX_REQUIRE_PKG_UPDATE=1 sh /mnt/seed/collect-linux-evidence.sh update_reboot {os_release_id}; "
            "printf 'GASLUX_%s=%s\\n' UPDATE_VERIFY_RC \"$?\""
        )
        console.read_until([b"GASLUX_UPDATE_VERIFY_RC="], timeout_s=min(timeout_s, 120.0))
        console.drain(0.5)
        text = console.log_path.read_text(encoding="utf-8", errors="replace")
        kv, _ = guest_seed.parse_kv_markers(text, run_id=run_id)
        if kv.get("GASLUX_UPDATE_VERIFY_RC") != "0":
            raise HarnessError(
                f"Update verify collector failed: {kv.get('GASLUX_UPDATE_VERIFY_RC')!r}"
            )
        console.sendline("systemctl poweroff || poweroff")
        return info

    if phase_name == "uninstall_and_rollback":
        console.sendline(
            "ROLLBACK_RC=1; "
            "if [ -f /usr/local/lib/libertix/gaslux-nobara-efi-adapter.sh ]; then "
            "esp_dev=$(findmnt -n -o SOURCE /boot/efi); "
            "esp_pk=$(lsblk -dnro PKNAME \"$esp_dev\"); "
            "esp_num=$(cat /sys/class/block/$(basename \"$esp_dev\")/partition); "
            "esp_guid=$(blkid -s PARTUUID -o value \"$esp_dev\" | tr '[:upper:]' '[:lower:]'); "
            "root_uuid=$(findmnt -n -o UUID /); "
            "INSTALLATION_PLAN_PATH=/etc/libertix/installation-plan.json "
            "DISK=\"/dev/$esp_pk\" WINDOWS_DISK=\"/dev/$esp_pk\" "
            "GASLUX_NOBARA_LAB_VM_WRITE_OPT_IN=1 "
            "bash /usr/local/lib/libertix/gaslux-nobara-efi-adapter.sh "
            "--rollback-lab-vm --esp-mount /boot/efi --root-uuid \"$root_uuid\" "
            f"--recovery-run-id {run_id} --esp-num \"$esp_num\" --esp-guid \"$esp_guid\"; "
            "ROLLBACK_RC=$?; "
            "elif [ -f /usr/local/lib/libertix/libertix-uefi-adapter.sh ] && "
            "[ -f /usr/local/lib/libertix/libertix-rollback-common.sh ]; then "
            "bash -c 'set -euo pipefail; "
            "source /usr/local/lib/libertix/libertix-rollback-common.sh; "
            "source /usr/local/lib/libertix/libertix-uefi-adapter.sh; "
            f"RECOVERY_RUN_ID={run_id}; "
            "INSTALLATION_PLAN_PATH=/etc/libertix/installation-plan.json; "
            "firmware_restore_boot_state_best_effort'; "
            "ROLLBACK_RC=$?; "
            "fi; "
            f"printf 'GASLUX_%s=%s\\n' RUN_ID '{run_id}'; "
            "printf 'GASLUX_%s=%s\\n' ROLLBACK_RC \"$ROLLBACK_RC\"; "
            "test ! -e /boot/efi/EFI/Libertix && printf 'GASLUX_%s=1\\n' EFI_REMOVED || printf 'GASLUX_%s=0\\n' EFI_REMOVED; "
            "efibootmgr -v | grep -Fq 'Windows Boot Manager' && printf 'GASLUX_%s=1\\n' WIN_ENTRY_OK || printf 'GASLUX_%s=0\\n' WIN_ENTRY_OK; "
            "printf 'GASLUX_%s\\n' ROLLBACK_DONE; "
            "if [ \"$ROLLBACK_RC\" = 0 ] && [ ! -e /boot/efi/EFI/Libertix ] && "
            "efibootmgr -v | grep -Fq 'Windows Boot Manager'; then "
            "printf 'GASLUX_%s\\n' ROLLBACK_OK; fi; "
            "systemctl poweroff || poweroff"
        )
        console.read_until([b"GASLUX_ROLLBACK_OK"], timeout_s=timeout_s)
        console.drain(0.5)
        text = console.log_path.read_text(encoding="utf-8", errors="replace")
        kv, kv_errors = guest_seed.parse_kv_markers(text, run_id=run_id)
        if kv_errors:
            raise HarnessError(f"Invalid rollback serial markers: {kv_errors}")
        info["rollback_exit_code"] = kv.get("GASLUX_ROLLBACK_RC", "")
        info["efi_removed"] = kv.get("GASLUX_EFI_REMOVED") == "1"
        info["win_entry_ok"] = kv.get("GASLUX_WIN_ENTRY_OK") == "1"
        if info["rollback_exit_code"] != "0" or not (info["efi_removed"] and info["win_entry_ok"]):
            raise HarnessError(f"Rollback verification incomplete: {info}")
        return info

    raise HarnessError(f"Unsupported interactive Linux phase: {phase_name!r}")


def format_vm_marker(
    *,
    distro: str,
    platform: str,
    head: str,
    base: str,
    run_id: int,
    artifact_id: int,
    sha256_digest: str,
    full_lifecycle_verified: bool,
) -> str:
    if not full_lifecycle_verified:
        raise HarnessError("Refusing to emit GASLUX-VM-V1 marker without full_lifecycle_verified=True")
    if platform not in VALID_PLATFORMS:
        raise HarnessError(f"Unsupported VM platform: {platform!r}")
    if distro == "bazzite" and platform == "windows10-bios-mbr":
        raise HarnessError("Bazzite cannot emit windows10-bios-mbr marker")
    if not (SHA40_RE.fullmatch(head) and SHA40_RE.fullmatch(base) and SHA256_RE.fullmatch(sha256_digest)):
        raise HarnessError("Invalid SHA format for GASLUX-VM-V1 marker")
    if run_id <= 0 or artifact_id <= 0:
        raise HarnessError("run_id and artifact_id must be positive integers")
    return (
        f"GASLUX-VM-V1 distro={distro} platform={platform} "
        f"head={head} base={base} run={run_id} artifact={artifact_id} sha256={sha256_digest}"
    )


def _terminate_process(proc: subprocess.Popen[Any]) -> None:
    if proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=15)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)


def run_lifecycle(args: argparse.Namespace) -> dict[str, Any]:
    boot_harness.validate_compatibility(args.distro, args.firmware)
    if args.firmware == "bios-mbr":
        raise HarnessError(
            "BIOS/MBR lifecycle is unsupported by this harness: "
            "Windows collection and Linux handoff require UEFI/GPT."
        )
    overlay = Path(args.overlay)
    validate_regular_file_path(overlay, "overlay", must_exist=not args.dry_run)
    owned_chain: OwnedImageChain | None = None
    backing_image = getattr(args, "owned_backing_image", None)

    iso_path = Path(args.iso) if args.iso else None
    iso_sha_verified: str | None = None
    if iso_path is not None:
        if args.dry_run:
            validate_regular_file_path(iso_path, "iso", must_exist=False)
        else:
            if not args.iso_sha256:
                raise HarnessError("--iso-sha256 is required whenever --iso is provided.")
            iso_sha_verified = verify_iso_sha256(iso_path, args.iso_sha256)

    seed_disk = Path(args.seed_disk) if args.seed_disk else None
    if seed_disk is not None:
        validate_regular_file_path(seed_disk, "seed_disk", must_exist=not args.dry_run)

    live_efi_disk = Path(args.live_efi_disk) if getattr(args, "live_efi_disk", None) else None
    snapshot_tmpdir: Path | None = None
    if live_efi_disk is not None:
        validate_regular_file_path(live_efi_disk, "live_efi_disk", must_exist=not args.dry_run)
        if not args.dry_run:
            snapshot_tmpdir = validate_snapshot_tmpdir(overlay, live_efi_disk, os.environ.get("TMPDIR"))

    run_id = (getattr(args, "run_id", None) or "").strip() or uuid.uuid4().hex
    coordinate_windows = bool(getattr(args, "coordinate_windows_collector", False))
    platform = getattr(args, "platform", None)
    if not args.dry_run and (
        platform not in VALID_PLATFORMS or not platform.endswith(args.firmware)
        or not coordinate_windows or not backing_image
    ):
        raise HarnessError("Windows platform, owned backing and coordinated collector are required")
    if coordinate_windows and not RUN_ID_RE.fullmatch(run_id):
        raise HarnessError("Windows collector coordination requires a safe run ID")
    interactive_linux = bool(getattr(args, "interactive_linux", False))
    linux_user = getattr(args, "linux_user", None) or "gaslux"
    linux_password = getattr(args, "linux_password", None) or ""

    candidate_head = args.candidate_head.strip().lower() if args.candidate_head else None
    base_sha = args.base_sha.strip().lower() if args.base_sha else None
    if candidate_head is not None and not SHA40_RE.fullmatch(candidate_head):
        raise HarnessError(f"Invalid --candidate-head SHA: {args.candidate_head!r}")
    if base_sha is not None and not SHA40_RE.fullmatch(base_sha):
        raise HarnessError(f"Invalid --base-sha SHA: {args.base_sha!r}")
    product_inputs = load_product_inputs(
        product_exe=Path(args.product_exe) if getattr(args, "product_exe", None) else None,
        provenance_path=(
            Path(args.product_provenance) if getattr(args, "product_provenance", None) else None
        ),
        launcher_config=(
            Path(args.product_config) if getattr(args, "product_config", None) else None
        ),
        filepool_dir=(
            Path(args.product_filepool) if getattr(args, "product_filepool", None) else None
        ),
        candidate_head=candidate_head,
    )
    product_enabled = product_inputs is not None and not args.dry_run

    if backing_image and not args.dry_run:
        try:
            owned_chain = capture_owned_image_chain(overlay, Path(backing_image))
        except (OSError, ValueError) as exc:
            raise HarnessError("Owned image-chain inspection failed") from exc

    evidence_dir = Path(args.evidence_dir)
    evidence_dir.mkdir(parents=True, exist_ok=True)
    receipt_path = Path(args.receipt)
    receipt_path.parent.mkdir(parents=True, exist_ok=True)

    kvm_available = False if args.force_tcg else boot_harness.detect_kvm_available()
    persist_overlay = bool(args.persist_overlay)

    qemu_env = os.environ.copy()
    if snapshot_tmpdir is not None:
        qemu_env["TMPDIR"] = str(snapshot_tmpdir)
    with tempfile.TemporaryDirectory(prefix="gl-", dir=snapshot_tmpdir) as tmp:
        tmp_dir = Path(tmp)
        ovmf_code: Path | None = None
        ovmf_vars_copy: Path | None = None
        if args.firmware == "uefi-gpt":
            if args.dry_run:
                ovmf_code = Path(args.ovmf_code or boot_harness.DEFAULT_OVMF_CODE_CANDIDATES[0])
                ovmf_vars_copy = tmp_dir / "OVMF_VARS.fd"
            else:
                ovmf_code = boot_harness.find_ovmf_file(
                    args.ovmf_code, boot_harness.DEFAULT_OVMF_CODE_CANDIDATES, "OVMF_CODE"
                )
                src_vars = boot_harness.find_ovmf_file(
                    args.ovmf_vars, boot_harness.DEFAULT_OVMF_VARS_CANDIDATES, "OVMF_VARS"
                )
                ovmf_vars_copy = tmp_dir / "OVMF_VARS.fd"
                shutil.copy2(src_vars, ovmf_vars_copy)

        phase_results: list[dict[str, Any]] = []
        offline: dict[str, str] = {}
        checkpoints: dict[str, OwnedStateCheckpoint] = {}
        checkpoint_verified = False
        checkpoint_dir = evidence_dir / "pre-linux-checkpoint"
        pre_linux_checkpoint: checkpoint_controller.PreLinuxCheckpoint | None = None
        pre_linux_verified = False
        pre_linux_blocker: str | None = None
        linux_child: checkpoint_controller.LinuxChildOverlay | None = None
        linux_child_blocker: str | None = None
        active_overlay = overlay
        process_identity: checkpoint_controller.ProcessIdentity | None = None
        transaction_binding: guest_seed.TransactionBinding | None = None
        installed_root_uuid: str | None = None
        first_boot_id: str | None = None
        post_update_boot_id: str | None = None
        update_evidence: dict[str, Any] = {"verified": False, "version_changed": False, "boot_id_changed": False}
        rollback_evidence: dict[str, Any] = {"verified": False}
        post_uninstall_result: dict[str, Any] | None = None
        prior_ok = True
        baseline_chain_revalidated = False
        baseline_windows_identity: dict[str, str] | None = None
        product_result: dict[str, Any] | None = None
        product_verified = False

        for phase_index, phase in enumerate(LIFECYCLE_PHASES):
            serial_log = evidence_dir / f"{phase.name}-serial.log"
            if not args.dry_run:
                serial_log.unlink(missing_ok=True)
            qmp_socket = tmp_dir / f"p{phase_index}.sock"
            handoff_checkpoint: checkpoint_controller.PreLinuxCheckpoint | None = None
            if phase.name == "linux_install_handoff" and not args.dry_run:
                try:
                    handoff_checkpoint = load_verified_checkpoint(
                        checkpoint_dir,
                        run_id=run_id,
                        candidate_head=candidate_head,
                        platform=platform,
                        distro=args.distro,
                        iso_sha256=iso_sha_verified,
                    )
                except HarnessError as exc:
                    pre_linux_blocker = getattr(exc, "reason", type(exc).__name__)
                else:
                    try:
                        linux_child = checkpoint_controller.create_linux_child_overlay(
                            handoff_checkpoint,
                            overlay.parent / f"linux-child-{run_id}.qcow2",
                        )
                    except HarnessError as exc:
                        handoff_checkpoint = None
                        linux_child_blocker = getattr(exc, "reason", type(exc).__name__)
                    else:
                        active_overlay = linux_child.path
            guest_overlay = active_overlay
            # Guest media may be referenced only once the pre-Linux cut passed.
            media_ready = (
                args.dry_run
                or phase.name != "linux_install_handoff"
                or handoff_checkpoint is not None
            )
            phase_iso = iso_path if (phase.requires_iso and media_ready) else None
            phase_live_efi = live_efi_disk if (phase.boot_from_cdrom and media_ready) else None
            windows = phase.name in {"base_windows_boot", "windows_return_boot"}
            coordinated_phase = (
                ("baseline" if phase.name == "base_windows_boot" else "return")
                if coordinate_windows and windows else None
            )
            use_stdio = (interactive_linux and not windows or coordinated_phase is not None) and not args.dry_run
            vnc_display = (
                _allocate_vnc_display()
                if product_enabled and phase.name == "base_windows_boot"
                else None
            )

            cmd = build_phase_qemu_command(
                overlay=guest_overlay,
                firmware=args.firmware,
                kvm_available=kvm_available,
                memory_mb=args.memory_mb,
                cpus=args.cpus,
                serial_log=serial_log,
                ovmf_code=ovmf_code,
                ovmf_vars_copy=ovmf_vars_copy,
                qmp_socket=qmp_socket,
                iso_path=phase_iso,
                seed_disk=seed_disk,
                live_efi_disk=phase_live_efi,
                boot_from_cdrom=phase.boot_from_cdrom,
                snapshot=not persist_overlay,
                serial_stdio=use_stdio,
                pre_linux_checkpoint=handoff_checkpoint,
                require_pre_linux_checkpoint=(
                    phase.name == "linux_install_handoff" and not args.dry_run
                ),
                vnc_display=vnc_display,
            )

            if args.dry_run:
                phase_results.append(
                    {
                        "phase": phase.name,
                        "executed": False,
                        "verified": False,
                        "required_markers": list(phase.default_markers),
                        "matched_markers": [],
                        "missing_markers": list(phase.default_markers),
                        "qemu_command": cmd,
                    }
                )
                continue

            if not prior_ok or (phase.requires_iso and iso_sha_verified is None) or (
                phase.name != "base_windows_boot" and not persist_overlay
            ):
                reason = (
                    "missing_verified_iso"
                    if (phase.requires_iso and iso_sha_verified is None)
                    else ("persist_overlay_disabled" if not persist_overlay else "prior_phase_unverified")
                )
                phase_results.append(
                    {
                        "phase": phase.name,
                        "executed": False,
                        "verified": False,
                        "skip_reason": reason,
                        "required_markers": list(phase.default_markers),
                        "matched_markers": [],
                        "missing_markers": list(phase.default_markers),
                    }
                )
                prior_ok = False
                continue

            if phase.name == "linux_install_handoff" and handoff_checkpoint is None:
                phase_results.append(
                    {
                        "phase": phase.name,
                        "executed": False,
                        "verified": False,
                        "skip_reason": "trusted_transaction_binding_unavailable",
                        "handoff_blocker": (
                            pre_linux_blocker or linux_child_blocker
                            or "pre_linux_checkpoint_unverified"
                        ),
                        "required_markers": list(phase.default_markers),
                        "matched_markers": [],
                        "missing_markers": list(phase.default_markers),
                    }
                )
                prior_ok = False
                continue

            phase_started = time.monotonic()
            matched_all = False
            matched: list[str] = []
            missing = list(phase.default_markers)
            qmp_error: str | None = None
            driver_info: dict[str, Any] = {}
            screendump_path: str | None = None

            if phase.name == "update_and_reboot" and use_stdio:
                # Two-boot sequence: (1) apply real package upgrade and power off cleanly,
                # (2) boot natively a second time to verify changed boot_id + version persistence.
                apply_log = evidence_dir / "update_apply-serial.log"
                apply_log.unlink(missing_ok=True)
                apply_sock = tmp_dir / "ua.sock"
                apply_cmd = build_phase_qemu_command(
                    overlay=guest_overlay,
                    firmware=args.firmware,
                    kvm_available=kvm_available,
                    memory_mb=args.memory_mb,
                    cpus=args.cpus,
                    serial_log=apply_log,
                    ovmf_code=ovmf_code,
                    ovmf_vars_copy=ovmf_vars_copy,
                    qmp_socket=apply_sock,
                    iso_path=None,
                    seed_disk=seed_disk,
                    boot_from_cdrom=False,
                    snapshot=not persist_overlay,
                    serial_stdio=True,
                )
                apply_ok = False
                with tempfile.TemporaryFile(dir=tmp_dir) as apply_stderr:
                    apply_proc = subprocess.Popen(
                        apply_cmd,
                        stderr=apply_stderr,
                        stdin=subprocess.PIPE,
                        stdout=subprocess.PIPE,
                        text=False,
                        env=qemu_env,
                    )
                    apply_console = SerialConsole(apply_proc, apply_log)
                    try:
                        with windows_monitor(apply_sock, apply_proc) as apply_monitor:
                            apply_info = _drive_linux_phase(
                                phase_name="update_apply",
                                console=apply_console,
                                distro=args.distro,
                                run_id=run_id,
                                linux_user=linux_user,
                                linux_password=linux_password,
                                timeout_s=args.phase_timeout_seconds,
                            )
                            pkg_b = apply_info.get("pkg_before", "")
                            pkg_a = apply_info.get("pkg_after", "")
                            update_evidence.update(
                                {
                                    "pkg_before": pkg_b,
                                    "pkg_after": pkg_a,
                                    "pkg_name": apply_info.get("pkg_name"),
                                    "update_exit_code": apply_info.get("update_exit_code"),
                                    "version_changed": bool(pkg_b and pkg_a and pkg_b != pkg_a),
                                }
                            )
                            confirm_guest_shutdown(apply_proc, apply_monitor)
                            apply_ok = True
                    except (HarnessError, OSError, ValueError, TimeoutError, subprocess.TimeoutExpired) as exc:
                        qmp_error = f"{type(exc).__name__}: {exc}"
                        missing.append("linux_clean_shutdown")
                    finally:
                        apply_console.close()
                        _terminate_process(apply_proc)
                if not apply_ok:
                    elapsed_seconds = round(time.monotonic() - phase_started, 2)
                    phase_results.append(
                        {
                            "phase": phase.name,
                            "executed": True,
                            "verified": False,
                            "failure_diagnosis": "package_update_failed",
                            "clean_shutdown_verified": False,
                            "exit_code": apply_proc.returncode,
                            "elapsed_seconds": elapsed_seconds,
                            "required_markers": list(phase.default_markers),
                            "matched_markers": [],
                            "missing_markers": missing,
                            "serial_log": str(apply_log),
                            "serial_log_bytes": apply_log.stat().st_size if apply_log.is_file() else 0,
                            "serial_log_sha256": (
                                hashlib.sha256(apply_log.read_bytes()).hexdigest()
                                if apply_log.is_file()
                                else None
                            ),
                            "screendump": None,
                            "qmp_error": qmp_error,
                            "stderr_tail": "",
                        }
                    )
                    prior_ok = False
                    continue

            with tempfile.TemporaryFile(dir=tmp_dir) as stderr:
                popen_kwargs: dict[str, Any] = {
                    "stderr": stderr,
                    "stdin": subprocess.PIPE if use_stdio else None,
                    "stdout": subprocess.PIPE if use_stdio else subprocess.DEVNULL,
                    "text": not use_stdio,
                    "env": qemu_env,
                }
                proc = subprocess.Popen(cmd, **popen_kwargs)
                console = (
                    SerialConsole(
                        proc, serial_log,
                        max_bytes=WINDOWS_SERIAL_LIMIT if coordinated_phase is not None else None,
                    ) if use_stdio else None
                )
                shutdown_event = None
                exited_before_shutdown = False
                try:
                    with windows_monitor(qmp_socket, proc) as monitor:
                        try:
                            process_identity = checkpoint_controller.read_process_identity(proc.pid)
                        except HarnessError:
                            # Without a stable process identity the cut stays closed.
                            process_identity = None
                        if use_stdio and not windows and console is not None:
                            driver_phase = (
                                "update_verify" if phase.name == "update_and_reboot" else phase.name
                            )
                            driver_info = _drive_linux_phase(
                                phase_name=driver_phase,
                                console=console,
                                distro=args.distro,
                                run_id=run_id,
                                linux_user=linux_user,
                                linux_password=linux_password,
                                timeout_s=args.phase_timeout_seconds,
                                previous_boot_id=first_boot_id,
                                expected_root_uuid=installed_root_uuid,
                                pkg_before=update_evidence.get("pkg_before"),
                                pkg_after=update_evidence.get("pkg_after"),
                                pkg_name=update_evidence.get("pkg_name"),
                            )
                            if phase.name == "installed_linux_boot":
                                installed_root_uuid = driver_info.get("root_uuid")
                                first_boot_id = driver_info.get("boot_id")
                            shutdown_event = confirm_guest_shutdown(proc, monitor)
                            markers_ok, actual_matched, actual_missing = (
                                wait_for_serial_markers(
                                    serial_log,
                                    phase.default_markers,
                                    timeout_seconds=0,
                                    proc=proc,
                                )
                            )
                            if not markers_ok:
                                raise HarnessError(
                                    f"Linux phase markers missing: {actual_missing}"
                                )
                            matched_all = True
                            matched = actual_matched
                            missing = []
                        else:
                            if coordinated_phase is not None and console is not None:
                                request_windows_collector_phase(
                                    console, coordinated_phase, run_id,
                                    timeout_s=args.phase_timeout_seconds,
                                    return_after_request=(
                                        product_enabled and phase.name == "base_windows_boot"
                                    ),
                                )
                            if (product_enabled and phase.name == "base_windows_boot"
                                    and console is not None and product_inputs is not None):
                                if not persist_overlay:
                                    raise HarnessError("Product barrier requires a persistent overlay")
                                product_result = drive_windows_product_phase(
                                    console=console,
                                    proc=proc,
                                    monitor=monitor,
                                    serial_log=serial_log,
                                    run_id=run_id,
                                    timeout_s=float(args.phase_timeout_seconds),
                                    overlay=guest_overlay,
                                    checkpoint_dir=checkpoint_dir,
                                    checkpoint_kwargs={
                                        "overlay": guest_overlay,
                                        "candidate_head": candidate_head or "",
                                        "platform": platform or "",
                                        "distro": args.distro,
                                        "iso_sha256": iso_sha_verified or "",
                                        "ovmf_vars": (
                                            ovmf_vars_copy if args.firmware == "uefi-gpt" else None
                                        ),
                                        "ovmf_code": ovmf_code,
                                        "qmp_socket": qmp_socket,
                                        "source_sha256": getattr(
                                            args, "decompressed_backing_sha256", None
                                        ),
                                    },
                                    process_identity=process_identity,
                                    product_sha256=product_inputs["sha256"],
                                    vnc_port=(5900 + vnc_display) if vnc_display is not None else None,
                                )
                                pre_linux_checkpoint = product_result["checkpoint"]
                                pre_linux_verified = True
                                active_overlay = product_result["snapshot_overlay"]
                                guest_overlay = active_overlay
                            matched_all, matched, missing = wait_for_serial_markers(
                                serial_log,
                                phase.default_markers,
                                timeout_seconds=0 if coordinated_phase is not None else args.phase_timeout_seconds,
                                proc=proc,
                                require_windows_integrity=windows,
                            )
                            exited_before_shutdown = proc.poll() is not None
                            if windows and matched_all:
                                if coordinated_phase is not None and console is not None:
                                    shutdown_event = confirm_windows_shutdown_with_console(
                                        proc, monitor, console
                                    )
                                else:
                                    shutdown_event = confirm_windows_shutdown(proc, monitor)
                                phase_id = "baseline" if phase.name == "base_windows_boot" else "return"
                                verify_windows_shutdown_request(
                                    serial_log.read_text(encoding="utf-8", errors="replace"),
                                    phase_id, phase.default_markers[0],
                                )
                            elif not windows and matched_all:
                                shutdown_event = confirm_guest_shutdown(proc, monitor)
                        if not matched_all:
                            dump = evidence_dir / f"{phase.name}-failure.ppm"
                            if qmp_screendump(monitor, dump):
                                screendump_path = str(dump)
                except (HarnessError, OSError, ValueError, TimeoutError, subprocess.TimeoutExpired) as exc:
                    qmp_error = f"{type(exc).__name__}: {exc}"
                    matched_all = False
                    missing.append("windows_clean_shutdown" if windows else "linux_clean_shutdown")
                finally:
                    if console is not None:
                        console.close()
                    _terminate_process(proc)
                stderr_size = stderr.seek(0, os.SEEK_END)
                stderr.seek(max(0, stderr_size - 4000))
                stderr_tail = stderr.read().decode("utf-8", errors="replace")[-1000:]

            guest_ok = windows and matched_all and shutdown_event is not None
            offline_error = None
            identity_error = None
            identity_observation: dict[str, str] | None = None
            if guest_ok:
                try:
                    if not persist_overlay:
                        raise HarnessError("Offline verification requires persistent overlay")
                    if owned_chain is not None:
                        revalidate_owned_image_chain(owned_chain)
                        if phase.name == "base_windows_boot":
                            baseline_chain_revalidated = True
                    checkpoint = capture_owned_state_checkpoint(
                        guest_overlay, ovmf_vars_copy if args.firmware == "uefi-gpt" else None,
                    )
                    checkpoints[phase.name] = checkpoint
                    try:
                        identity_observation = verify_windows_identity(
                            serial_log.read_text(encoding="utf-8", errors="replace"), guest_overlay,
                            platform=platform, run_id=run_id,
                            phase="baseline" if phase.name == "base_windows_boot" else "return",
                            baseline=(
                                baseline_windows_identity
                                if phase.name != "base_windows_boot" else None
                            ),
                        )
                        if phase.name == "base_windows_boot":
                            baseline_windows_identity = identity_observation
                    except Exception as exc:
                        identity_error = f"{type(exc).__name__}: {exc}"
                        raise
                    guest_hashes = guest_seed.parse_windows_integrity_markers(
                        serial_log.read_text(encoding="utf-8", errors="replace"))
                    if not all(key in guest_hashes for key in guest_seed.GUEST_FIELDS):
                        raise HarnessError("Incomplete final guest evidence")
                    offline[phase.name] = offline_bcd(guest_overlay, guest_hashes["esp"])
                    if offline[phase.name] != offline["base_windows_boot"]:
                        raise HarnessError("Offline BCD changed after Windows return")
                    verify_owned_state_checkpoint(
                        checkpoint, guest_overlay,
                        ovmf_vars_copy if args.firmware == "uefi-gpt" else None,
                    )
                    checkpoint_verified = True
                    if phase.name == "base_windows_boot" and process_identity is None:
                        pre_linux_blocker = "checkpoint_process_identity_missing"
                    if (phase.name == "base_windows_boot" and pre_linux_checkpoint is not None):
                        # The barrier already captured the pre-Linux cut live.
                        # Later boots must start from its OVMF vars bytes.
                        cut_vars = checkpoint_dir / checkpoint_controller.CHECKPOINT_OVMF_VARS_NAME
                        if cut_vars.is_file() and ovmf_vars_copy is not None:
                            os.unlink(ovmf_vars_copy)
                            shutil.copy2(cut_vars, ovmf_vars_copy)
                    if (phase.name == "base_windows_boot" and process_identity is not None
                            and pre_linux_checkpoint is None):
                        try:
                            pre_linux_checkpoint = (
                                checkpoint_controller.capture_pre_linux_checkpoint(
                                    overlay=guest_overlay,
                                    checkpoint_dir=checkpoint_dir,
                                    run_id=run_id,
                                    candidate_head=candidate_head or "",
                                    platform=platform or "",
                                    distro=args.distro,
                                    iso_sha256=iso_sha_verified or "",
                                    ovmf_vars=(
                                        ovmf_vars_copy
                                        if args.firmware == "uefi-gpt" else None
                                    ),
                                    ovmf_code=ovmf_code,
                                    process=process_identity,
                                    transport={
                                        "qmp": {
                                            "socket": str(qmp_socket),
                                            "peer_pid": process_identity.pid,
                                            "peer_uid": process_identity.uid,
                                            "start_time_ticks": process_identity.start_time_ticks,
                                        },
                                        "vnc": {"used": False},
                                        "ssh": {"used": False},
                                    },
                                    source_sha256=getattr(
                                        args, "decompressed_backing_sha256", None
                                    ),
                                )
                            )
                            checkpoint_controller.verify_pre_linux_checkpoint(
                                pre_linux_checkpoint,
                                run_id=run_id,
                                candidate_head=candidate_head or "",
                                platform=platform or "",
                                distro=args.distro,
                                iso_sha256=iso_sha_verified or "",
                            )
                        except HarnessError as exc:
                            pre_linux_checkpoint = None
                            pre_linux_verified = False
                            pre_linux_blocker = getattr(exc, "reason", type(exc).__name__)
                        else:
                            pre_linux_verified = True
                            # The temporary OVMF vars copy is replaced by the
                            # checkpointed bytes, so later boots start from the cut.
                            cut_vars = (
                                checkpoint_dir
                                / checkpoint_controller.CHECKPOINT_OVMF_VARS_NAME
                            )
                            if cut_vars.is_file() and ovmf_vars_copy is not None:
                                os.unlink(ovmf_vars_copy)
                                shutil.copy2(cut_vars, ovmf_vars_copy)
                except Exception as exc:
                    matched_all = False
                    if identity_error:
                        missing.append("windows_identity")
                    else:
                        offline_error = f"{type(exc).__name__}: {exc}"
                        missing.append("offline_bcd")

            elapsed_seconds = round(time.monotonic() - phase_started, 2)
            serial_bytes = serial_log.stat().st_size if serial_log.is_file() else 0
            serial_sha256 = (
                hashlib.sha256(serial_log.read_bytes()).hexdigest()
                if serial_log.is_file()
                else None
            )
            if matched_all:
                diagnosis = "ok"
            elif identity_error:
                diagnosis = "windows_identity_failed"
            elif offline_error:
                diagnosis = "offline_bcd_failed"
            elif "windows_clean_shutdown" in missing:
                diagnosis = "windows_shutdown_failed"
            elif "linux_clean_shutdown" in missing:
                diagnosis = "linux_shutdown_failed"
            elif exited_before_shutdown and proc.returncode:
                diagnosis = "qemu_exited_with_error"
            elif "windows_collector_failed" in missing:
                diagnosis = "windows_collector_failed"
            elif serial_bytes == 0:
                diagnosis = "no_serial_output"
            elif exited_before_shutdown:
                diagnosis = "qemu_exited_before_markers"
            else:
                diagnosis = "markers_missing_timeout"
            phase_results.append(
                {
                    "phase": phase.name,
                    "executed": True,
                    "verified": bool(matched_all),
                    "failure_diagnosis": diagnosis,
                    **({
                        "guest_boot_verified": all(m in matched for m in phase.default_markers),
                        "clean_shutdown_verified": guest_ok,
                        "qmp_shutdown_event": shutdown_event,
                        "offline_bcd_sha256": offline.get(phase.name),
                        "offline_error": offline_error,
                        "windows_identity_observation": identity_observation,
                        "windows_identity_error": identity_error,
                    } if windows else {}),
                    **({"clean_shutdown_verified": matched_all and shutdown_event is not None,
                        "qmp_shutdown_event": shutdown_event,
                        "driver_info": driver_info} if not windows else {}),
                    "exit_code": proc.returncode,
                    "elapsed_seconds": elapsed_seconds,
                    "required_markers": list(phase.default_markers),
                    "matched_markers": matched,
                    "missing_markers": missing,
                    "serial_log": str(serial_log),
                    "serial_log_bytes": serial_bytes,
                    "serial_log_sha256": serial_sha256,
                    "screendump": screendump_path,
                    "qmp_error": qmp_error,
                    "stderr_tail": stderr_tail,
                }
            )
            prior_ok = bool(matched_all)

            if phase.name == "update_and_reboot" and matched_all and interactive_linux:
                up_text = serial_log.read_text(encoding="utf-8", errors="replace")
                up_ok, up_kv, up_errs = guest_seed.verify_update_reboot_evidence(
                    up_text,
                    expected_distro=args.distro,
                    expected_root_uuid=installed_root_uuid or "",
                    previous_boot_id=first_boot_id or "",
                    run_id=run_id,
                )
                post_update_boot_id = up_kv.get("GASLUX_BOOT_ID")
                update_evidence["boot_id_changed"] = bool(
                    first_boot_id and post_update_boot_id and post_update_boot_id != first_boot_id
                )
                update_evidence["errors"] = up_errs
                update_evidence["verified"] = up_ok
                if not up_ok:
                    prior_ok = False
                    phase_results[-1]["verified"] = False
                    phase_results[-1]["failure_diagnosis"] = "update_evidence_invalid"

            if phase.name == "uninstall_and_rollback" and matched_all:
                rollback_evidence = {
                    "efi_removed": driver_info.get("efi_removed", False),
                    "win_entry_ok": driver_info.get("win_entry_ok", False),
                    "rollback_exit_code": driver_info.get("rollback_exit_code"),
                    "verified": bool(
                        driver_info.get("efi_removed")
                        and driver_info.get("win_entry_ok")
                        and driver_info.get("rollback_exit_code") == "0"
                    ),
                }
                if rollback_evidence["verified"] and interactive_linux:
                    # AC6: Independent post-uninstall Windows boot verification.
                    pu_log = evidence_dir / "post_uninstall_windows_boot-serial.log"
                    pu_log.unlink(missing_ok=True)
                    pu_sock = tmp_dir / "pu.sock"
                    pu_cmd = build_phase_qemu_command(
                        overlay=guest_overlay,
                        firmware=args.firmware,
                        kvm_available=kvm_available,
                        memory_mb=args.memory_mb,
                        cpus=args.cpus,
                        serial_log=pu_log,
                        ovmf_code=ovmf_code,
                        ovmf_vars_copy=ovmf_vars_copy,
                        qmp_socket=pu_sock,
                        iso_path=None,
                        seed_disk=seed_disk,
                        boot_from_cdrom=False,
                        snapshot=not persist_overlay,
                        serial_stdio=coordinate_windows,
                    )
                    pu_ok = False
                    pu_error: str | None = None
                    pu_bcd: str | None = None
                    with tempfile.TemporaryFile(dir=tmp_dir) as pu_stderr:
                        pu_proc = subprocess.Popen(
                            pu_cmd, stdin=subprocess.PIPE if coordinate_windows else None,
                            stdout=subprocess.PIPE if coordinate_windows else subprocess.DEVNULL,
                            stderr=pu_stderr, text=not coordinate_windows,
                            env=qemu_env,
                        )
                        pu_console = (
                            SerialConsole(pu_proc, pu_log, max_bytes=WINDOWS_SERIAL_LIMIT)
                            if coordinate_windows else None
                        )
                        try:
                            with windows_monitor(pu_sock, pu_proc) as pu_monitor:
                                if pu_console is not None:
                                    request_windows_collector_phase(
                                        pu_console, "post_uninstall", run_id,
                                        timeout_s=args.phase_timeout_seconds,
                                    )
                                matched_pu, _, pu_missing = wait_for_serial_markers(
                                    pu_log,
                                    ("GASLUX_WINDOWS_UNINSTALL_OK",),
                                    timeout_seconds=0 if coordinate_windows else args.phase_timeout_seconds,
                                    proc=pu_proc,
                                    require_windows_integrity=True,
                                )
                                if not matched_pu:
                                    raise HarnessError(f"Post-uninstall Windows markers missing: {pu_missing}")
                                pu_bcd = post_uninstall_offline_bcd(
                                    pu_proc, pu_monitor, pu_log, guest_overlay, pu_console, owned_chain
                                )
                                verify_windows_identity(
                                    pu_log.read_text(encoding="utf-8", errors="replace"),
                                    guest_overlay,
                                    platform=platform, run_id=run_id, phase="post_uninstall",
                                    baseline=baseline_windows_identity,
                                )
                                if pu_bcd != offline.get("base_windows_boot"):
                                    raise HarnessError("Offline BCD changed after uninstall")
                                pu_flags, _, _ = guest_seed.verify_windows_integrity_pair(
                                    evidence_dir / "base_windows_boot-serial.log",
                                    pu_log,
                                    baseline_bcd=offline.get("base_windows_boot"),
                                    return_bcd=pu_bcd,
                                )
                                base_text = (evidence_dir / "base_windows_boot-serial.log").read_text(
                                    encoding="utf-8", errors="replace"
                                )
                                pu_text = pu_log.read_text(encoding="utf-8", errors="replace")
                                pu_binding = None
                                try:
                                    pu_binding = guest_seed.require_transaction_binding(
                                        base_text, pu_text, run_id=run_id, phase="post_uninstall"
                                    )
                                except ValueError:
                                    pu_binding = None
                                pu_geom_ok, pu_geom_errs = guest_seed.verify_windows_geometry(
                                    base_text, pu_text, run_id=run_id, phase="post_uninstall",
                                    binding=pu_binding,
                                    plan=(product_result["plan"] if product_result is not None else
                                          _read_optional_json(getattr(args, "installation_plan", None))),
                                )
                                if not all(pu_flags.values()) or not pu_geom_ok:
                                    raise HarnessError(
                                        f"Post-uninstall integrity/geometry mismatch: flags={pu_flags} geom={pu_geom_errs}"
                                    )
                                pu_ok = True
                        except (HarnessError, OSError, ValueError, TimeoutError, subprocess.TimeoutExpired) as exc:
                            pu_error = f"{type(exc).__name__}: {exc}"
                        finally:
                            if pu_console is not None:
                                pu_console.close()
                            _terminate_process(pu_proc)
                    post_uninstall_result = {
                        "verified": pu_ok,
                        "offline_bcd_sha256": pu_bcd,
                        "serial_log": str(pu_log),
                        "error": pu_error,
                    }

        product_plan = product_result["plan"] if product_result is not None else None
        product_state = product_result["state"] if product_result is not None else None
        product_ack = product_result["acknowledgement"] if product_result is not None else None
        host_plan = product_plan or _read_optional_json(getattr(args, "installation_plan", None))
        host_state = product_state or _read_optional_json(getattr(args, "installation_state", None))
        host_ack = product_ack or _read_optional_json(getattr(args, "acknowledgement", None))
        if args.dry_run:
            integrity_flags = {field: False for field in guest_seed.INTEGRITY_FIELDS}
            baseline_hashes: dict[str, str] = {}
            return_hashes: dict[str, str] = {}
            geometry_verified = False
        else:
            base_log = evidence_dir / "base_windows_boot-serial.log"
            ret_log = evidence_dir / "windows_return_boot-serial.log"
            integrity_flags, baseline_hashes, return_hashes = guest_seed.verify_windows_integrity_pair(
                base_log,
                ret_log,
                baseline_bcd=offline.get("base_windows_boot"),
                return_bcd=offline.get("windows_return_boot"),
            )
            base_text = base_log.read_text(encoding="utf-8", errors="replace") if base_log.is_file() else ""
            ret_text = ret_log.read_text(encoding="utf-8", errors="replace") if ret_log.is_file() else ""
            try:
                transaction_binding = guest_seed.require_transaction_binding(
                    base_text, ret_text, run_id=run_id, phase="return"
                )
            except ValueError:
                transaction_binding = None
            geometry_verified, _ = guest_seed.verify_windows_geometry(
                base_text, ret_text, run_id=run_id, phase="return",
                binding=transaction_binding, plan=host_plan,
            )
            checkpoint_verified = (
                checkpoint_verified
                and pre_linux_verified
                and pre_linux_checkpoint is not None
                and set(checkpoints) >= {"base_windows_boot", "windows_return_boot"}
            )
            if linux_child is not None and pre_linux_verified:
                try:
                    checkpoint_controller.verify_linux_child_overlay(
                        linux_child, pre_linux_checkpoint
                    )
                except HarnessError as exc:
                    pre_linux_verified = False
                    checkpoint_verified = False
                    linux_child_blocker = getattr(exc, "reason", type(exc).__name__)

        post_uninstall_verified = bool(
            not args.dry_run
            and rollback_evidence.get("verified")
            and post_uninstall_result is not None
            and post_uninstall_result.get("verified")
            and all(integrity_flags.values())
            and geometry_verified
        )
        all_phases_ok = (not args.dry_run) and all(item["verified"] for item in phase_results)
        # R5/R6: the host documents must carry one transaction id in the plan,
        # the durable state ledger and the structured acknowledgement. The
        # receipt never asserts a binding that the documents do not prove.
        host_binding = checkpoint_controller.host_transaction_binding(
            host_plan, host_state, host_ack,
        )
        product_verified = bool(
            product_enabled
            and product_result is not None
            and pre_linux_verified
            and pre_linux_checkpoint is not None
            and product_result["checkpoint"] is pre_linux_checkpoint
            and host_binding["verified"]
            and host_binding["checkpoint_verified"]
        )
        if product_result is not None:
            product_dir = evidence_dir / "product"
            product_dir.mkdir(parents=True, exist_ok=True)
            for name, value in (
                ("plan", product_result["plan"]),
                ("state", product_result["state"]),
                ("acknowledgement", product_result["acknowledgement"]),
            ):
                (product_dir / f"{name}.json").write_text(
                    json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8"
                )
        full_verified = (
            all_phases_ok
            and all(integrity_flags.values())
            and geometry_verified
            and transaction_binding is not None
            and host_binding["verified"]
            and product_verified
            and checkpoint_verified
            and bool(update_evidence.get("verified"))
            and post_uninstall_verified
        )
        receipt = {
            "schema": "gaslux-vm-lifecycle-receipt-v1",
            "run_id": run_id,
            "distro": args.distro,
            "os_release_id": guest_seed.expected_os_release_id(args.distro),
            "firmware": args.firmware,
            "windows_platform_requested": platform,
            "windows_identity_authenticated": False,
            "candidate_head": candidate_head,
            "base_sha": base_sha,
            "status": "dry_run_validated" if args.dry_run else (
                "full_lifecycle_verified" if full_verified else "incomplete_or_unverified"
            ),
            "qemu_accel": "kvm" if kvm_available else "tcg",
            "qemu_cpu_model": "host" if kvm_available else "max",
            "persist_overlay": persist_overlay,
            "owned_image_chain": {
                "requested": bool(backing_image),
                "before_boot_checked": owned_chain is not None,
                "after_baseline_checked": baseline_chain_revalidated,
                "qcow_virtual_size_bytes": owned_chain.virtual_size if owned_chain is not None else None,
                "source_authenticated": bool(
                    pre_linux_checkpoint is not None
                    and pre_linux_checkpoint.source.get("authenticated")
                ),
                "transaction_binding_verified": bool(host_binding["verified"]),
                "transaction_binding_report": host_binding,
                "transaction_binding": (
                    transaction_binding.receipt() if transaction_binding is not None else None
                ),
                "checkpoint_verified": checkpoint_verified,
                "checkpoints": {name: item.receipt() for name, item in checkpoints.items()},
            },
            "iso_sha256_verified": iso_sha_verified,
            "pre_linux_checkpoint": (
                pre_linux_checkpoint.receipt() if pre_linux_checkpoint is not None else None
            ),
            "pre_linux_checkpoint_verified": bool(
                pre_linux_verified and pre_linux_checkpoint is not None
            ),
            "pre_linux_checkpoint_blocker": pre_linux_blocker,
            "linux_child_overlay": linux_child.receipt() if linux_child is not None else None,
            "linux_child_overlay_blocker": linux_child_blocker,
            "installed_root_uuid": installed_root_uuid,
            "first_boot_id": first_boot_id,
            "post_update_boot_id": post_update_boot_id,
            "windows_integrity_verified": integrity_flags,
            "windows_geometry_verified": geometry_verified,
            "windows_baseline_hashes": baseline_hashes,
            "windows_return_hashes": return_hashes,
            "product_execution": {
                "configured": product_inputs is not None,
                "verified": product_verified,
                "candidate_head": (
                    product_inputs["candidate_head"] if product_inputs is not None else None
                ),
                "product_sha256": (
                    product_inputs["sha256"] if product_inputs is not None else None
                ),
                "product_size_bytes": (
                    product_inputs["size_bytes"] if product_inputs is not None else None
                ),
                "transaction_id": (
                    product_result["transaction_id"] if product_result is not None else None
                ),
                "checkpoint_id": (
                    product_result["checkpoint_id"] if product_result is not None else None
                ),
                "provenance_manifest": (
                    product_inputs["manifest"] if product_inputs is not None else None
                ),
            },
            "update_evidence": update_evidence,
            "rollback_evidence": rollback_evidence,
            "post_uninstall_windows_boot": post_uninstall_result,
            "post_uninstall_windows_verified": post_uninstall_verified,
            "physical_disk_touched": False,
            "full_lifecycle_verified": full_verified,
            "release_eligible": False,
            "phases": phase_results,
        }
        receipt_path.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        return receipt


def _read_optional_json(path: str | None) -> dict[str, Any] | None:
    """Read one optional coordination document; a missing file proves nothing."""
    if not path:
        return None
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--overlay", required=True, help="Path to disposable QCOW2 overlay file.")
    parser.add_argument("--owned-backing-image",
                        help="Optional QCOW2 backing file in the overlay's private workspace.")
    parser.add_argument("--firmware", required=True, choices=boot_harness.SUPPORTED_FIRMWARES)
    parser.add_argument("--platform", choices=VALID_PLATFORMS,
                        help="Requested Windows client platform; required outside dry-run.")
    parser.add_argument("--distro", required=True)
    parser.add_argument("--run-id", help="Optional unique run identifier bound into guest evidence.")
    parser.add_argument("--candidate-head", help="Optional 40-hex exact candidate HEAD SHA to bind.")
    parser.add_argument("--base-sha", help="Optional 40-hex exact base branch SHA to bind.")
    parser.add_argument("--iso", help="Optional read-only distro ISO for install handoff.")
    parser.add_argument("--iso-sha256", help="Required 64-hex SHA-256 when --iso is provided.")
    parser.add_argument("--seed-disk", help="Optional read-only raw seed disk.")
    parser.add_argument("--live-efi-disk", help="Optional disposable GPT EFI disk for live ISO bootstrap only.")
    parser.add_argument("--evidence-dir", required=True, help="Directory for per-phase serial logs.")
    parser.add_argument("--receipt", required=True, help="Output JSON receipt path.")
    parser.add_argument("--memory-mb", type=int, default=4096)
    parser.add_argument("--cpus", type=int, default=2)
    parser.add_argument("--phase-timeout-seconds", type=int, default=300)
    parser.add_argument("--ovmf-code")
    parser.add_argument("--ovmf-vars")
    parser.add_argument("--interactive-linux", action="store_true")
    parser.add_argument("--coordinate-windows-collector", action="store_true",
                        help="Request return collectors only during their intended Windows phases.")
    parser.add_argument("--installation-plan",
                        help="Optional host installation-plan.json for the transaction binding.")
    parser.add_argument("--installation-state",
                        help="Optional durable installation-state.json for the same binding.")
    parser.add_argument("--acknowledgement",
                        help="Optional structured unattended acknowledgement document.")
    parser.add_argument("--product-exe",
                        help="Compiled standalone Libertix.exe matching the candidate head.")
    parser.add_argument("--product-provenance",
                        help="Build provenance manifest binding the executable to the candidate head.")
    parser.add_argument("--product-config",
                        help="Launcher config with the existing unattended installation options.")
    parser.add_argument("--product-filepool",
                        help="Local filepool directory injected beside the product executable.")
    parser.add_argument("--linux-user", default="gaslux")
    parser.add_argument("--linux-password", default="")
    parser.add_argument(
        "--decompressed-backing-sha256",
        help="SHA-256 of the decompressed backing image; required to authenticate "
             "the pre-Linux checkpoint source. Missing means source_authenticated=false.",
    )
    parser.add_argument("--persist-overlay", action="store_true")
    parser.add_argument("--force-tcg", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    try:
        args = parse_args(argv)
        receipt = run_lifecycle(args)
        if not args.dry_run and receipt.get("full_lifecycle_verified") is not True:
            print(
                "GASLUX_LIFECYCLE_ERROR: real lifecycle is incomplete or unverified",
                file=sys.stderr,
            )
            return 3
        return 0
    except HarnessError as exc:
        print(f"GASLUX_LIFECYCLE_ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
