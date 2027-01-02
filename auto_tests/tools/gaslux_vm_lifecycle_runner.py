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
from contextlib import ExitStack, contextmanager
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
SERVICING_HEARTBEAT_RE = re.compile(
    rb"^GASLUX_REBOOT_DIAG=wait_servicing=active procs=(?:TiWorker|TrustedInstaller)(?:,(?:TiWorker|TrustedInstaller))?$"
)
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
        raise HarnessError(
            "Owned overlay/OVMF checkpoint changed after the cut",
            code="offline_checkpoint_changed",
        )


SECURE_BOOT_HOST_BINDING_SCHEMA = "gaslux-secure-boot-host-binding-v1"


def _canonical_json_sha256(value: object) -> str:
    encoded = json.dumps(
        value, ensure_ascii=True, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def secure_boot_candidate_sha256(candidate_head: str) -> str:
    """64-hex candidate identity passed to the observer for a 40-hex HEAD."""
    if not SHA40_RE.fullmatch(candidate_head or ""):
        raise HarnessError("Secure Boot candidate binding needs a 40-hex candidate HEAD")
    return hashlib.sha256(f"gaslux-candidate-head:{candidate_head}".encode("ascii")).hexdigest()


def secure_boot_firmware_configuration_sha256(
    firmware: str, ovmf_code_sha256: str | None, ovmf_vars_template_sha256: str | None
) -> str:
    """Digest of the firmware configuration the host itself launched."""
    return _canonical_json_sha256({
        "firmware": firmware,
        "ovmfCodeSha256": ovmf_code_sha256,
        "ovmfVarsTemplateSha256": ovmf_vars_template_sha256,
    })


def secure_boot_observation_host_binding(
    observation_path: Path,
    *,
    candidate_head: str | None,
    media_sha256: str | None,
    firmware: str,
    ovmf_code_sha256: str | None,
    ovmf_vars_template_sha256: str | None,
    secure_boot_capable: bool,
    transaction_id: str | None,
) -> dict[str, Any]:
    """Bind an observation file to host-launched run identity.

    Every tuple value comes from the host's own inputs (verified ISO hash,
    candidate HEAD, OVMF files it launched, verified transaction binding). The
    observation is only hashed and cross-checked, never trusted for them.
    This function does not retrieve the observation from the VM: the caller
    must supply bytes it obtained over a host-controlled channel (for example
    the QEMU serial stream it launched). A caller-supplied file is a trusted
    input of this export, not proof of where the bytes came from.
    """
    validate_regular_file_path(observation_path, "secure boot observation", must_exist=True)
    try:
        observation = json.loads(observation_path.read_bytes().decode("utf-8"))
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        raise HarnessError("Secure Boot observation is not valid JSON") from exc
    if not isinstance(observation, dict):
        raise HarnessError("Secure Boot observation must be a JSON object")
    if not (media_sha256 and SHA256_RE.fullmatch(media_sha256)):
        raise HarnessError("Secure Boot binding needs the host-verified media SHA-256")
    if not (transaction_id and re.fullmatch(r"[0-9a-f]{32}", transaction_id)):
        raise HarnessError("Secure Boot binding needs a host-verified transaction ID")
    if firmware == "uefi-gpt":
        mode = "uefi"
        if not (ovmf_code_sha256 and ovmf_vars_template_sha256):
            raise HarnessError("Secure Boot binding needs the launched OVMF digests")
    elif firmware == "bios-mbr":
        mode = "bios"
        secure_boot_capable = False
    else:
        raise HarnessError(f"Unsupported firmware for Secure Boot binding: {firmware}")
    tuple_values = {
        "candidateSha256": secure_boot_candidate_sha256(candidate_head or ""),
        "mediaSha256": media_sha256,
        "firmwareConfigurationSha256": secure_boot_firmware_configuration_sha256(
            firmware, ovmf_code_sha256, ovmf_vars_template_sha256
        ),
        "transactionId": transaction_id,
    }
    evidence = observation.get("evidence")
    claimed = evidence.get("binding") if isinstance(evidence, dict) else None
    if claimed != tuple_values:
        raise HarnessError("Secure Boot observation binding differs from the host run identity")
    return {
        "schema": SECURE_BOOT_HOST_BINDING_SCHEMA,
        "observationSha256": _canonical_json_sha256(observation),
        **tuple_values,
        "firmwareMode": mode,
        "secureBootCapable": bool(secure_boot_capable),
    }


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


def verify_product_binding(exe_path: Path, manifest_path: Path, expected_sha256: str,
                           *, candidate_head: str | None, base_sha: str | None) -> dict[str, Any]:
    """Bind the compiled product executable to the exact candidate and SHA.

    The manifest is written by the uncredentialed Windows build job. The hash
    is recomputed from the executable bytes and must equal both the manifest
    and the caller's pin; the candidate SHA must equal the run SHA.
    """
    validate_regular_file_path(exe_path, "product", must_exist=True)
    validate_regular_file_path(manifest_path, "product_manifest", must_exist=True)
    expected = (expected_sha256 or "").strip().lower()
    if not SHA256_RE.fullmatch(expected):
        raise HarnessError("Invalid expected product SHA-256")
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise HarnessError("Product build manifest is not valid JSON") from exc
    if not isinstance(manifest, dict) or manifest.get("schema") != "gaslux-product-build-v1":
        raise HarnessError("Product build manifest schema is invalid")
    bound_sha = (candidate_head or base_sha or "").strip().lower()
    if not SHA40_RE.fullmatch(bound_sha):
        raise HarnessError("Product binding requires the run candidate or base SHA")
    actual = boot_harness.sha256_file(exe_path)
    manifest_sha = str(manifest.get("exe_sha256", "")).lower()
    if actual != expected or manifest_sha != expected:
        raise HarnessError(
            f"Product SHA-256 mismatch: expected {expected}, manifest {manifest_sha}, actual {actual}"
        )
    if str(manifest.get("candidate_sha", "")).lower() != bound_sha:
        raise HarnessError("Product build is bound to a different candidate SHA")
    return {
        "verified": True,
        "path": str(exe_path),
        "sha256": actual,
        "candidate_sha": bound_sha,
        "manifest": str(manifest_path),
    }


def prepare_owned_windows_collector(
    overlay: Path,
    backing: Path,
    collector: Path,
    run_id: str,
    *,
    run_product: bool = False,
    distribution: str = "",
    linux_size_gib: int = 0,
    linux_username: str = "",
    linux_password: str = "",
    computer_name: str = "",
    expected_product_sha256: str = "",
) -> None:
    if not RUN_ID_RE.fullmatch(run_id):
        raise HarnessError("Windows collector coordination requires a safe run ID")
    validate_regular_file_path(collector, "collector", must_exist=True)
    command = (
        "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass "
        "-File C:\\Windows\\GasluxIntegrity.ps1 -Phase baseline -ScheduleReturn "
        f"-ShutdownAfterCollection -RequireHostPhaseRequest -RunId {run_id}"
    )
    if run_product:
        if (not re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,62}", distribution)
                or type(linux_size_gib) is not int or not 8 <= linux_size_gib <= 2048
                or not re.fullmatch(r"[a-z][a-z0-9_-]{0,31}", linux_username)
                or not re.fullmatch(r"[A-Za-z0-9._@-]{12,64}", linux_password)
                or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{0,14}", computer_name)
                or SHA256_RE.fullmatch(expected_product_sha256 or "") is None):
            raise HarnessError("Invalid unattended product parameters for the Windows collector")
        command += (
            f" -RunProduct -Distribution {distribution} -LinuxSizeGiB {linux_size_gib}"
            f" -LinuxUsername {linux_username} -LinuxPassword {linux_password}"
            f" -ComputerName {computer_name}"
            f" -ExpectedProductSha256 {expected_product_sha256}"
        )
    chain = capture_owned_image_chain(overlay, backing)
    subprocess.run([
        "virt-customize", "--no-network", "--format", "qcow2", "-a", str(overlay),
        "--upload", f"{collector}:/Windows/GasluxIntegrity.ps1",
        "--firstboot-command", command,
    ], check=True)
    revalidate_owned_image_chain(chain)


class SerialConsoleTimeout(TimeoutError):
    """A serial wait expired; the raw transcript remains in the private log."""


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
        raise SerialConsoleTimeout("Serial console marker timed out")

    def read_until_after(
        self,
        patterns: tuple[bytes, ...] | list[bytes],
        *,
        start_offset: int = 0,
        timeout_s: float = 300.0,
    ) -> tuple[bytes, int]:
        """Wait for any pattern appearing at or after ``start_offset`` in ``self.buf``.

        Returns ``(matched_bytes, next_offset)`` without mutating ``self.buf`` so
        downstream full-line assertions still see the complete transcript while
        looping callers never re-match the same heartbeat token.
        """
        if self.proc.stdout is None:
            raise HarnessError("SerialConsole requires stdout=subprocess.PIPE")
        fd = self.proc.stdout.fileno()
        offset = max(0, start_offset)
        deadline = time.monotonic() + max(0.0, timeout_s)
        while time.monotonic() < deadline:
            best_idx = -1
            best_pat = b""
            for pat in patterns:
                idx = self.buf.find(pat, offset)
                if idx != -1 and (best_idx == -1 or idx < best_idx):
                    best_idx = idx
                    best_pat = pat
            if best_idx != -1:
                return best_pat, best_idx + len(best_pat)
            remaining = max(0.0, min(0.5, deadline - time.monotonic()))
            rlist, _, _ = select.select([fd], [], [], remaining)
            if rlist:
                chunk = os.read(fd, 4096)
                if not chunk:
                    break
                self._record(chunk)
            elif self.proc.poll() is not None:
                break
        raise SerialConsoleTimeout("Serial console marker timed out")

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


class WindowsCollectorStartupTimeout(TimeoutError):
    """The guest never reached its collector request boundary."""


class WindowsCollectorRequestAckTimeout(TimeoutError):
    """The host sent GASLUX_COLLECTOR_REQUEST but the guest never acknowledged it."""


class WindowsCollectorOperationStalled(TimeoutError):
    """The guest acknowledged the request but stopped advancing before shutdown."""


class MalformedCollectorAck(HarnessError):
    """The collector ACK did not match its line protocol."""


class MalformedServicingHeartbeat(HarnessError):
    """A Windows servicing heartbeat did not match its line protocol."""


class WindowsCollectorFailedOrDeferred(HarnessError):
    """The guest collector reported a terminal failure or deferred phase."""


class WindowsProductTerminalFailure(HarnessError):
    """The in-guest product published a terminal failure."""


def phase_error_code(exc: Exception) -> str:
    """Project only host-defined error codes into public lifecycle diagnostics."""
    for error_type, code in (
        (WindowsProductTerminalFailure, "windows_product_terminal_failure"),
        (WindowsCollectorFailedOrDeferred, "windows_collector_failed_or_deferred"),
        (MalformedCollectorAck, "windows_collector_ack_malformed"),
        (MalformedServicingHeartbeat, "windows_servicing_heartbeat_malformed"),
        (SerialConsoleTimeout, "serial_console_timeout"),
        (WindowsCollectorStartupTimeout, "windows_collector_startup_timeout"),
        (WindowsCollectorRequestAckTimeout, "windows_collector_request_ack_timeout"),
        (WindowsCollectorOperationStalled, "windows_collector_operation_stalled"),
        (subprocess.TimeoutExpired, "subprocess_timeout"),
        (TimeoutError, "phase_timeout"),
        (OSError, "host_io_error"),
    ):
        if isinstance(exc, error_type):
            return code
    if isinstance(exc, HarnessError):
        explicit = getattr(exc, "code", None)
        if (isinstance(explicit, str) and explicit
                and re.fullmatch(r"[a-z][a-z0-9_]{0,63}", explicit) is not None):
            return explicit
        return "phase_harness_error"
    if isinstance(exc, ValueError):
        return "invalid_phase_value"
    return "phase_protocol_error"


def _drain_qmp_reset_count(monitor) -> int:
    """Non-blockingly count queued QMP RESET events for startup-timeout diagnostics."""
    if not monitor or not isinstance(monitor[0], socket.socket):
        return 0
    sock, reader = monitor
    resets = 0
    try:
        sock.settimeout(0.05)
        for _ in range(32):
            readable, _, _ = select.select([sock], [], [], 0.0)
            if not readable:
                break
            line = reader.readline()
            if not line:
                break
            event = json.loads(line)
            if event.get("event") == "RESET":
                resets += 1
    except (OSError, ValueError, json.JSONDecodeError):
        pass
    return resets


def request_windows_collector_phase(
    console: SerialConsole, phase: str, run_id: str, *, timeout_s: float,
    startup_timeout_s: float | None = None, on_ready=None, on_settle=None,
    on_servicing=None, on_progress=None, qmp_reset_probe=None,
    servicing_budget_s: float = 360.0,
    max_servicing_heartbeats: int = 12,
    servicing_extension_s: float = 180.0,
    request_ack_timeout_s: float | None = None,
    operation_idle_timeout_s: float | None = None,
    public_diagnostics: dict[str, Any] | None = None,
) -> None:
    if phase not in {"baseline", "return", "post_uninstall"} or not RUN_ID_RE.fullmatch(run_id):
        raise HarnessError("Invalid Windows collector phase or run ID")
    if servicing_budget_s < 0 or max_servicing_heartbeats < 0 or servicing_extension_s <= 0:
        raise HarnessError("Invalid servicing keepalive bounds")
    if request_ack_timeout_s is not None and request_ack_timeout_s <= 0:
        raise HarnessError("Invalid request ack timeout")
    if operation_idle_timeout_s is not None and operation_idle_timeout_s <= 0:
        raise HarnessError("Invalid operation idle timeout")
    start_time = time.monotonic()
    startup_limit = timeout_s if startup_timeout_s is None else startup_timeout_s
    overall_cap = start_time + timeout_s
    deadline = min(start_time + startup_limit, overall_cap)
    servicing_cap = min(deadline + servicing_budget_s, overall_cap)
    settle_seen = False
    servicing_heartbeats = 0
    ack_seen = False
    last_guest_op = ""
    last_product_stage = ""
    last_ledger_rev = -1
    last_download_bytes = 0
    seen_ops: set[str] = set()
    seen_reads: set[str] = set()
    seen_stages: set[str] = set()
    phase_ready_marker = {
        "baseline": "GASLUX_WIN_READY",
        "return": "GASLUX_WINDOWS_RETURN_OK",
        "post_uninstall": "GASLUX_WINDOWS_UNINSTALL_OK",
    }[phase]
    public_product_stages = {
        "compatibility-running", "compatibility-passed",
        "configuration-distribution-applied", "configuration-disk-size-applied",
        "configuration-sharing-applied", "configuration-account-applied",
        "warning-ready", "checkpoint-required", "installation-started", "reboot-ready",
    }
    public_uefi_stages = {
        "secure-boot", "windows-decryption-start", "windows-decryption-complete",
        "live-iso-download", "installer-iso-download", "installer-iso-ready",
        "staging-partition", "live-iso-copy", "temporary-boot", "complete",
    }
    public_collector_ops = {
        "windows_identity", "integrity", "integrity_ESP", "integrity_WINRE", "integrity_DATA",
        "winre_mount", "winre_dism", "winre_hash", "winre_unmount",
        "disk_geometry", "storage", "product", "product_uninstall",
    }
    # Match MaximumLiveIsoBytes in Scripts/uefi/Libertix.Uefi.Downloads.ps1.
    max_product_iso_bytes = 2 * 1024**3

    def report_progress(kind: str, *, accepted: bool = True, **fields: Any) -> None:
        marker = {"kind": kind, **fields}
        if accepted and public_diagnostics is not None:
            public_diagnostics["last_accepted_progress"] = marker
        if on_progress is not None:
            on_progress(marker)

    def _read_rest_of_line(offset: int, max_wait: float) -> tuple[bytes, int]:
        if not hasattr(console, "read_until_after"):
            return b"", offset
        newline_idx = console.buf.find(b"\n", offset)
        if newline_idx == -1:
            _, nl_end = console.read_until_after(
                (b"\n",), start_offset=offset, timeout_s=max(0.0, max_wait)
            )
            return bytes(console.buf[offset:nl_end]).strip(), nl_end
        return bytes(console.buf[offset:newline_idx]).strip(), newline_idx + 1

    def await_line(
        line: str, *, allow_firstboot_settle: bool = False,
        track_execution: bool = False, start_offset: int = 0
    ) -> int:
        nonlocal deadline, servicing_cap, settle_seen, servicing_heartbeats
        nonlocal ack_seen, last_guest_op, last_product_stage, last_ledger_rev, last_download_bytes
        encoded = line.encode("ascii")
        servicing_prefix = b"GASLUX_REBOOT_DIAG=wait_servicing=active"
        ack_token = f"GASLUX_COLLECTOR_ACK={phase}:{run_id}".encode("ascii")
        op_prefix = b"GASLUX_COLLECTOR_OP="
        read_prefix = b"GASLUX_COLLECTOR_READ="
        stage_prefix = b"GASLUX_PRODUCT_STAGE="
        installation_start_ack = b"GASLUX_PRODUCT_STAGE_ACK_CONSUMED=installation-started"
        stage_ack_tokens = (installation_start_ack + b"\n", installation_start_ack + b"\r\n")
        ledger_prefix = b"GASLUX_PRODUCT_LEDGER="
        bytes_prefix = b"GASLUX_PRODUCT_BYTES="
        prod_hb_prefix = b"GASLUX_PRODUCT_HEARTBEAT="
        product_failure_prefix = b"GASLUX_PRODUCT_FAILURE="
        tokens = [encoded + b"\n", encoded + b"\r\n",
                  b"GASLUX_COLLECTOR_ERROR=", b"GASLUX_COLLECTOR_DEFERRED=",
                  product_failure_prefix]
        if allow_firstboot_settle:
            tokens.append(b"GASLUX_FIRSTBOOT_SETTLE=rearmed")
            tokens.append(servicing_prefix)
        if track_execution:
            tokens.extend([
                ack_token,
                op_prefix,
                read_prefix,
                stage_prefix,
                ledger_prefix,
                bytes_prefix,
                prod_hb_prefix,
            ])
            if public_diagnostics is not None:
                tokens.extend(stage_ack_tokens)
        offset = start_offset
        has_cursor = hasattr(console, "read_until_after")
        exec_started = time.monotonic()
        last_progress_time = exec_started
        while True:
            now = time.monotonic()
            remaining = deadline - now
            if track_execution and request_ack_timeout_s is not None and not ack_seen:
                ack_remaining = (exec_started + request_ack_timeout_s) - now
                if ack_remaining <= 0:
                    raise WindowsCollectorRequestAckTimeout(
                        f"Windows collector did not acknowledge {phase}:{run_id} "
                        f"within {request_ack_timeout_s:.1f}s (serial_bytes={len(console.buf)})"
                    )
                remaining = min(remaining, ack_remaining)
            if track_execution and operation_idle_timeout_s is not None:
                idle_remaining = (last_progress_time + operation_idle_timeout_s) - now
                if idle_remaining <= 0:
                    raise WindowsCollectorOperationStalled(
                        f"Windows collector stalled in phase={phase} "
                        f"(ack_seen={ack_seen}, last_op={last_guest_op!r}, "
                        f"last_stage={last_product_stage!r}, "
                        f"idle_s={now - last_progress_time:.1f}, "
                        f"serial_bytes={len(console.buf)})"
                    )
                remaining = min(remaining, idle_remaining)
            if remaining <= 0:
                if track_execution:
                    raw_tail = bytes(console.buf[start_offset:]).decode("utf-8", errors="replace")
                    if "GASLUX_PRODUCT_FAILURE=" in raw_tail:
                        raise WindowsProductTerminalFailure(
                            "Windows product published a terminal failure",
                            code="windows_product_terminal_failure",
                        )
                    if phase_ready_marker in raw_tail:
                        raise TimeoutError(
                            f"Windows shutdown marker timed out after {phase_ready_marker} "
                            f"(phase={phase}, last_op={last_guest_op!r}, serial_bytes={len(console.buf)})"
                        )
                    raise WindowsCollectorOperationStalled(
                        f"Windows collector phase marker timed out before {phase_ready_marker} "
                        f"(phase={phase}, ack_seen={ack_seen}, last_op={last_guest_op!r}, "
                        f"last_stage={last_product_stage!r}, serial_bytes={len(console.buf)})"
                    )
                raise TimeoutError("Windows collector phase request timed out")
            try:
                if has_cursor:
                    matched, offset = console.read_until_after(
                        tuple(tokens), start_offset=offset, timeout_s=remaining
                    )
                else:
                    matched = console.read_until(tuple(tokens), timeout_s=remaining)
            except TimeoutError as exc:
                now = time.monotonic()
                if track_execution and request_ack_timeout_s is not None and not ack_seen and (now - exec_started) >= request_ack_timeout_s:
                    raise WindowsCollectorRequestAckTimeout(
                        f"Windows collector did not acknowledge {phase}:{run_id} "
                        f"within {request_ack_timeout_s:.1f}s (serial_bytes={len(console.buf)})"
                    ) from exc
                if track_execution:
                    raw_tail = bytes(console.buf[start_offset:]).decode("utf-8", errors="replace")
                    if "GASLUX_PRODUCT_FAILURE=" in raw_tail:
                        raise WindowsProductTerminalFailure(
                            "Windows product published a terminal failure",
                            code="windows_product_terminal_failure",
                        ) from exc
                    if phase_ready_marker in raw_tail:
                        raise TimeoutError(
                            f"Windows shutdown marker timed out after {phase_ready_marker} "
                            f"(phase={phase}, last_op={last_guest_op!r}, serial_bytes={len(console.buf)})"
                        ) from exc
                    raise WindowsCollectorOperationStalled(
                        f"Windows collector stalled before {phase_ready_marker} "
                        f"(phase={phase}, ack_seen={ack_seen}, last_op={last_guest_op!r}, "
                        f"last_stage={last_product_stage!r}, "
                        f"idle_s={now - last_progress_time:.1f}, "
                        f"serial_bytes={len(console.buf)})"
                    ) from exc
                raise TimeoutError("Windows collector phase marker timed out") from exc
            if matched.startswith((b"GASLUX_COLLECTOR_ERROR=", b"GASLUX_COLLECTOR_DEFERRED=")):
                raise WindowsCollectorFailedOrDeferred(
                    "Windows collector failed or deferred",
                    code="windows_collector_failed_or_deferred",
                )
            if matched.startswith(product_failure_prefix):
                raise WindowsProductTerminalFailure(
                    "Windows product published a terminal failure",
                    code="windows_product_terminal_failure",
                )
            if track_execution and matched == ack_token:
                try:
                    rest, offset = _read_rest_of_line(offset, max(0.0, deadline - time.monotonic()))
                except TimeoutError:
                    raise MalformedCollectorAck("Missing Windows collector ACK line terminator") from None
                if rest:
                    raise MalformedCollectorAck("Unexpected trailing bytes in Windows collector ACK")
                if ack_seen:
                    raise HarnessError(f"Duplicate Windows collector ACK for {phase}:{run_id}")
                ack_seen = True
                last_progress_time = time.monotonic()
                report_progress("collector_ack")
                continue
            if track_execution and matched in stage_ack_tokens:
                start = offset - len(matched)
                if (phase == "baseline" and ack_seen and last_product_stage == "installation-started"
                        and public_diagnostics is not None and has_cursor
                        and (start == 0 or (start > 0 and console.buf[start - 1] == 0x0A))):
                    # This witness does not acknowledge the collector or extend the watchdog.
                    public_diagnostics["guest_reported_installation_started_ack_consumed"] = True
                continue
            if track_execution and matched in (op_prefix, read_prefix, stage_prefix, ledger_prefix, bytes_prefix, prod_hb_prefix):
                rest, offset = _read_rest_of_line(offset, max(0.0, deadline - time.monotonic()))
                val = rest.decode("utf-8", errors="replace").strip()
                if matched == prod_hb_prefix:
                    # Heartbeat is diagnostic only: NEVER marks ack_seen and NEVER resets idle deadline.
                    report_progress("product_heartbeat", accepted=False)
                    continue
                if not ack_seen:
                    raise HarnessError("Windows collector emitted progress before transaction ACK")
                if matched == op_prefix:
                    if not val.startswith(f"{phase}/") or val in seen_ops:
                        raise HarnessError(
                            f"Invalid or duplicate Windows collector op for phase={phase}"
                        )
                    seen_ops.add(val)
                    operation = val.split("/", 1)[1]
                    operation = operation if operation in public_collector_ops else None
                    last_guest_op = f"{phase}/{operation or 'unlisted'}"
                    last_progress_time = time.monotonic()
                    report_progress("collector_op", operation=operation)
                elif matched == read_prefix:
                    if not val.startswith(f"{phase}/") or val in seen_reads:
                        raise HarnessError(
                            f"Invalid or duplicate Windows collector read for phase={phase}"
                        )
                    seen_reads.add(val)
                    field = val.split("/", 1)[1]
                    field = field if field in {"ESP", "WINRE", "DATA"} else None
                    last_guest_op = f"{phase}/{field or 'unlisted'}"
                    last_progress_time = time.monotonic()
                    report_progress("collector_read", field=field)
                elif matched == stage_prefix:
                    if phase != "baseline" or not val or val in seen_stages:
                        raise HarnessError(
                            f"Invalid or duplicate Windows product stage for phase={phase}"
                        )
                    seen_stages.add(val)
                    stage = val if val in public_product_stages else None
                    last_product_stage = stage or "unlisted"
                    last_guest_op = f"product:{last_product_stage}"
                    last_progress_time = time.monotonic()
                    report_progress("product_stage", stage=stage)
                elif matched == ledger_prefix:
                    if phase != "baseline":
                        raise HarnessError(
                            f"Unexpected Windows product ledger event in phase={phase}"
                        )
                    m_led = re.fullmatch(
                        r"rev=([0-9]+);stage=([A-Za-z0-9._-]+);pct=([0-9]+)", val
                    )
                    if not m_led:
                        raise HarnessError("Malformed Windows product ledger event")
                    if len(m_led.group(1)) > 10 or len(m_led.group(3)) > 3:
                        continue
                    rev_num = int(m_led.group(1))
                    if rev_num > 2**31 - 1 or int(m_led.group(3)) > 100:
                        continue
                    if rev_num <= last_ledger_rev:
                        raise HarnessError(
                            f"Stale or duplicate Windows product ledger revision: {rev_num} <= {last_ledger_rev}"
                        )
                    last_ledger_rev = rev_num
                    stage = m_led.group(2)
                    stage = stage if stage in public_uefi_stages else None
                    last_guest_op = f"ledger:{rev_num}:{stage or 'unlisted'}"
                    last_progress_time = time.monotonic()
                    report_progress("product_ledger", revision=rev_num, stage=stage)
                elif matched == bytes_prefix:
                    if phase != "baseline":
                        raise HarnessError(
                            f"Unexpected Windows product byte progress in phase={phase}"
                        )
                    m_bytes = re.fullmatch(
                        r"bytes=([0-9]+);delta=([0-9]+);stage=([A-Za-z0-9._-]+)", val
                    )
                    if not m_bytes:
                        raise HarnessError("Malformed Windows product byte progress")
                    if len(m_bytes.group(1)) > 10 or len(m_bytes.group(2)) > 10:
                        continue
                    byte_count = int(m_bytes.group(1))
                    if byte_count > max_product_iso_bytes or int(m_bytes.group(2)) > max_product_iso_bytes:
                        continue
                    if byte_count <= last_download_bytes:
                        raise HarnessError(
                            f"Stale or duplicate Windows product byte progress: {byte_count} <= {last_download_bytes}"
                        )
                    last_download_bytes = byte_count
                    stage = m_bytes.group(3)
                    stage = stage if stage in public_uefi_stages else None
                    last_guest_op = f"download:{stage or 'unlisted'}:{byte_count}"
                    last_progress_time = time.monotonic()
                    report_progress("product_bytes", bytes=byte_count, stage=stage)
                continue
            if allow_firstboot_settle and matched == servicing_prefix:
                # Consume full line when cursor-capable so the same line can never re-match.
                if has_cursor:
                    newline_idx = console.buf.find(b"\n", offset)
                    if newline_idx == -1:
                        try:
                            _, nl_end = console.read_until_after(
                                (b"\n",), start_offset=offset, timeout_s=max(0.0, deadline - time.monotonic())
                            )
                            raw_line = bytes(console.buf[offset - len(servicing_prefix) : nl_end]).strip()
                            offset = nl_end
                        except TimeoutError:
                            raise MalformedServicingHeartbeat("Incomplete Windows servicing heartbeat line") from None
                    else:
                        raw_line = bytes(console.buf[offset - len(servicing_prefix) : newline_idx]).strip()
                        offset = newline_idx + 1
                    if not SERVICING_HEARTBEAT_RE.fullmatch(raw_line):
                        raise MalformedServicingHeartbeat("Malformed Windows servicing heartbeat")
                else:
                    raw_lines = bytes(console.buf).splitlines()
                    matching_lines = [
                        item.strip() for item in raw_lines
                        if item.strip().startswith(servicing_prefix)
                    ]
                    if not matching_lines or not all(
                        SERVICING_HEARTBEAT_RE.fullmatch(item) for item in matching_lines
                    ):
                        raise MalformedServicingHeartbeat("Malformed Windows servicing heartbeat")
                servicing_heartbeats += 1
                if servicing_heartbeats > max_servicing_heartbeats:
                    raise TimeoutError("Windows servicing exceeded bounded heartbeat limit")
                now = time.monotonic()
                if now >= servicing_cap:
                    raise TimeoutError("Windows servicing exceeded bounded time cap")
                # Keep startup alive only while Windows emits valid TiWorker/TrustedInstaller
                # servicing heartbeats, strictly bounded by servicing_cap and overall_cap.
                deadline = min(max(deadline, now + servicing_extension_s), servicing_cap)
                if public_diagnostics is not None:
                    public_diagnostics["servicing_heartbeats"] = servicing_heartbeats
                if on_servicing is not None:
                    on_servicing(f"windows_servicing_heartbeat:{servicing_heartbeats}")
                continue
            if allow_firstboot_settle and matched == b"GASLUX_FIRSTBOOT_SETTLE=rearmed":
                if settle_seen:
                    raise HarnessError("Repeated Windows first-boot settle marker")
                settle_seen = True
                # Keep the rearm token in ``tokens`` so any subsequent rearm is
                # explicitly rejected even if a valid ready marker later arrives.
                if has_cursor:
                    nl_idx = console.buf.find(b"\n", offset)
                    if nl_idx != -1:
                        offset = nl_idx + 1
                # Grant Boot 2 one bounded startup window (never exceeding overall_cap).
                boot2_start = time.monotonic()
                if boot2_start >= overall_cap:
                    raise TimeoutError("Windows first-boot settle exhausted overall timeout")
                deadline = min(boot2_start + min(startup_limit, timeout_s), overall_cap)
                servicing_cap = min(deadline + servicing_budget_s, overall_cap)
                servicing_heartbeats = 0
                if on_settle is not None:
                    on_settle("windows_firstboot_settle_rearmed")
                continue
            lines = bytes(console.buf).decode("utf-8", errors="replace").splitlines()
            product_failures = [
                item for item in lines if item.startswith("GASLUX_PRODUCT_FAILURE=")
            ]
            if product_failures:
                # Terminal product failure classification is deterministic: any
                # product failure marker present in the buffer wins over ready or
                # shutdown markers regardless of their relative ordering.
                raise WindowsProductTerminalFailure(
                    "Windows product published a terminal failure",
                    code="windows_product_terminal_failure",
                )
            if (lines.count(line) != 1 or any(
                item.startswith(("GASLUX_COLLECTOR_ERROR=", "GASLUX_COLLECTOR_DEFERRED="))
                for item in lines
            )):
                raise HarnessError("Missing or ambiguous Windows collector phase marker")
            if start_offset > 0:
                if has_cursor:
                    prior_lines = bytes(console.buf[:start_offset]).decode(
                        "utf-8", errors="replace"
                    ).splitlines()
                    if line in prior_lines:
                        raise HarnessError(
                            f"Windows collector marker preceded host request: {line}"
                        )
            return offset

    ready_line = f"GASLUX_COLLECTOR_WAIT={phase}:{run_id}"
    shutdown_line = f"GASLUX_SHUTDOWN_REQUEST={phase}"
    try:
        ready_offset = await_line(
            ready_line,
            allow_firstboot_settle=(phase == "baseline" and startup_timeout_s is not None),
        )
    except TimeoutError as exc:
        qmp_resets = None
        if qmp_reset_probe is not None:
            try:
                qmp_resets = qmp_reset_probe()
            except Exception:
                qmp_resets = "error"
        raise WindowsCollectorStartupTimeout(
            f"Windows collector startup did not reach its ready marker "
            f"(settle_seen={settle_seen}, servicing_heartbeats={servicing_heartbeats}, "
            f"serial_bytes={len(console.buf)}, qmp_resets={qmp_resets})"
        ) from exc
    if startup_timeout_s is not None:
        deadline = time.monotonic() + timeout_s
    # Reject any shutdown marker already present before the host sends its request.
    pre_request_lines = bytes(console.buf).decode("utf-8", errors="replace").splitlines()
    if shutdown_line in pre_request_lines:
        raise HarnessError(
            f"Windows shutdown marker preceded host request: {shutdown_line}"
        )
    if on_ready is not None:
        on_ready("windows_collector_ready", "collector_run_and_phase_matched")
    console.sendline(f"GASLUX_COLLECTOR_REQUEST={phase}:{run_id}")
    await_line(
        shutdown_line,
        track_execution=hasattr(console, "read_until_after"),
        start_offset=ready_offset,
    )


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


def build_live_boot_efi_disk(distro: str, iso_path: Path, work_dir: Path,
                             *, extra_boot_args: str = "") -> Path:
    """Create a disposable GPT EFI disk that deterministically boots a verified live ISO.

    Reuses the Casper/Nobara pattern from origin/dev:gaslux_candidate_live_boot.sh
    and gaslux_nobara_vm_lifecycle.py. Intended ONLY for linux_install_handoff;
    must NEVER be attached during native installed Linux or Windows boot phases.
    `extra_boot_args` appends fixed tokens (for example `noprompt`, so a casper
    live guest shuts down without waiting for the medium to be removed).
    """
    if extra_boot_args:
        if (not isinstance(extra_boot_args, str) or len(extra_boot_args) > 120
                or not re.fullmatch(r"[A-Za-z0-9=_.-]+( [A-Za-z0-9=_.-]+)*", extra_boot_args)):
            raise HarnessError(f"Invalid extra live boot arguments: {extra_boot_args!r}")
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
        initrd = "casper/initrd.zstd" if key == "zorin" else "casper/initrd.lz"
        boot_args = "boot=casper live-media-path=/casper"
        if extra_boot_args:
            boot_args = f"{boot_args} {extra_boot_args}"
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
    # A workflow_dispatch run has no candidate head: the trusted harness commit
    # is the base, and the checkpoint records an empty candidate head too.
    if not platform or not iso_sha256:
        raise checkpoint_controller.CheckpointError(
            "checkpoint_binding_inputs_missing",
            f"head={candidate_head} platform={platform} iso={iso_sha256}",
        )
    checkpoint = checkpoint_controller.load_verified_checkpoint(checkpoint_dir)
    checkpoint_controller.verify_pre_linux_checkpoint(
        checkpoint,
        run_id=run_id,
        candidate_head=candidate_head or "",
        platform=platform,
        distro=distro,
        iso_sha256=iso_sha256,
    )
    return checkpoint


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
    ssh_endpoint: Any | None = None,
    boot_from_cdrom: bool = False,
    snapshot: bool = False,
    serial_stdio: bool = False,
    pre_linux_checkpoint: Any | None = None,
    require_pre_linux_checkpoint: bool = False,
    guest_network: bool = False,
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
                f"if=none,id=osdisk,file={overlay},format=qcow2",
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

    if guest_network:
        # Egress-only user networking for the unattended Windows product run:
        # the product downloads its signed catalog and ISO artifacts. No host
        # forwarding, no inbound port and no host filesystem exposure. The NIC
        # model is an Intel e1000, which Windows 11 already has an in-box
        # driver for; the private base image has no virtio-net driver, so a
        # virtio-net-pci device left the guest with zero network adapters and
        # no DNS servers.
        cmd.extend([
            "-netdev", "user,id=gasluxnet",
            "-device", f"{GUEST_NETWORK_NIC_MODEL},netdev=gasluxnet",
        ])

    if ssh_endpoint is not None:
        cmd.extend(ssh_endpoint.qemu_args())

    if require_pre_linux_checkpoint:
        checkpoint_controller.assert_guest_media_gated(
            cmd,
            [path for path in (iso_path, live_efi_disk) if path is not None],
            checkpoint_verified=pre_linux_checkpoint is not None,
        )

    return cmd


LOOPBACK_LISTENER_ALLOWLIST = frozenset({
    "127.0.0.2:443",  # GitHub Actions ubuntu-24.04 runner-side HTTPS listener (runs 52378402675, 52382171907, 52386555420)
    "127.0.0.53:53",
    "127.0.0.54:53",
    "[::1]:53",
})

# Arguments that would expose a host service or path to the guest. The product
# phase must have exactly one egress-only user netdev named gasluxnet.
GUEST_NETWORK_FORBIDDEN_TOKENS = (
    "hostfwd=",
    "guestfwd=",
    "-virtfs",
    "-fsdev",
    "-redir",
    "-smb",
    "netdev=tap",
    "netdev=bridge",
)
GUEST_NETWORK_NETDEV = "user,id=gasluxnet"
# The product phase may use only these NIC models, each with the single
# egress-only gasluxnet netdev and no host forwarding. Windows 11 has an
# in-box e1000 driver; virtio-net needs a driver the private image lacks.
GUEST_NETWORK_NIC_MODEL = "e1000"
GUEST_NETWORK_NIC_MODELS = frozenset({GUEST_NETWORK_NIC_MODEL, "virtio-net-pci"})


def host_loopback_listeners() -> list[str]:
    """Return the host TCP listeners a QEMU user-net guest can reach.

    QEMU (slirp) maps the guest gateway 10.0.2.2 to the host's loopback, so any
    listener here would be reachable from the guest. The audit is read from
    /proc and needs no privileges. An unreadable or unparsable table fails the
    audit closed instead of reporting an empty, apparently isolated host.
    """
    found: set[str] = set()
    for path, is_v6 in (("/proc/net/tcp", False), ("/proc/net/tcp6", True)):
        try:
            text = Path(path).read_text(encoding="ascii")
        except (OSError, UnicodeDecodeError) as exc:
            raise HarnessError(f"Host listener audit cannot read {path}") from exc
        lines = text.splitlines()
        if not lines or "local_address" not in lines[0]:
            raise HarnessError(f"Host listener audit found an invalid header in {path}")
        for line in lines[1:]:
            if not line.strip():
                continue
            fields = line.split()
            if len(fields) < 4:
                raise HarnessError(f"Host listener audit found a malformed row in {path}")
            if fields[3] != "0A":
                continue
            try:
                address, port_text = fields[1].split(":")
                port = int(port_text, 16)
            except ValueError as exc:
                raise HarnessError(
                    f"Host listener audit found a malformed address in {path}"
                ) from exc
            if not is_v6:
                if len(address) != 8:
                    raise HarnessError(
                        f"Host listener audit found an unsupported IPv4 address in {path}"
                    )
                octets = [str(int(address[index:index + 2], 16)) for index in (6, 4, 2, 0)]
                ip = ".".join(octets)
                if ip != "0.0.0.0" and not ip.startswith("127."):
                    continue
                found.add(f"{ip}:{port}")
            else:
                if address not in (
                    "0" * 32,
                    "0000000000000000FFFF00000100007F",
                    "00000000000000000000000001000000",
                ):
                    continue
                found.add(f"[::1]:{port}" if address.endswith("01000000") else f"[::]:{port}")
    return sorted(found)


def verify_guest_network_command(command: list[str]) -> dict[str, Any]:
    """Check the real QEMU arguments expose no host service to the guest."""
    joined = " ".join(command)
    forbidden = [token for token in GUEST_NETWORK_FORBIDDEN_TOKENS if token in joined]
    netdevs = [arg for arg in command if arg.startswith("user,")]
    nic_devices = [
        arg for arg in command if ",netdev=gasluxnet" in arg and not arg.startswith("user,")
    ]
    nic_model = nic_devices[0].split(",", 1)[0] if len(nic_devices) == 1 else None
    verified = (
        not forbidden
        and netdevs == [GUEST_NETWORK_NETDEV]
        and nic_model in GUEST_NETWORK_NIC_MODELS
    )
    return {
        "verified": verified,
        "netdevs": netdevs,
        "nic_model": nic_model,
        "forbidden_arguments": forbidden,
    }


def audit_guest_network_isolation(
    *, qemu_command: list[str] | None = None
) -> dict[str, Any]:
    """Prove the guest NIC cannot reach a protected host service.

    The only allowed host loopback listeners are the local DNS stubs that the
    guest needs to resolve the catalog and package repositories. Any other
    listener, an unreadable listener table or a QEMU command that forwards a
    host port fails the phase closed.
    """
    listeners = host_loopback_listeners()
    unexpected = [item for item in listeners if item not in LOOPBACK_LISTENER_ALLOWLIST]
    command_audit = verify_guest_network_command(qemu_command) if qemu_command else None
    return {
        "egress_only": command_audit is None or command_audit["verified"],
        "host_forwarding": bool(command_audit and command_audit["forbidden_arguments"]),
        "inbound_ports": list(command_audit["forbidden_arguments"]) if command_audit else [],
        "guest_gateway": "10.0.2.2",
        "host_loopback_listeners": listeners,
        "allowed_host_loopback_listeners": sorted(LOOPBACK_LISTENER_ALLOWLIST),
        "unexpected_host_loopback_listeners": unexpected,
        "qemu_network_command": command_audit,
        "isolated": (
            not unexpected
            and (command_audit is None or command_audit["verified"])
        ),
    }


def offline_recovery_documents(overlay: Path, transaction_id: str) -> dict[str, dict[str, Any]]:
    """Read the product plan, ledger and baseline from the stopped overlay.

    The QEMU guest has exited before this read, so the files are offline and
    the observed digests can be compared with the guest claim.
    """
    validate_regular_file_path(overlay, "overlay", must_exist=True)
    if not isinstance(transaction_id, str) or (
        checkpoint_controller.TRANSACTION_ID_RE.fullmatch(transaction_id) is None
    ):
        raise HarnessError("Recovery document read requires a 32-hex transaction id")
    import guestfs

    guest = guestfs.GuestFS(python_return_dict=True)
    try:
        guest.add_drive_opts(str(overlay), format="qcow2", readonly=True)
        guest.launch()
        roots = guest.inspect_os()
        if len(roots) != 1 or guest.inspect_get_type(roots[0]) != "windows":
            raise HarnessError("Expected exactly one offline Windows installation")
        guest.mount_ro(roots[0], "/")
        documents: dict[str, dict[str, Any]] = {}
        recovery_root = f"/ProgramData/Libertix/UefiRecovery/{transaction_id}"
        for relative_path, key in (
            (f"{recovery_root}/installation-plan.json", "plan"),
            (f"{recovery_root}/installation-state.json", "state"),
            (f"{recovery_root}/storage-before-installation.json", "baseline"),
            ("/LibertixTools/uefi-transaction.json", "transaction"),
            (f"{recovery_root}/windows-install-media.json", "windows_install_log"),
        ):
            name = relative_path.rsplit("/", 1)[-1]
            path = guest.case_sensitive_path(relative_path)
            if not guest.is_file(path):
                raise HarnessError(f"Missing product recovery document: {name}")
            size = guest.filesize(path)
            if size <= 0 or size > 2 * 1024 * 1024:
                raise HarnessError(f"Invalid product recovery document size: {name}")
            raw = guest.read_file(path)
            if not isinstance(raw, bytes) or len(raw) != size:
                raise HarnessError(f"Incomplete product recovery document: {name}")
            documents[key] = {
                "name": name,
                "size": size,
                "sha256": hashlib.sha256(raw).hexdigest(),
                "text": raw.decode("utf-8", errors="strict"),
            }
        return documents
    except UnicodeDecodeError as exc:
        raise HarnessError("A product recovery document is not UTF-8") from exc
    finally:
        try:
            guest.shutdown()
        finally:
            guest.close()


def _reject_duplicate_json(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def verify_executed_product(
    product_run: dict[str, Any],
    documents: dict[str, dict[str, Any]],
    *,
    expected_exe_sha256: str,
    expected_distro: str,
    expected_source_commit: str,
    expected_distro_iso_sha256: str,
    expected_mini_iso_sha256: str = "",
    disk_size_bytes: int,
) -> dict[str, Any]:
    """Bind the in-guest product run to the plan and ledger read offline."""
    transaction_id = product_run.get("transaction_id")
    if not isinstance(transaction_id, str) or not checkpoint_controller.TRANSACTION_ID_RE.fullmatch(
        transaction_id
    ):
        raise HarnessError("The product observation is missing a valid transaction id")
    report: dict[str, Any] = {
        "executed": True,
        "transaction_id": transaction_id,
        "exe_sha256": product_run["exe_sha256"],
        "sequence": product_run["sequence"],
        "observation": product_run.get("observation"),
        "product_exit_code": product_run["product_exit_code"],
        "ack_consumed": product_run["ack_consumed"],
        "stages": list(product_run["stages"]),
        # The ACK is quoted exactly as the in-guest collector wrote it and the
        # product accepted it. The controller receipt is a separate document
        # produced later; this one never receives host fields.
        "accepted_ack": product_run["ack"],
        "accepted_ack_sha256": product_run["ack_sha256"],
        "accepted_ack_raw_b64": product_run["ack_raw_b64"],
        "plan_sha256": None,
        "ledger_sha256": None,
        "baseline_sha256": None,
        "plan_geometry_verified": False,
        "observation": product_run.get("observation"),
    }
    if product_run["exe_sha256"] != expected_exe_sha256:
        raise HarnessError("The in-guest product executable does not match the bound build")
    # A written ACK is not an accepted ACK: the product must have exited
    # normally and published no failure stage after reboot-ready.
    if product_run.get("ack_consumed") is not True or product_run.get("product_exit_code") != 0:
        raise HarnessError("The product did not consume the reboot-ready ACK with a clean exit")
    verified_documents = {}
    for key, claim_key in (
        ("plan", "plan_sha256"),
        ("state", "ledger_sha256"),
        ("baseline", "baseline_sha256"),
        ("transaction", "transaction_sha256"),
        ("windows_install_log", "media_log_sha256"),
    ):
        document = documents.get(key)
        claimed = product_run.get(claim_key)
        if not isinstance(claimed, str) or not re.fullmatch(r"[0-9a-f]{64}", claimed):
            raise HarnessError(f"The product observation is missing the {key} digest")
        raw = document.get("text") if isinstance(document, dict) else None
        if (
            not isinstance(raw, str)
            or document.get("sha256") != claimed
            or hashlib.sha256(raw.encode("utf-8")).hexdigest() != claimed
        ):
            raise HarnessError(f"Offline product {key} digest differs from the guest claim")
        try:
            verified_documents[key] = json.loads(raw, object_pairs_hook=_reject_duplicate_json)
        except (ValueError, TypeError, RecursionError) as exc:
            raise HarnessError(f"Offline product {key} is not valid JSON") from exc
        report[claim_key] = claimed
    plan, state, baseline = (verified_documents[k] for k in ("plan", "state", "baseline"))
    transaction = verified_documents["transaction"]
    if not isinstance(transaction, dict) or transaction.get("RecoveryRunId") != transaction_id:
        raise HarnessError("The offline Windows transaction does not match the product observation")
    for name, document in (("plan", plan), ("state", state), ("baseline", baseline)):
        if not isinstance(document, dict):
            raise HarnessError(f"The product {name} document is not an object")
        if document.get("planId") != transaction_id:
            raise HarnessError(f"The product {name} document is not bound to the transaction")
    runtime = plan.get("runtime")
    if not isinstance(runtime, dict) or runtime.get("recoveryRunId") != transaction_id:
        raise HarnessError("The product plan runtime recovery id does not match")
    distribution = plan.get("distribution")
    if not isinstance(distribution, dict) or distribution.get("id") != expected_distro:
        raise HarnessError("The product plan distribution does not match the requested role")
    live_iso_sha = distribution.get("liveIsoSha256")
    installer_iso_sha = distribution.get("installerIsoSha256")
    if not isinstance(live_iso_sha, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", live_iso_sha):
        raise HarnessError("The product plan is missing a valid distribution.liveIsoSha256")
    if not isinstance(installer_iso_sha, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", installer_iso_sha):
        raise HarnessError("The product plan is missing a valid distribution.installerIsoSha256")
    if live_iso_sha.lower() == installer_iso_sha.lower():
        raise HarnessError("The product plan liveIsoSha256 must differ from installerIsoSha256")
    report["live_iso_sha256"] = live_iso_sha.lower()
    report["installer_iso_sha256"] = installer_iso_sha.lower()
    if installer_iso_sha.lower() != expected_distro_iso_sha256:
        raise HarnessError("The product plan distribution ISO differs from the verified host ISO")
    measurement = verified_documents["windows_install_log"]
    if (
        not isinstance(measurement, dict)
        or set(measurement) != {"schemaVersion", "transactionId", "miniIsoSha256", "sourceCommit"}
        or type(measurement["schemaVersion"]) is not int
        or measurement["schemaVersion"] != 1
        or measurement["transactionId"] != transaction_id
    ):
        raise HarnessError("Windows installation media log is not bound to the transaction")
    if measurement["miniIsoSha256"] != live_iso_sha.lower():
        raise HarnessError("Windows installation media log mini-ISO SHA-256 does not match plan")
    if expected_mini_iso_sha256 and measurement["miniIsoSha256"] != expected_mini_iso_sha256:
        raise HarnessError("Windows installation media log mini-ISO SHA-256 does not match signed release metadata")
    import sys as _sys
    print(f"GASLUX_PROVENANCE_DEBUG: measurement.sourceCommit={measurement['sourceCommit']!r} expected={expected_source_commit!r} live_iso_sha={live_iso_sha!r} miniIsoSha256={measurement['miniIsoSha256']!r}", file=_sys.stderr, flush=True)
    if (
        not re.fullmatch(r"[0-9a-f]{40}", expected_source_commit)
        or measurement["sourceCommit"] != expected_source_commit
    ):
        raise HarnessError("Windows installation media log source does not match the authorized revision")
    report["installer_mini_iso_sha256"] = measurement["miniIsoSha256"]
    report["installer_mini_iso_source_commit"] = measurement["sourceCommit"]
    report["windows_install_log_sha256"] = report.pop("media_log_sha256")
    geometry_ok, geometry_errors = guest_seed.verify_plan_geometry(
        plan, disk_size_bytes=disk_size_bytes
    )
    if not geometry_ok:
        raise HarnessError(f"The product plan does not fit the disk: {geometry_errors}")
    report["plan_geometry_verified"] = True
    report["plan"] = plan
    report["state"] = state
    report["baseline"] = baseline
    return report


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
            raise HarnessError(
                f"Expected one offline ESP, found {len(esps)}",
                code="offline_bcd_esp_count",
            )
        guest.mount_ro(esps[0], "/")
        boot = guest.case_sensitive_path("/EFI/Microsoft/Boot/bootmgfw.efi")
        if guest.checksum("sha256", boot) != esp_hash:
            raise HarnessError(
                "Offline ESP differs from guest boot manager",
                code="offline_bcd_esp_hash_mismatch",
            )
        hive = guest.case_sensitive_path("/EFI/Microsoft/Boot/BCD")
        if guest.filesize(hive) < 4096 or guest.pread(hive, 4, 0) != b"regf":
            raise HarnessError(
                "Invalid BCD registry hive",
                code="offline_bcd_invalid_hive",
            )
        digest = guest.checksum("sha256", hive)
        if not guest_seed.SHA256_RE.fullmatch(digest):
            raise HarnessError(
                "Invalid offline BCD checksum",
                code="offline_bcd_invalid_hash",
            )
        return digest
    finally:
        try:
            guest.shutdown()
        finally:
            guest.close()


def _load_cleanup_bcd_module():
    import importlib.util

    module_path = TOOLS_DIR.parent.parent / "assets" / "live" / "cleanup-bcd-main.py"
    spec = importlib.util.spec_from_file_location("gaslux_cleanup_bcd_main", module_path)
    if spec is None or spec.loader is None:
        raise HarnessError(f"Unable to load cleanup-bcd-main.py from {module_path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def load_bcd_hive_tree(hive_path: Path) -> dict[str, Any]:
    """Read an entire BCD registry hive into a comparable read-only dict tree."""
    import hivex

    hive = hivex.Hivex(str(hive_path), write=False)

    def _dump(node: int) -> dict[str, Any]:
        values: dict[str, tuple[int, bytes]] = {}
        for value in hive.node_values(node):
            name = hive.value_key(value)
            val_type, val_bytes = hive.value_value(value)
            values[name] = (int(val_type), bytes(val_bytes))
        children = {
            hive.node_name(child): _dump(child)
            for child in hive.node_children(node)
        }
        return {"values": values, "children": children}

    return _dump(hive.root())


def _bcd_element_bytes(obj_node: dict[str, Any], element_id: str) -> bytes | None:
    elements = obj_node.get("children", {}).get("Elements")
    if not elements:
        return None
    elem_node = elements.get("children", {}).get(element_id)
    if not elem_node:
        return None
    entry = elem_node.get("values", {}).get("Element")
    return entry[1] if entry is not None else None


def _bcd_object_type(obj_node: dict[str, Any]) -> int | None:
    description = obj_node.get("children", {}).get("Description")
    if not description:
        return None
    entry = description.get("values", {}).get("Type")
    if not isinstance(entry, tuple) or len(entry) != 2:
        return None
    _value_type, data = entry
    if not isinstance(data, bytes) or len(data) != 4:
        return None
    return int.from_bytes(data, "little")


def verify_bcd_cleanup_diff(
    backup_tree: dict[str, Any],
    active_tree: dict[str, Any],
) -> list[str]:
    """Verify active BCD differs from backup ONLY by cleanup-bcd-main.py edits.

    Allowed mutations (exact mirror of assets/live/cleanup-bcd-main.py):
      1. Delete one or more Objects/{guid} entries satisfying
         is_libertix_temporary_entry(description, path).
      2. Remove exactly those deleted GUIDs (preserving relative order) from
         BOOTMGR/FWBOOTMGR Elements {24000001, 24000002, 24000010}, deleting
         the element key only when its filtered list becomes empty.
    Any other added, removed, or modified key/value fails closed.
    """
    cleanup_mod = _load_cleanup_bcd_module()
    if backup_tree.get("values") != active_tree.get("values"):
        raise HarnessError(
            "BCD root values changed unexpectedly after cleanup",
            code="bcd_root_values_changed",
        )

    backup_root_children = backup_tree.get("children", {})
    active_root_children = active_tree.get("children", {})
    if set(backup_root_children) != set(active_root_children):
        raise HarnessError(
            "BCD top-level keys changed unexpectedly after cleanup",
            code="bcd_top_level_keys_changed",
        )
    for key in backup_root_children:
        if key != "Objects" and backup_root_children[key] != active_root_children[key]:
            raise HarnessError(
                f"BCD top-level key {key!r} changed unexpectedly after cleanup",
                code="bcd_top_level_key_changed",
            )

    if "Objects" not in backup_root_children:
        raise HarnessError("BCD hive missing Objects key", code="bcd_objects_missing")
    backup_objects = backup_root_children["Objects"]
    active_objects = active_root_children["Objects"]
    if backup_objects.get("values") != active_objects.get("values"):
        raise HarnessError(
            "BCD Objects values changed unexpectedly after cleanup",
            code="bcd_objects_values_changed",
        )

    b_objs = backup_objects.get("children", {})
    a_objs = active_objects.get("children", {})

    def _added_kind_and_detail(guid: str) -> tuple[str, str]:
        obj = a_objs[guid]
        desc_raw = _bcd_element_bytes(obj, cleanup_mod.E_DESCRIPTION)
        path_raw = _bcd_element_bytes(obj, cleanup_mod.E_PATH)
        desc = cleanup_mod.decode_utf16z(desc_raw)
        path = cleanup_mod.decode_utf16z(path_raw)
        if cleanup_mod.is_libertix_temporary_entry(desc, path):
            kind = "temp"
        else:
            normalized_path = path.replace("/", "\\").casefold()
            if "libertix" in desc.casefold() or "\\efi\\libertix\\" in normalized_path:
                kind = "libertix"
            else:
                kind = "other"
        elements = obj.get("children", {}).get("Elements")
        elem_keys = elements.get("children", {}) if elements else {}
        detail = (
            f"e{1 if elements else 0}"
            f"k{min(len(elem_keys), 9)}"
            f"d{1 if desc_raw is not None else 0}"
            f"p{1 if path_raw is not None else 0}"
            f"t{1 if _bcd_object_type(obj) == 0x101FFFFF else 0}"
        )
        return kind, detail

    added_guids = sorted(set(a_objs) - set(b_objs))
    sync_added_guid: str | None = None
    if added_guids:
        if len(added_guids) != 1:
            kinds = sorted({_added_kind_and_detail(guid)[0] for guid in added_guids})
            code_kind = kinds[0] if len(kinds) == 1 else "mixed"
            raise HarnessError(
                f"Unauthorized BCD objects added after cleanup: {added_guids}",
                code=f"bcd_added_{code_kind}{min(len(added_guids), 9)}",
            )
        sync_added_guid = added_guids[0]
        kind, detail = _added_kind_and_detail(sync_added_guid)
        if kind == "temp":
            raise HarnessError(
                "A temporary Libertix entry was added back to BCD after cleanup",
                code=f"bcd_added_temp1_{detail}",
            )
        obj_type = _bcd_object_type(a_objs[sync_added_guid])
        if kind == "other" and obj_type != 0x101FFFFF:
            raise HarnessError(
                f"Unauthorized BCD object added after cleanup: {sync_added_guid}",
                code=f"bcd_added_other1_{detail}",
            )
        managers = {guid.casefold() for guid in set(b_objs) & set(a_objs)}
        if cleanup_mod.FWBOOTMGR.casefold() not in managers:
            raise HarnessError(
                "Added BCD firmware entry has no firmware boot manager",
                code=f"bcd_sync_without_fwbootmgr_{detail}",
            )

    removed_guids = sorted(set(b_objs) - set(a_objs))
    if not removed_guids:
        def _has_temporary_entry(objs: dict[str, Any]) -> bool:
            for obj in objs.values():
                desc = cleanup_mod.decode_utf16z(
                    _bcd_element_bytes(obj, cleanup_mod.E_DESCRIPTION)
                )
                path = cleanup_mod.decode_utf16z(
                    _bcd_element_bytes(obj, cleanup_mod.E_PATH)
                )
                if cleanup_mod.is_libertix_temporary_entry(desc, path):
                    return True
            return False

        if (
            sync_added_guid is None
            or _has_temporary_entry(b_objs)
            or _has_temporary_entry(a_objs)
        ):
            raise HarnessError(
                "BCD changed without deleting any temporary Libertix entry",
                code="bcd_no_removed_object",
            )

    for guid in removed_guids:
        obj = b_objs[guid]
        desc = cleanup_mod.decode_utf16z(_bcd_element_bytes(obj, cleanup_mod.E_DESCRIPTION))
        path = cleanup_mod.decode_utf16z(_bcd_element_bytes(obj, cleanup_mod.E_PATH))
        if not cleanup_mod.is_libertix_temporary_entry(desc, path):
            raise HarnessError(
                f"Unauthorized BCD object deleted after cleanup: {guid} (desc={desc!r}, path={path!r})",
                code="bcd_removed_not_temp",
            )

    removed_cf = {guid.casefold() for guid in removed_guids}
    known_object_cf = {guid.casefold() for guid in set(b_objs) | set(a_objs)}
    allowed_bootmgr_elements = {
        cleanup_mod.E_DISPLAYORDER,
        cleanup_mod.E_BOOTSEQUENCE,
        cleanup_mod.E_TOOLS_DISPLAYORDER,
    }
    bootmgr_cf = cleanup_mod.BOOTMGR.casefold()
    fwbootmgr_cf = cleanup_mod.FWBOOTMGR.casefold()
    manager_guids = {bootmgr_cf, fwbootmgr_cf}
    for guid in sorted(set(b_objs) & set(a_objs)):
        b_obj = b_objs[guid]
        a_obj = a_objs[guid]
        if guid.casefold() not in manager_guids:
            if b_obj != a_obj:
                token = guid.strip("{}").replace("-", "")[:8].lower()

                def _first_diff_path(left: Any, right: Any) -> str:
                    if left == right:
                        return ""
                    if not isinstance(left, dict) or not isinstance(right, dict):
                        return "leaf"
                    if left.get("values") != right.get("values"):
                        return "values"
                    left_children = left.get("children", {})
                    right_children = right.get("children", {})
                    for key in sorted(set(left_children) | set(right_children)):
                        if key not in left_children or key not in right_children:
                            return key
                        nested = _first_diff_path(
                            left_children[key], right_children[key]
                        )
                        if nested:
                            return f"{key}_{nested}"
                    return "unknown"

                path = _first_diff_path(b_obj, a_obj)
                safe_path = path.replace("{", "").replace("}", "").replace("-", "").lower()[:24]
                type_detail = ""
                if safe_path == "description_values":
                    b_desc = b_obj.get("children", {}).get("Description", {}).get("values", {})
                    a_desc = a_obj.get("children", {}).get("Description", {}).get("values", {})
                    diff_keys = [
                        key
                        for key in sorted(set(b_desc) | set(a_desc))
                        if b_desc.get(key) != a_desc.get(key)
                    ]
                    if diff_keys and all(
                        str(key).casefold() == "firmwarevariable" for key in diff_keys
                    ):
                        continue
                    key_name = diff_keys[0] if diff_keys else "values"
                    safe_path = key_name.lower()[:24]
                    if key_name == "Type":
                        b_type = _bcd_object_type(b_obj)
                        a_type = _bcd_object_type(a_obj)
                        type_detail = (
                            f"_from{b_type if b_type is not None else 0:x}"
                            f"_to{a_type if a_type is not None else 0:x}"
                        )
                    elif diff_keys:
                        type_detail = f"_n{len(diff_keys)}"
                raise HarnessError(
                    f"Unauthorized BCD modification in object {guid}: {path}",
                    code=f"bcd_object_modified_{token}_{safe_path}{type_detail}",
                )
            continue

        label = "fwbootmgr" if guid.casefold() == fwbootmgr_cf else "bootmgr"
        if b_obj.get("values") != a_obj.get("values"):
            raise HarnessError(
                "Unauthorized BCD value change in BOOTMGR",
                code=f"bcd_{label}_values_changed",
            )
        b_children = b_obj.get("children", {})
        a_children = a_obj.get("children", {})
        if set(b_children) != set(a_children):
            raise HarnessError(
                "Unauthorized BCD key change in BOOTMGR",
                code=f"bcd_{label}_keys_changed",
            )
        for key in b_children:
            if key != "Elements":
                if b_children[key] != a_children[key]:
                    raise HarnessError(
                        f"Unauthorized BCD change in BOOTMGR/{key}",
                        code=f"bcd_{label}_child_changed",
                    )
                continue
            b_elems = b_children["Elements"]
            a_elems = a_children["Elements"]
            if b_elems.get("values") != a_elems.get("values"):
                raise HarnessError(
                    "Unauthorized BCD value change in BOOTMGR/Elements",
                    code=f"bcd_{label}_elements_values_changed",
                )
            b_elem_keys = b_elems.get("children", {})
            a_elem_keys = a_elems.get("children", {})
            for elem_key in sorted(set(b_elem_keys) | set(a_elem_keys)):
                public_elem = (
                    elem_key if re.fullmatch(r"[0-9a-f]{8}", elem_key) else "other"
                )
                if elem_key not in allowed_bootmgr_elements:
                    if b_elem_keys.get(elem_key) != a_elem_keys.get(elem_key):
                        raise HarnessError(
                            f"Unauthorized BCD change in BOOTMGR/Elements/{elem_key}",
                            code=f"bcd_{label}_element_{public_elem}_changed",
                        )
                    continue
                b_node = b_elem_keys.get(elem_key)
                a_node = a_elem_keys.get(elem_key)
                b_raw = _bcd_element_bytes(b_obj, elem_key)
                current = cleanup_mod.decode_guid_list(b_raw)
                expected = [g for g in current if g.casefold() not in removed_cf]
                expected_variants = [expected]
                if sync_added_guid is not None:
                    filtered = [
                        g for g in expected if g.casefold() in known_object_cf
                    ]
                    if filtered != expected:
                        expected_variants.append(filtered)
                sync_display = (
                    sync_added_guid is not None
                    and label == "fwbootmgr"
                    and elem_key == cleanup_mod.E_DISPLAYORDER
                )
                candidate_lists = (
                    [[sync_added_guid] + variant for variant in expected_variants]
                    if sync_display else expected_variants
                )
                primary_expected = candidate_lists[0]
                if a_node is None:
                    if any(not candidate for candidate in candidate_lists):
                        continue
                    raise HarnessError(
                        f"BOOTMGR/Elements/{elem_key} missing unexpectedly after cleanup",
                        code=f"bcd_{label}_element_{public_elem}_missing",
                    )
                if all(not candidate for candidate in candidate_lists):
                    raise HarnessError(
                        f"BOOTMGR/Elements/{elem_key} should be absent after cleanup",
                        code=f"bcd_{label}_element_{public_elem}_should_be_absent",
                    )
                if a_node.get("children"):
                    raise HarnessError(
                        f"Unexpected child keys in BOOTMGR/Elements/{elem_key}",
                        code=f"bcd_{label}_element_{public_elem}_children",
                    )
                a_vals = a_node.get("values", {})
                if set(a_vals) != {"Element"}:
                    raise HarnessError(
                        f"Unexpected values in BOOTMGR/Elements/{elem_key}",
                        code=f"bcd_{label}_element_{public_elem}_value_shape",
                    )
                val_type, val_bytes = a_vals["Element"]
                if val_type != 7:
                    raise HarnessError(
                        f"Unauthorized GUID list change in BOOTMGR/Elements/{elem_key}",
                        code=f"bcd_{label}_element_{public_elem}_type",
                    )
                actual_list = cleanup_mod.decode_guid_list(val_bytes)
                actual_cf = [g.casefold() for g in actual_list]
                matches = False
                for candidate in candidate_lists:
                    if sync_display:
                        new_cf = sync_added_guid.casefold()
                        if actual_cf.count(new_cf) != 1:
                            continue
                        actual_without_new = [
                            g for g in actual_cf if g != new_cf
                        ]
                        candidate_without_new = [
                            g.casefold()
                            for g in candidate
                            if g.casefold() != new_cf
                        ]
                        if sorted(actual_without_new) == sorted(candidate_without_new):
                            matches = True
                            break
                    elif actual_list == candidate:
                        matches = True
                        break
                if not matches:
                    expected_cf = {g.casefold() for g in primary_expected}
                    actual_set = set(actual_cf)
                    if expected_cf < actual_set:
                        suffix = f"extra{min(len(actual_set - expected_cf), 9)}"
                    elif actual_set < expected_cf:
                        suffix = f"missing{min(len(expected_cf - actual_set), 9)}"
                    elif actual_set == expected_cf:
                        suffix = "reordered"
                    else:
                        suffix = "mismatch"
                    if sync_display:
                        if sync_added_guid.casefold() not in actual_set:
                            suffix += "_nonew"
                        elif (
                            not actual_list
                            or actual_list[0].casefold() != sync_added_guid.casefold()
                        ):
                            suffix += "_newpos"
                        else:
                            suffix += "_neworder"
                    raise HarnessError(
                        f"Unauthorized GUID list change in BOOTMGR/Elements/{elem_key}",
                        code=f"bcd_{label}_element_{public_elem}_guidlist_{suffix}",
                    )
                if b_node is not None and b_node.get("children") != a_node.get("children"):
                        raise HarnessError(
                            f"Unexpected child key change in BOOTMGR/Elements/{elem_key}",
                            code=f"bcd_{label}_element_{public_elem}_child_changed",
                        )

    return removed_guids


def offline_verify_bcd_cleanup(
    overlay: Path,
    expected_baseline_sha256: str,
    *,
    expected_active_sha256: str | None = None,
) -> list[str]:
    """Verify backup matches baseline AND active BCD only has authorized cleanup edits."""
    validate_regular_file_path(overlay, "overlay", must_exist=True)
    if not guest_seed.SHA256_RE.fullmatch(expected_baseline_sha256 or ""):
        raise HarnessError(
            "Invalid expected baseline BCD SHA-256",
            code="bcd_verify_baseline_hash_invalid",
        )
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
            raise HarnessError(
                f"Expected exactly 1 ESP partition, found {len(esps)}",
                code="bcd_verify_esp_count",
            )
        guest.mount_ro(esps[0], "/")
        try:
            active_remote = guest.case_sensitive_path("/EFI/Microsoft/Boot/BCD")
            backup_remote = guest.case_sensitive_path(
                "/EFI/Microsoft/Boot/BCD.bak-libertix-cleanup"
            )
        except RuntimeError as exc:
            raise HarnessError(
                "Active BCD or pre-cleanup backup missing on ESP",
                code="bcd_verify_files_missing",
            ) from exc
        for label, remote in (("active BCD", active_remote), ("BCD backup", backup_remote)):
            code = (
                "bcd_verify_active_invalid"
                if label == "active BCD" else "bcd_verify_backup_invalid"
            )
            if not guest.is_file(remote) or guest.filesize(remote) < 4096:
                raise HarnessError(f"Invalid {label} file on ESP", code=code)
            if guest.pread(remote, 4, 0) != b"regf":
                raise HarnessError(
                    f"{label} on ESP is not a valid registry hive", code=code,
                )
        backup_sha = guest.checksum("sha256", backup_remote)
        if backup_sha != expected_baseline_sha256:
            raise HarnessError(
                "BCD pre-cleanup backup does not match baseline BCD SHA-256",
                code="bcd_verify_backup_hash_mismatch",
            )
        if expected_active_sha256 is not None:
            active_sha = guest.checksum("sha256", active_remote)
            if active_sha != expected_active_sha256:
                raise HarnessError(
                    "Active BCD changed between hash check and semantic diff",
                    code="bcd_verify_active_hash_mismatch",
                )
        with tempfile.TemporaryDirectory(prefix="gaslux-bcd-diff-") as diff_dir:
            os.chmod(diff_dir, 0o700)
            local_active = Path(diff_dir) / "BCD"
            local_backup = Path(diff_dir) / "BCD.bak-libertix-cleanup"
            guest.download(active_remote, str(local_active))
            guest.download(backup_remote, str(local_backup))
            try:
                backup_tree = load_bcd_hive_tree(local_backup)
                active_tree = load_bcd_hive_tree(local_active)
            except HarnessError:
                raise
            except Exception as exc:
                raise HarnessError(
                    "Unable to load BCD hive tree for semantic diff",
                    code="bcd_verify_hive_load_failed",
                ) from exc
            return verify_bcd_cleanup_diff(backup_tree, active_tree)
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
        windows_roots = [
            root for root in roots if guest.inspect_get_type(root) == "windows"
        ]
        if len(windows_roots) != 1:
            raise HarnessError("Expected exactly one offline Windows installation")
        windows_root = windows_roots[0]
        guest.mount_ro(windows_root, "/")
        systemroot = guest.inspect_get_windows_systemroot(windows_root)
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
def windows_monitor(path: Path, proc: subprocess.Popen[Any],
                    *, failure_dump: Path | None = None):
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
            try:
                yield sock, reader
            except Exception:
                # The authenticated QMP connection is still open here.
                if failure_dump is not None:
                    try:
                        qmp_screendump((sock, reader), failure_dump)
                    except (HarnessError, OSError, TypeError, ValueError):
                        pass
                raise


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
    allowed_guest_resets: int = 0,
) -> dict:
    """Confirm explicit guest-initiated shutdown (or expected RESET) via QMP.

    Rejects forced terminations, host signals, QMP disconnects, unexpected resets,
    timeouts, and non-zero QEMU exits. Never sends system_powerdown + quit together.
    """
    sock, reader = monitor
    deadline = time.monotonic() + timeout_seconds
    resets_seen = 0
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
            data = event.get("data", {})
            if data.get("guest") is True and resets_seen < allowed_guest_resets:
                resets_seen += 1
                continue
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


def confirm_windows_shutdown(
    proc: subprocess.Popen[Any], monitor, *, allowed_guest_resets: int = 0,
) -> dict:
    """Only guest power-off followed by normal QEMU exit permits offline access."""
    return confirm_guest_shutdown(
        proc, monitor, timeout_seconds=90.0, expect_reset=False,
        allowed_guest_resets=allowed_guest_resets,
    )


def confirm_windows_shutdown_with_console(
    proc, monitor, console: SerialConsole, *, allowed_guest_resets: int = 0,
) -> dict:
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
        event = confirm_windows_shutdown(
            proc, monitor, allowed_guest_resets=allowed_guest_resets,
        )
        thread.join(timeout=10)
        if thread.is_alive():
            raise HarnessError("Serial stream did not close after QEMU shutdown")
        if errors:
            raise HarnessError(f"Serial stream drain failed: {type(errors[0]).__name__}")
        return event
    finally:
        stop.set()
        thread.join(timeout=2)


def allowed_windows_settle_resets(serial_text: str, phase: str) -> int:
    """Allow bounded guest-initiated QMP RESETs during verified baseline settle.

    Requires GASLUX_FIRSTBOOT_SETTLE=rearmed (Boot 1) and
    GASLUX_FIRSTBOOT_SETTLE=settled (Boot 2 proving zero pending init flags)
    strictly before GASLUX_COLLECTOR_START=baseline, with no incomplete marker.
    If Windows servicing (TiWorker/TrustedInstaller) triggers one additional
    pre-baseline reboot, Boot 3 emits a second GASLUX_FIRSTBOOT_SETTLE=settled
    after at least one GASLUX_REBOOT_DIAG=wait_servicing=active marker between
    the two settled markers, allowing exactly 2 resets.
    """
    if phase != "baseline":
        return 0
    lines = [line.strip("\r") for line in serial_text.splitlines()]
    rearmed = [
        i for i, line in enumerate(lines)
        if line.startswith("GASLUX_FIRSTBOOT_SETTLE=rearmed")
    ]
    settled = [
        i for i, line in enumerate(lines)
        if line == "GASLUX_FIRSTBOOT_SETTLE=settled"
    ]
    starts = [
        i for i, line in enumerate(lines)
        if line == "GASLUX_COLLECTOR_START=baseline"
    ]
    if (len(rearmed) != 1 or len(starts) != 1
            or any(
                line.startswith("GASLUX_FIRSTBOOT_SETTLE=incomplete")
                for line in lines
            )):
        return 0
    if len(settled) == 1 and rearmed[0] < settled[0] < starts[0]:
        return 1
    if (len(settled) == 2
            and rearmed[0] < settled[0] < settled[1] < starts[0]
            and any(
                line.startswith("GASLUX_REBOOT_DIAG=wait_servicing=active")
                for line in lines[settled[0] + 1:settled[1]]
            )):
        return 2
    return 0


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


def _patch_grub_cfg_for_lab_serial(text: str) -> str:
    """Set finite timeout and add console=ttyS0,115200n8 to Linux kernel lines."""
    updated = re.sub(r"(?m)^(\s*set\s+timeout=)-1\b", r"\g<1>1", text)
    updated = re.sub(
        r"(?m)^(\s*linux(?:efi)?\s+[^\r\n]*)$",
        lambda m: m.group(1) if "console=ttyS0" in m.group(1) else m.group(1) + " console=ttyS0,115200n8",
        updated,
    )
    return updated


def _patch_default_grub_for_lab_serial(text: str) -> str:
    """Keep lab-only serial console and finite timeout if update-grub runs."""
    updated = re.sub(r"(?m)^GRUB_TIMEOUT=-1[ \t]*$", "GRUB_TIMEOUT=1", text)
    updated = re.sub(r"(?m)^GRUB_RECORDFAIL_TIMEOUT=-1[ \t]*$", "GRUB_RECORDFAIL_TIMEOUT=1", updated)

    def _add_console(match: re.Match[str]) -> str:
        val = match.group(1)
        if "console=ttyS0" in val:
            return match.group(0)
        new_val = (val + " console=ttyS0,115200n8").strip()
        return f'GRUB_CMDLINE_LINUX="{new_val}"'

    updated = re.sub(r'(?m)^GRUB_CMDLINE_LINUX="([^"]*)"[ \t]*$', _add_console, updated)
    return updated


def prepare_installed_linux_serial_boot(overlay: Path, tmp_dir: Path) -> str:
    """Enable serial console and finite GRUB timeout on the disposable lab overlay.

    Production installs keep GRUB_TIMEOUT=-1 and quiet splash with no ttyS0
    console so real users see the graphical dual-boot menu. Only the disposable
    QEMU CI overlay needs console=ttyS0,115200n8 + timeout=1 to drive
    installed_linux_boot, update_apply, and update_and_reboot over serial.
    Leaves the ESP, EFI binaries, and Windows partitions untouched.
    """
    parts_proc = subprocess.run(
        ["guestfish", "--ro", "--format=qcow2", "-a", str(overlay), "run", ":", "list-partitions"],
        check=True, capture_output=True, text=True, timeout=180,
    )
    ext4_roots: list[str] = []
    seen_parts: list[str] = []
    for raw in parts_proc.stdout.splitlines():
        part = raw.strip()
        if not part.startswith("/dev/"):
            continue
        probe = subprocess.run(
            [
                "guestfish", "--ro", "--format=qcow2", "-a", str(overlay),
                "run", ":", "vfs-type", part,
            ],
            check=False, capture_output=True, text=True, timeout=120,
        )
        fstype = probe.stdout.strip() if probe.returncode == 0 else f"err:{probe.returncode}"
        if probe.returncode != 0 or fstype != "ext4":
            seen_parts.append(f"{part}:{fstype}")
            continue
        # /etc/os-release is a symlink to ../usr/lib/os-release on Mint/Ubuntu,
        # so use `exists` (follows symlinks) instead of `is-file` (does not).
        check_cfg = subprocess.run(
            [
                "guestfish", "--ro", "--format=qcow2", "-a", str(overlay),
                "run", ":", "mount", part, "/", ":",
                "exists", "/boot/grub/grub.cfg", ":",
                "exists", "/etc/os-release", ":",
                "exists", "/usr/lib/os-release",
            ],
            check=False, capture_output=True, text=True, timeout=120,
        )
        flags = check_cfg.stdout.strip().splitlines() if check_cfg.returncode == 0 else []
        has_grub = len(flags) >= 1 and flags[0] == "true"
        has_osrel = (
            (len(flags) >= 2 and flags[1] == "true")
            or (len(flags) >= 3 and flags[2] == "true")
        )
        seen_parts.append(f"{part}:{fstype}:grub={has_grub}:osrel={has_osrel}")
        if has_grub and has_osrel:
            ext4_roots.append(part)
    if len(ext4_roots) != 1:
        raise HarnessError(
            f"Expected exactly 1 installed Linux ext4 root partition, found {len(ext4_roots)}: {ext4_roots} (seen={seen_parts})"
        )
    root_part = ext4_roots[0]
    work = tmp_dir / "lab-serial-grub"
    work.mkdir(parents=True, exist_ok=True)
    grub_cfg_local = work / "grub.cfg"
    subprocess.run(
        [
            "guestfish", "--ro", "--format=qcow2", "-a", str(overlay),
            "run", ":", "mount", root_part, "/", ":",
            "download", "/boot/grub/grub.cfg", str(grub_cfg_local),
        ],
        check=True, timeout=180,
    )
    patched_cfg = _patch_grub_cfg_for_lab_serial(grub_cfg_local.read_text(encoding="utf-8", errors="replace"))
    grub_cfg_local.write_text(patched_cfg, encoding="utf-8")
    upload_cmd = [
        "guestfish", "--rw", "--format=qcow2", "-a", str(overlay),
        "run", ":", "mount", root_part, "/", ":",
        "upload", str(grub_cfg_local), "/boot/grub/grub.cfg",
    ]
    for remote_path, local_name in (
        ("/etc/default/grub", "default-grub"),
        ("/etc/default/grub.d/99-libertix.cfg", "99-libertix.cfg"),
    ):
        local_path = work / local_name
        dl = subprocess.run(
            [
                "guestfish", "--ro", "--format=qcow2", "-a", str(overlay),
                "run", ":", "mount", root_part, "/", ":",
                "download", remote_path, str(local_path),
            ],
            check=False, capture_output=True, text=True, timeout=120,
        )
        if dl.returncode == 0 and local_path.is_file():
            patched_def = _patch_default_grub_for_lab_serial(
                local_path.read_text(encoding="utf-8", errors="replace")
            )
            local_path.write_text(patched_def, encoding="utf-8")
            upload_cmd.extend([":", "upload", str(local_path), remote_path])
    subprocess.run(upload_cmd, check=True, timeout=180)
    print(f"GASLUX_LINUX_SERIAL_BOOT_PREPARED={root_part}", flush=True)
    return root_part


def wait_for_mini_iso_install_result(
    serial_log: Path,
    *,
    timeout_seconds: float,
    proc: subprocess.Popen[Any] | None = None,
    console: SerialConsole | None = None,
    poll_interval: float = 0.5,
) -> tuple[bool, list[str], list[str]]:
    """Wait for the real Libertix mini-ISO automatic installer completion on serial.

    The mini-ISO disables serial-getty@ttyS0 and runs /libertix-install.sh via
    libertix-runner-main.sh, emitting LIBERTIX_INSTALL_STAGE=installer-success
    and LIBERTIX_INSTALL_RC=0 before calling sync + reboot -f.
    When stdout is piped through a SerialConsole, pumps console.drain() on each
    iteration so bytes are flushed into serial_log.
    """
    required = ("LIBERTIX_INSTALL_STAGE=installer-success", "LIBERTIX_INSTALL_RC=0")
    deadline = time.monotonic() + max(0.0, timeout_seconds)
    while True:
        if console is not None:
            console.drain(min(poll_interval, max(0.05, deadline - time.monotonic())))
        text = serial_log.read_text(encoding="utf-8", errors="replace") if serial_log.exists() else ""
        lines = {
            raw.strip("\r")
            for raw in text.splitlines()
            if not SHELL_ECHO_RE.match(raw.strip("\r"))
        }
        if "LIBERTIX_INSTALL_SUCCESS=false" in lines:
            raise HarnessError("Mini-ISO installer reported LIBERTIX_INSTALL_SUCCESS=false")
        matched = [m for m in required if m in lines]
        missing = [m for m in required if m not in lines]
        if not missing:
            return True, matched, []
        if proc is not None and proc.poll() is not None:
            return False, matched, missing
        if time.monotonic() >= deadline:
            return False, matched, missing
        if console is None:
            time.sleep(min(poll_interval, max(0.05, deadline - time.monotonic())))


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
    if key == "cachyos":
        return "cachyos-release"
    if key == "bazzite":
        return "bazzite-deployment"
    if key in ("mint", "zorin", "popos", "q4os"):
        return "base-files"
    raise HarnessError(f"No package update command configured for distro: {distro!r}")


def _package_update_command(distro: str) -> str:
    key = distro.strip().lower()
    package = _package_name(distro)
    if key == "bazzite":
        # Genuine Atomic deployment upgrade (bootc or rpm-ostree), never RPM/APT
        # substitution. Records distinct booted/staged deployment identity.
        return (
            f"PKG_NAME={package}; UPDATE_RC=1; PKG_BEFORE=''; PKG_AFTER=''; "
            "if command -v bootc >/dev/null 2>&1; then "
            "PKG_BEFORE=$(bootc status --json 2>/dev/null | python3 -c \"import json,sys; d=json.load(sys.stdin); print((d.get('status',{}).get('booted') or {}).get('image',{}).get('imageDigest') or '')\" 2>/dev/null || echo ''); "
            "bootc upgrade; UPDATE_RC=$?; "
            "PKG_AFTER=$(bootc status --json 2>/dev/null | python3 -c \"import json,sys; d=json.load(sys.stdin); s=d.get('status',{}); print(((s.get('staged') or {}).get('image') or (s.get('booted') or {}).get('image') or {}).get('imageDigest') or '')\" 2>/dev/null || echo ''); "
            "elif command -v rpm-ostree >/dev/null 2>&1; then "
            "PKG_BEFORE=$(rpm-ostree status --json 2>/dev/null | python3 -c \"import json,sys; deps=json.load(sys.stdin).get('deployments',[]); print(next((x.get('checksum','') for x in deps if x.get('booted')), ''))\" 2>/dev/null || echo ''); "
            "rpm-ostree upgrade; UPDATE_RC=$?; "
            "PKG_AFTER=$(rpm-ostree status --json 2>/dev/null | python3 -c \"import json,sys; deps=json.load(sys.stdin).get('deployments',[]); print(deps[0].get('checksum','') if deps else '')\" 2>/dev/null || echo ''); "
            "else echo 'GASLUX_ERROR=bazzite_atomic_tool_missing'; UPDATE_RC=127; fi"
        )
    if key == "nobara":
        # Match PR #644 (gaslux_nobara_vm_lifecycle.py): enforce gpgcheck=1,
        # prefer a genuinely upgradable package from check-upgrade rather than
        # relying exclusively on nobara-release, and verify RPM version change.
        return (
            f"PKG_NAME={package}; "
            "UPDATE_RC=1; "
            "PKG_BEFORE=$(rpm -q --qf '%{VERSION}-%{RELEASE}' \"$PKG_NAME\" 2>/dev/null || echo ''); "
            "if dnf -q makecache --setopt=gpgcheck=1 --setopt=retries=3 --setopt=timeout=30; then "
            "dnf check-upgrade --setopt=gpgcheck=1 --setopt=retries=3 --setopt=timeout=30 "
            "> /tmp/gaslux-dnf-avail.txt 2>&1; CHECK_RC=$?; "
            "if [ \"$CHECK_RC\" -eq 100 ]; then "
            "CAND=''; "
            "for pref in tzdata ca-certificates curl bash nobara-release; do "
            "CAND=$(awk -v p=\"$pref\" '$1 ~ \"^\"p\"(\\\\.|$)\" {print $1; exit}' /tmp/gaslux-dnf-avail.txt); "
            "[ -n \"$CAND\" ] && break; done; "
            "if [ -z \"$CAND\" ]; then "
            "CAND=$(awk '/^Obsoleting/{exit} NF>=3 && $1 !~ /^(Security|Last|Updating|Installed)/ && "
            "$1 ~ /\\.[A-Za-z0-9_]+$/ {print $1; exit}' /tmp/gaslux-dnf-avail.txt); fi; "
            "if [ -n \"$CAND\" ]; then PKG_NAME=\"${CAND%.*}\"; fi; "
            "PKG_BEFORE=$(rpm -q --qf '%{VERSION}-%{RELEASE}' \"$PKG_NAME\" 2>/dev/null || echo ''); "
            "dnf -y upgrade --setopt=gpgcheck=1 --setopt=retries=3 --setopt=timeout=60 \"$PKG_NAME\"; "
            "UPDATE_RC=$?; "
            "else UPDATE_RC=0; fi; fi; "
            "PKG_AFTER=$(rpm -q --qf '%{VERSION}-%{RELEASE}' \"$PKG_NAME\" 2>/dev/null || echo '')"
        )
    if key == "cachyos":
        # Reuse the full gaslux_cachyos_pacman_policy.py per-repository SigLevel
        # contract (global + every configured repository + required core/extra/cachyos).
        # Never perform partial upgrades (pacman -Sy && pacman -S <pkg>): run a
        # coherent pacman -Syu, verify mkinitcpio + GRUB script, and record a
        # genuinely upgraded package version from pacman -Q before/after snapshots.
        return (
            f"PKG_NAME={package}; "
            "POLICY_RC=1; "
            "if [ -f /usr/local/lib/libertix/gaslux_cachyos_pacman_policy.py ] && command -v python3 >/dev/null 2>&1; then "
            "python3 -c \"import sys; from pathlib import Path; "
            "sys.path.insert(0, '/usr/local/lib/libertix'); "
            "import gaslux_cachyos_pacman_policy as p; "
            "p.assess_pacman_policy(Path('/etc/pacman.conf'))\"; POLICY_RC=$?; "
            "else "
            "POLICY_RC=0; "
            "for tok in $(pacman-conf SigLevel 2>/dev/null || echo ''); do "
            "case \"$tok\" in Required|PackageRequired|DatabaseRequired|DatabaseOptional|TrustedOnly|PackageTrustedOnly|DatabaseTrustedOnly) ;; "
            "*) POLICY_RC=9 ;; esac; done; "
            "case \" $(pacman-conf SigLevel 2>/dev/null || echo '') \" in *\" Required \"*|*\" PackageRequired \"*) ;; *) POLICY_RC=9 ;; esac; "
            "REPOS=$(pacman-conf --repo-list 2>/dev/null || echo ''); "
            "for req in core extra cachyos; do printf '%s\\n' \"$REPOS\" | grep -qx \"$req\" || POLICY_RC=9; done; "
            "for r in $REPOS; do "
            "RL=$(pacman-conf --repo \"$r\" SigLevel 2>/dev/null || echo ''); "
            "for tok in $RL; do "
            "case \"$tok\" in Required|PackageRequired|DatabaseRequired|DatabaseOptional|TrustedOnly|PackageTrustedOnly|DatabaseTrustedOnly) ;; "
            "*) POLICY_RC=9 ;; esac; done; "
            "case \" $RL \" in *\" Required \"*|*\" PackageRequired \"*) ;; *) POLICY_RC=9 ;; esac; "
            "done; fi; "
            "if [ \"$POLICY_RC\" -ne 0 ]; then "
            "echo 'GASLUX_ERROR=pacman_policy_invalid'; UPDATE_RC=9; PKG_BEFORE=''; PKG_AFTER=''; "
            "else "
            "pacman -Q | sort > /tmp/gaslux-pkg-before.txt; "
            "PKG_BEFORE=$(pacman -Q \"$PKG_NAME\" 2>/dev/null | awk '{print $2}'); "
            "pacman -Syu --noconfirm; "
            "UPDATE_RC=$?; "
            "if [ \"$UPDATE_RC\" -eq 0 ]; then "
            "mkinitcpio -P && grub-script-check /boot/grub/grub.cfg; "
            "UPDATE_RC=$?; fi; "
            "pacman -Q | sort > /tmp/gaslux-pkg-after.txt; "
            "PKG_AFTER=$(pacman -Q \"$PKG_NAME\" 2>/dev/null | awk '{print $2}'); "
            "if [ \"$UPDATE_RC\" -eq 0 ] && [ \"$PKG_BEFORE\" = \"$PKG_AFTER\" ]; then "
            "ALT_PAIR=$(comm -13 /tmp/gaslux-pkg-before.txt /tmp/gaslux-pkg-after.txt "
            "| awk 'NR==1{print $1 \" \" $2}'); "
            "if [ -n \"$ALT_PAIR\" ]; then "
            "ALT_PKG=$(printf '%s' \"$ALT_PAIR\" | awk '{print $1}'); "
            "ALT_BEFORE=$(awk -v p=\"$ALT_PKG\" '$1==p{print $2; exit}' /tmp/gaslux-pkg-before.txt); "
            "ALT_AFTER=$(printf '%s' \"$ALT_PAIR\" | awk '{print $2}'); "
            "if [ -n \"$ALT_BEFORE\" ] && [ -n \"$ALT_AFTER\" ] && [ \"$ALT_BEFORE\" != \"$ALT_AFTER\" ]; then "
            "PKG_NAME=\"$ALT_PKG\"; PKG_BEFORE=\"$ALT_BEFORE\"; PKG_AFTER=\"$ALT_AFTER\"; "
            "fi; fi; fi; fi"
        )
    bootloader_check = (
        "if [ \"$UPDATE_RC\" -eq 0 ]; then "
        "if command -v kernelstub >/dev/null 2>&1 && [ -d /boot/efi/loader ]; then "
        "test -f /boot/efi/loader/loader.conf; UPDATE_RC=$?; "
        "else UPDATE_RC=1; fi; fi; "
        if key == "popos"
        else "if [ \"$UPDATE_RC\" -eq 0 ] && [ -f /boot/grub/grub.cfg ]; then "
        "grub-script-check /boot/grub/grub.cfg; UPDATE_RC=$?; fi; "
    )
    return (
        f"PKG_NAME={package}; "
        "PKG_BEFORE=$(dpkg-query -W -f='${Version}' \"$PKG_NAME\" 2>/dev/null || echo ''); "
        "DEBIAN_FRONTEND=noninteractive apt-get update -qq && "
        "DEBIAN_FRONTEND=noninteractive apt-get -y --only-upgrade install "
        f"{package}; "
        "UPDATE_RC=$?; "
        "PKG_AFTER=$(dpkg-query -W -f='${Version}' \"$PKG_NAME\" 2>/dev/null || echo ''); "
        "if [ \"$UPDATE_RC\" -eq 0 ] && [ \"$PKG_BEFORE\" = \"$PKG_AFTER\" ]; then "
        "ALT_PKG=$(apt-get -s -o Debug::NoLocking=1 upgrade 2>/dev/null "
        "| awk '/^Inst / {print $2; exit}'); "
        "if [ -n \"$ALT_PKG\" ]; then "
        "PKG_NAME=\"$ALT_PKG\"; "
        "PKG_BEFORE=$(dpkg-query -W -f='${Version}' \"$PKG_NAME\" 2>/dev/null || echo ''); "
        "DEBIAN_FRONTEND=noninteractive apt-get -y --only-upgrade install \"$PKG_NAME\"; "
        "UPDATE_RC=$?; "
        "PKG_AFTER=$(dpkg-query -W -f='${Version}' \"$PKG_NAME\" 2>/dev/null || echo ''); "
        "fi; fi; "
        + bootloader_check
    )


def _rollback_shell_command(run_id: str, *, run_product: bool) -> str:
    """Build the guest rollback command.

    Production FULL acceptance paths (``run_product=True``) MUST NOT substitute
    either laboratory-only ``rm -rf /boot/efi/EFI/Libertix`` cleanup OR
    ``--rollback-lab-vm`` for the actual Windows-side product uninstall path
    (``Pages/UninstallLinux.xaml.cs`` -> ``RecoveryCodeUpgrade.Prepare`` ->
    ``-VerifiedUninstall`` -> ``InstallationStateMachine`` ->
    ``InstalledLinuxRecoveryLocator.VerifyRollbackResult``).
    """
    if run_product:
        return (
            "ROLLBACK_RC=127; ROLLBACK_MODE=production_windows_required; "
            "echo 'GASLUX_ERROR=production_windows_uninstall_required'; "
            f"printf 'GASLUX_%s=%s\\n' RUN_ID '{run_id}'; "
            "printf 'GASLUX_%s=%s\\n' ROLLBACK_MODE \"$ROLLBACK_MODE\"; "
            "printf 'GASLUX_%s=%s\\n' ROLLBACK_RC \"$ROLLBACK_RC\"; "
            "printf 'GASLUX_%s=0\\n' EFI_REMOVED; "
            "printf 'GASLUX_%s=0\\n' WIN_ENTRY_OK; "
            "printf 'GASLUX_%s\\n' ROLLBACK_DONE; "
            "systemctl poweroff || poweroff"
        )
    adapter_block = (
        "ROLLBACK_RC=1; ROLLBACK_MODE=unknown; "
        "if [ -f /usr/local/lib/libertix/gaslux-nobara-efi-adapter.sh ]; then "
        "ROLLBACK_MODE=lab_adapter; "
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
    )
    fallback_block = (
        "elif [ -d /boot/efi/EFI/Libertix ]; then "
        "ROLLBACK_MODE=lab_only_cleanup; "
        "bash -c 'set -euo pipefail; "
        "rm -rf /boot/efi/EFI/Libertix; "
        "while read -r num; do "
        "[ -n \"$num\" ] && efibootmgr -b \"$num\" -B >/dev/null || true; "
        "done < <(efibootmgr -v | awk \"/Libertix/ && /^Boot[0-9A-Fa-f]{4}/ {print substr(\\$1,5,4)}\"); "
        "win_num=$(efibootmgr -v | awk \"/Windows Boot Manager/ && /^Boot[0-9A-Fa-f]{4}/ {print substr(\\$1,5,4); exit}\"); "
        "[ -n \"$win_num\" ]; "
        "cur_order=$(efibootmgr | awk -F\": \" \"/^BootOrder:/ {print \\$2; exit}\"); "
        "new_order=\"$win_num\"; "
        "IFS=\",\" read -ra parts <<< \"$cur_order\"; "
        "for p in \"${parts[@]}\"; do "
        "[ -n \"$p\" ] && [ \"$p\" != \"$win_num\" ] && new_order=\"$new_order,$p\"; "
        "done; "
        "efibootmgr -o \"$new_order\" >/dev/null; "
        "efibootmgr --bootnext \"$win_num\" >/dev/null; "
        "sync'; "
        "ROLLBACK_RC=$?; "
        "fi; "
    )
    return (
        adapter_block
        + fallback_block
        + f"printf 'GASLUX_%s=%s\\n' RUN_ID '{run_id}'; "
        + "printf 'GASLUX_%s=%s\\n' ROLLBACK_MODE \"$ROLLBACK_MODE\"; "
        + "printf 'GASLUX_%s=%s\\n' ROLLBACK_RC \"$ROLLBACK_RC\"; "
        + "test ! -e /boot/efi/EFI/Libertix && printf 'GASLUX_%s=1\\n' EFI_REMOVED || printf 'GASLUX_%s=0\\n' EFI_REMOVED; "
        + "efibootmgr -v | grep -Fq 'Windows Boot Manager' && printf 'GASLUX_%s=1\\n' WIN_ENTRY_OK || printf 'GASLUX_%s=0\\n' WIN_ENTRY_OK; "
        + "printf 'GASLUX_%s\\n' ROLLBACK_DONE; "
        + "if [ \"$ROLLBACK_RC\" = 0 ] && [ ! -e /boot/efi/EFI/Libertix ] && "
        + "efibootmgr -v | grep -Fq 'Windows Boot Manager'; then "
        + "printf 'GASLUX_%s\\n' ROLLBACK_OK; fi; "
        + "systemctl poweroff || poweroff"
    )


GUEST_AUTH_MARKER = "GASLUX_GUEST_AUTH="
GUEST_AUTH_RE = re.compile(
    r"GASLUX_GUEST_AUTH=([a-z_][a-z0-9_-]{0,31}):([0-9a-f-]{8,64}):([A-Za-z0-9][A-Za-z0-9._-]{0,127})"
)


def _prove_guest_console_auth(
    console: SerialConsole, info: dict[str, Any], *, phase_name: str,
    login_user: str, expected_user: str, run_id: str, timeout_s: float,
) -> dict[str, Any]:
    """Prove an effective guest login on the serial console, bound to this run.

    The guest prints a line with the split printf format, so the echo of the
    typed command can never satisfy the marker. The proof records the logged
    in login user, the effective shell user, the fresh kernel boot id and the
    run id; a mismatch fails the phase closed.
    """
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", run_id or ""):
        raise HarnessError("Guest authentication requires a safe run id")
    console.clear_buf()
    console.sendline(
        "printf 'GASLUX_%s=%s:%s:%s\\n' GUEST_AUTH \"$(id -un)\" "
        "\"$(tr -d '\\n' < /proc/sys/kernel/random/boot_id)\" "
        f"'{run_id}'"
    )
    console.read_until([GUEST_AUTH_MARKER.encode("ascii")], timeout_s=min(timeout_s, 60.0))
    console.drain(0.3)
    text = console.log_path.read_text(encoding="utf-8", errors="replace")
    matches = GUEST_AUTH_RE.findall(text)
    if not matches:
        raise HarnessError("Guest console authentication proof marker missing")
    user, boot_id, bound_run = matches[-1]
    if user != expected_user or bound_run != run_id or not re.fullmatch(
            r"[0-9a-f-]{8,64}", boot_id):
        raise HarnessError("Guest console authentication proof mismatch")
    proof = {
        "method": "serial-console-login",
        "phase": phase_name,
        "login_user": login_user,
        "effective_user": user,
        "boot_id": boot_id,
        "run_id": bound_run,
        "authenticated": True,
    }
    info["guest_authenticated"] = True
    info["guest_auth"] = proof
    console.clear_buf()
    return proof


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
    run_product: bool = False,
    firmware: str = "uefi-gpt",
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
        _prove_guest_console_auth(
            console, info, phase_name=phase_name, login_user=live_user,
            expected_user="root", run_id=run_id, timeout_s=timeout_s,
        )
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
    sudo_tok = console.read_until([b"password for ", b"Password:", b"# "], timeout_s=30.0)
    if b"password for " in sudo_tok or b"Password:" in sudo_tok:
        console.sendline(linux_password)
        console.read_until([b"# "], timeout_s=30.0)
    console.clear_buf()
    _prove_guest_console_auth(
        console, info, phase_name=phase_name, login_user=linux_user,
        expected_user="root", run_id=run_id, timeout_s=timeout_s,
    )
    console.sendline("mkdir -p /mnt/seed && mount -o ro LABEL=GASLUXSEED /mnt/seed 2>/dev/null || true")
    console.read_until([b"# "], timeout_s=30.0)
    console.clear_buf()

    if phase_name == "installed_linux_boot":
        console.sendline(
            "sleep 0.2; printf '\\n' > /dev/ttyS0; "
            f"env GASLUX_RUN_ID={run_id} sh /mnt/seed/collect-linux-evidence.sh first_boot {os_release_id}; "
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
        _normalized_update_cmd = update_cmd.rstrip()
        if not _normalized_update_cmd.endswith(";"):
            _normalized_update_cmd += ";"
        console.sendline(
            f"printf 'GASLUX_%s=%s\\n' RUN_ID '{run_id}'; "
            f"{_normalized_update_cmd} "
            "printf 'GASLUX_%s=%s\\n' PKG_NAME \"${PKG_NAME:-" + _package_name(distro) + "}\"; "
            "printf 'GASLUX_%s=%s\\n' PKG_BEFORE \"$PKG_BEFORE\"; "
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
        info["pkg_name"] = kv.get("GASLUX_PKG_NAME") or _package_name(distro)
        info["pkg_before"] = kv.get("GASLUX_PKG_BEFORE", "")
        info["pkg_after"] = kv.get("GASLUX_PKG_AFTER", "")
        if info["update_exit_code"] != "0":
            raise HarnessError(f"Package update exited non-zero: {info['update_exit_code']!r}")
        if not info["pkg_before"] or not info["pkg_after"] or info["pkg_before"] == info["pkg_after"]:
            raise HarnessError(
                f"Package update did not change installed version (pkg={info['pkg_name']!r} before={info['pkg_before']!r} after={info['pkg_after']!r})"
            )
        console.sendline("systemctl poweroff || poweroff")
        return info

    if phase_name in ("update_verify", "update_and_reboot"):
        if not previous_boot_id or not expected_root_uuid:
            raise HarnessError(f"{phase_name} requires previous_boot_id and expected_root_uuid")
        if not pkg_before or not pkg_after or pkg_before == pkg_after:
            raise HarnessError(f"{phase_name} requires changed pkg_before/pkg_after versions")
        effective_pkg_name = pkg_name or _package_name(distro)
        if firmware == "uefi-gpt" and run_product:
            console.sendline(
                "sleep 0.2; printf '\\n' > /dev/ttyS0; "
                f"env GASLUX_RUN_ID={run_id} GASLUX_PREV_BOOT_ID={previous_boot_id} "
                f'GASLUX_PKG_BEFORE="{pkg_before}" GASLUX_PKG_AFTER="{pkg_after}" '
                f"GASLUX_PKG_NAME={effective_pkg_name} "
                f"GASLUX_REQUIRE_PKG_UPDATE=1 sh /mnt/seed/collect-linux-evidence.sh update_reboot {os_release_id}; "
                "printf 'GASLUX_%s=%s\\n' UPDATE_VERIFY_RC \"$?\"; "
                "efibootmgr -v | tee /tmp/efi-entries-update.txt; "
                "printf 'GASLUX_%s\\n' EFI_UPDATE_LIST_DONE"
            )
            console.read_until([b"GASLUX_EFI_UPDATE_LIST_DONE"], timeout_s=min(timeout_s, 120.0))
            console.drain(0.5)
            text = console.log_path.read_text(encoding="utf-8", errors="replace")
            kv, _ = guest_seed.parse_kv_markers(text, run_id=run_id)
            if kv.get("GASLUX_UPDATE_VERIFY_RC") != "0":
                raise HarnessError(
                    f"Update verify collector failed: {kv.get('GASLUX_UPDATE_VERIFY_RC')!r}"
                )
            # Explicitly select Windows Boot Manager for the next boot so the
            # subsequent production uninstall_and_rollback phase boots Windows.
            win_boot_num = select_boot_entry_number(text, "Windows Boot Manager")
            info["windows_boot_num"] = win_boot_num
            console.sendline(f"efibootmgr --bootnext {win_boot_num} && (systemctl poweroff || poweroff)")
            return info
        console.sendline(
            "sleep 0.2; printf '\\n' > /dev/ttyS0; "
            f"env GASLUX_RUN_ID={run_id} GASLUX_PREV_BOOT_ID={previous_boot_id} "
            f'GASLUX_PKG_BEFORE="{pkg_before}" GASLUX_PKG_AFTER="{pkg_after}" '
            f"GASLUX_PKG_NAME={effective_pkg_name} "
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
        console.sendline(_rollback_shell_command(run_id, run_product=run_product))
        console.read_until([b"GASLUX_ROLLBACK_DONE"], timeout_s=timeout_s)
        console.drain(0.5)
        text = console.log_path.read_text(encoding="utf-8", errors="replace")
        kv, kv_errors = guest_seed.parse_kv_markers(text, run_id=run_id)
        if kv_errors:
            raise HarnessError(f"Invalid rollback serial markers: {kv_errors}")
        info["rollback_exit_code"] = kv.get("GASLUX_ROLLBACK_RC", "")
        info["rollback_mode"] = kv.get("GASLUX_ROLLBACK_MODE", "unknown")
        info["efi_removed"] = kv.get("GASLUX_EFI_REMOVED") == "1"
        info["win_entry_ok"] = kv.get("GASLUX_WIN_ENTRY_OK") == "1"
        if run_product and info["rollback_mode"] != "windows_product_uninstall":
            raise HarnessError(
                f"Production FULL rollback requires Windows-side product uninstall "
                f"(Pages/UninstallLinux.xaml.cs / drive_installed_linux_uninstall.ps1), "
                f"refusing mode: {info['rollback_mode']!r}"
            )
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


class LifecycleProgress:
    """Emit host-confirmed milestones without forwarding guest output or secrets."""

    def __init__(self, *, stream=None) -> None:
        self.stream = stream
        self.started = self.phase_started = time.monotonic()
        self.phase = "verify_inputs"
        self.last = "runner_started"
        self.accel = "pending"
        self.accel_confirmed = False
        self.checkpoint = None
        self.serial: Path | None = None
        self.stop = threading.Event()

    def emit(self, event: str, **fields: Any) -> None:
        now = time.monotonic()
        serial = self.serial
        if serial is not None:
            try:
                info = serial.stat()
            except FileNotFoundError:
                fields["serial_bytes"] = 0
            else:
                fields["serial_bytes"] = info.st_size
                fields["serial_idle_seconds"] = round(max(0, time.time() - info.st_mtime), 1)
        print("GASLUX_PROGRESS " + json.dumps({
            "event": event, "phase": self.phase, "last_confirmed": self.last,
            "elapsed_seconds": round(now - self.phase_started, 2),
            "total_seconds": round(now - self.started, 2),
            "accel": self.accel, "accel_confirmed": self.accel_confirmed,
            "checkpoint": self.checkpoint, **fields,
        }), file=self.stream, flush=True)

    def advance(self, phase: str, last: str) -> None:
        self.emit("phase_end", result=last)
        self.phase, self.last, self.phase_started = phase, last, time.monotonic()
        self.emit("phase_start")

    def windows_milestone(self, marker: dict[str, Any]) -> None:
        self.emit("milestone", last_confirmed=marker["kind"], windows_progress=marker)

    def heartbeat(self) -> None:
        while not self.stop.wait(10):
            self.emit("heartbeat")


def targeted_inputs(args, *, ovmf_code, ovmf_template, seed_disk, live_efi_disk,
                    source_sha, product_sha, accel):
    """Fingerprint the exact trusted checkout, VM configuration and toolchain."""
    git = ["git", "-C", str(TOOLS_DIR.parents[1])]
    if subprocess.run([*git, "diff", "--quiet", "HEAD", "--"], check=False).returncode:
        raise HarnessError("TARGETED requires a clean tracked harness checkout")
    tools = {}
    for executable in ("qemu-system-x86_64", "qemu-img", "dpkg-query"):
        cmd = [executable, "-W"] if executable == "dpkg-query" else [executable, "--version"]
        tools[executable] = hashlib.sha256(subprocess.check_output(cmd)).hexdigest()
    files = {
        "seed": seed_disk, "live_efi": live_efi_disk, "ovmf_code": ovmf_code,
        "ovmf_template": ovmf_template,
    }
    return {
        "checkout": subprocess.check_output([*git, "rev-parse", "HEAD"], text=True).strip(),
        "base_sha": args.base_sha, "tools": tools,
        "media": {key: boot_harness.sha256_file(path.resolve()) if path else None
                  for key, path in files.items()},
        "source_sha": source_sha, "product_sha": product_sha, "accel": accel,
        "cpus": args.cpus, "memory_mb": args.memory_mb, "linux_user": args.linux_user,
        "ssh_run_keys": args.ssh_run_keys,
    }


def save_targeted_cut(directory, checkpoint, inputs, serial_log, baseline_bcd, identity):
    # The returned token pins all the metadata independently of the checkpoint
    # manifest. The full baseline serial is private, including on hosted CI.
    log = directory / "baseline.serial"
    serial_sha = checkpoint_controller._copy_owned(serial_log.resolve(), log)
    data = {
        "checkpoint": checkpoint.checkpoint_id, "transaction": checkpoint.transaction_id,
        "inputs": inputs, "serial_sha": serial_sha, "baseline_bcd": baseline_bcd,
        "windows_identity": identity,
    }
    encoded = json.dumps(data, sort_keys=True).encode("utf-8")
    path = directory / "targeted.json"
    with path.open("xb") as stream:
        stream.write(encoded)
    return hashlib.sha256(encoded).hexdigest()


def open_targeted_cut(directory, token, inputs, *, run_id, candidate_head, platform,
                      distro, iso_sha, transaction_id, overlay, backing, preparation=None):
    checkpoint_controller._owned_private_dir(directory, create=False)
    record = directory / "targeted.json"
    encoded = record.read_bytes() if checkpoint_controller._owned_regular(record).st_size <= 65536 else b""
    if hashlib.sha256(encoded).hexdigest() != token:
        raise HarnessError("TARGETED checkpoint token mismatch")
    data = json.loads(encoded, object_pairs_hook=_reject_duplicate_json)
    if data["inputs"] != inputs or data["transaction"] != transaction_id:
        raise HarnessError("TARGETED checkpoint inputs or transaction changed")
    checkpoint = checkpoint_controller.load_verified_checkpoint(directory)
    if checkpoint.checkpoint_id != data["checkpoint"]:
        raise HarnessError("TARGETED checkpoint manifest differs from the pinned cut")
    if ([layer.source_path for layer in checkpoint.layers] != [str(overlay), str(backing)]
            or checkpoint.layers[-1].sha256 != inputs["source_sha"]
            or checkpoint.source["sha256"] != inputs["source_sha"]
            or (not str(platform).endswith("bios-mbr")
                and checkpoint.ovmf["code_sha256"] != inputs["media"]["ovmf_code"])):
        raise HarnessError("TARGETED disk chain or OVMF code differs from the pinned cut")
    checkpoint_controller.verify_pre_linux_checkpoint(
        checkpoint, run_id=run_id, candidate_head=candidate_head,
        platform=platform, distro=distro, iso_sha256=iso_sha, transaction_id=transaction_id,
        preparation=preparation,
    )
    if checkpoint_controller.sha256_file(directory / "baseline.serial") != data["serial_sha"]:
        raise HarnessError("TARGETED Windows reference evidence changed")
    return checkpoint, data


def run_lifecycle(args: argparse.Namespace) -> dict[str, Any]:
    progress = LifecycleProgress()
    thread = threading.Thread(target=progress.heartbeat, daemon=True)
    thread.start()
    try:
        receipt = _run_lifecycle(args, progress)
    except Exception as exc:
        progress.emit("failed", reason=getattr(exc, "reason", type(exc).__name__))
        raise
    else:
        progress.emit("finished", result=receipt["status"])
        return receipt
    finally:
        progress.stop.set()
        thread.join()


def _run_lifecycle(args: argparse.Namespace, progress: LifecycleProgress) -> dict[str, Any]:
    resume = getattr(args, "resume_targeted", None)
    save_cut = getattr(args, "save_targeted_checkpoint", False)
    target_phase = getattr(args, "target_phase", None)
    if bool(resume) != bool(target_phase) or (save_cut and resume):
        raise HarnessError("TARGETED requires a resume token and target phase; capture is a FULL option")
    if resume and not SHA256_RE.fullmatch(resume):
        raise HarnessError("TARGETED checkpoint token must be a SHA-256 digest")
    boot_harness.validate_compatibility(args.distro, args.firmware)
    if args.firmware == "bios-mbr" and args.distro != "cachyos":
        raise HarnessError(
            "BIOS/MBR lifecycle is unsupported by this harness for "
            f"{args.distro}: Windows collection and Linux handoff require UEFI/GPT."
        )
    overlay = Path(args.overlay)
    validate_regular_file_path(overlay, "overlay", must_exist=not args.dry_run)
    owned_chain: OwnedImageChain | None = None
    backing_image = getattr(args, "owned_backing_image", None)

    iso_path = Path(args.iso) if args.iso else None
    iso_sha_verified: str | None = None
    if iso_path is not None:
        progress.advance("iso_hash", "input_paths_checked")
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
    linux_password = (
        getattr(args, "linux_password", None)
        or os.environ.get("GASLUX_UNATTENDED_LINUX_PASSWORD", "")
        or os.environ.get("UNATTENDED_PASSWORD", "")
    )

    candidate_head = args.candidate_head.strip().lower() if args.candidate_head else None
    base_sha = args.base_sha.strip().lower() if args.base_sha else None
    expected_source_commit = (
        args.expected_source_commit.strip().lower() if args.expected_source_commit else None
    )
    expected_mini_iso_sha256 = (
        args.expected_mini_iso_sha256.strip().lower() if args.expected_mini_iso_sha256 else None
    )
    if candidate_head is not None and not SHA40_RE.fullmatch(candidate_head):
        raise HarnessError(f"Invalid --candidate-head SHA: {args.candidate_head!r}")
    if base_sha is not None and not SHA40_RE.fullmatch(base_sha):
        raise HarnessError(f"Invalid --base-sha SHA: {args.base_sha!r}")
    if expected_source_commit is not None and not SHA40_RE.fullmatch(expected_source_commit):
        raise HarnessError(f"Invalid --expected-source-commit SHA: {args.expected_source_commit!r}")

    if backing_image and not args.dry_run:
        progress.advance("backing_hash", "media_arguments_checked")
        try:
            owned_chain = capture_owned_image_chain(overlay, Path(backing_image))
        except (OSError, ValueError) as exc:
            raise HarnessError("Owned image-chain inspection failed") from exc

    plan_doc = _read_optional_json(getattr(args, "installation_plan", None))
    state_doc = _read_optional_json(getattr(args, "installation_state", None))
    ack_doc = _read_optional_json(getattr(args, "acknowledgement", None))
    transaction_id = checkpoint_controller.host_transaction_id(plan_doc, state_doc, ack_doc)
    expected_transaction = getattr(args, "checkpoint_transaction_id", None)
    if expected_transaction is not None:
        if (not resume or not checkpoint_controller.TRANSACTION_ID_RE.fullmatch(expected_transaction)
                or transaction_id not in (None, expected_transaction)):
            raise HarnessError("Invalid or conflicting TARGETED transaction")
        transaction_id = expected_transaction

    product_report: dict[str, Any] = {"verified": False, "reason": "product_not_supplied"}
    if getattr(args, "product_exe", None):
        if args.dry_run:
            validate_regular_file_path(Path(args.product_exe), "product", must_exist=False)
            product_report = {"verified": False, "reason": "dry_run"}
        else:
            if not getattr(args, "product_manifest", None) or not getattr(args, "product_sha256", None):
                raise HarnessError("Product binding requires --product-manifest and --product-sha256")
            product_report = verify_product_binding(
                Path(args.product_exe), Path(args.product_manifest), args.product_sha256,
                candidate_head=candidate_head, base_sha=base_sha,
            )
    elif getattr(args, "product_manifest", None) or getattr(args, "product_sha256", None):
        raise HarnessError("Product manifest/sha require --product-exe")
    run_product = bool(getattr(args, "run_product", False))
    if run_product and not getattr(args, "product_exe", None):
        raise HarnessError("--run-product requires the bound --product-exe")

    decompressed_backing_sha = getattr(args, "decompressed_backing_sha256", None)
    if decompressed_backing_sha is not None and not args.dry_run:
        decompressed_backing_sha = decompressed_backing_sha.strip().lower()
        if not SHA256_RE.fullmatch(decompressed_backing_sha):
            raise HarnessError("Invalid --decompressed-backing-sha256 digest")
        if not backing_image:
            raise HarnessError("--decompressed-backing-sha256 requires --owned-backing-image")
        actual_backing = owned_chain.backing_sha256
        if actual_backing != decompressed_backing_sha:
            raise HarnessError(
                "Decompressed backing SHA-256 does not match the trusted reference digest"
            )

    cut_requested = bool(resume or save_cut)
    if cut_requested and (
        args.dry_run or not getattr(args, "run_id", None)
        or not run_product or not args.persist_overlay or not interactive_linux
        or not decompressed_backing_sha or not iso_sha_verified or seed_disk is None
        or (resume and not transaction_id)
    ):
        raise HarnessError("Checkpoint iteration requires the real bound product, media, seed and run ID")
    evidence_dir = Path(args.evidence_dir).resolve()
    evidence_dir.mkdir(parents=True, exist_ok=not resume, mode=0o700)
    receipt_path = Path(args.receipt)
    receipt_path.parent.mkdir(parents=True, exist_ok=True)

    kvm_available = False if args.force_tcg else boot_harness.detect_kvm_available()
    persist_overlay = bool(args.persist_overlay)
    progress.accel = "kvm" if kvm_available else "tcg"
    progress.advance("prepare_guest", "inputs_verified")

    qemu_env = os.environ.copy()
    if snapshot_tmpdir is not None:
        qemu_env["TMPDIR"] = str(snapshot_tmpdir)
    with ExitStack() as stack:
        tmp_dir = Path(stack.enter_context(
            tempfile.TemporaryDirectory(prefix="gl-", dir=snapshot_tmpdir)
        ))
        ovmf_code: Path | None = None
        ovmf_vars_copy: Path | None = None
        src_vars: Path | None = None
        ovmf_code_sha256: str | None = None
        ovmf_vars_template_sha256: str | None = None
        ovmf_secure_boot_capable = False
        if args.firmware == "uefi-gpt":
            if args.dry_run:
                ovmf_code = Path(args.ovmf_code or boot_harness.DEFAULT_OVMF_CODE_CANDIDATES[0])
                ovmf_vars_copy = tmp_dir / "OVMF_VARS.fd"
            else:
                src_code = boot_harness.find_ovmf_file(
                    args.ovmf_code, boot_harness.DEFAULT_OVMF_CODE_CANDIDATES, "OVMF_CODE"
                )
                src_vars = boot_harness.find_ovmf_file(
                    args.ovmf_vars, boot_harness.DEFAULT_OVMF_VARS_CANDIDATES, "OVMF_VARS"
                )
                boot_harness.verify_ovmf_pair(src_code, src_vars)
                ovmf_code = tmp_dir / "OVMF_CODE.fd"
                shutil.copyfile(src_code, ovmf_code)
                ovmf_code.chmod(0o400)
                ovmf_vars_copy = tmp_dir / "OVMF_VARS.fd"
                shutil.copy2(src_vars, ovmf_vars_copy)
                # Digests of the exact copies QEMU is launched with.
                ovmf_code_sha256 = boot_harness.sha256_file(ovmf_code)
                ovmf_vars_template_sha256 = boot_harness.sha256_file(ovmf_vars_copy)
                ovmf_secure_boot_capable = "secboot" in src_code.name.lower()

        ssh_endpoint: checkpoint_controller.SshEndpoint | None = None
        if not args.dry_run and getattr(args, "ssh_run_keys", False):
            ssh_keys_dir = tmp_dir / "keys"
            os.mkdir(ssh_keys_dir, 0o700)
            host_key, host_public = checkpoint_controller.generate_run_host_key(ssh_keys_dir)
            client_key, _ = checkpoint_controller.generate_run_client_key(ssh_keys_dir)
            ssh_fingerprint = checkpoint_controller.host_key_fingerprint(host_public)
            ssh_port = checkpoint_controller.allocate_loopback_port()
            ssh_known_hosts = ssh_keys_dir / "known_hosts"
            checkpoint_controller.write_pinned_known_hosts(
                ssh_known_hosts, port=ssh_port, public_key=host_public,
                fingerprint=ssh_fingerprint,
            )
            ssh_endpoint = checkpoint_controller.SshEndpoint(
                port=ssh_port, host_key=host_key, known_hosts=ssh_known_hosts,
                client_key=client_key, fingerprint=ssh_fingerprint,
            )

        phase_results: list[dict[str, Any]] = []
        offline: dict[str, str] = {}
        bcd_cleanup_verified_phases: set[str] = set()
        checkpoints: dict[str, OwnedStateCheckpoint] = {}
        checkpoint_verified = False
        # Keep guest media out of the evidence/artifact tree.
        checkpoint_dir = overlay.parent / f"pre-linux-{run_id}"
        checkpoint_head = candidate_head or base_sha or ""
        cut_inputs = targeted_inputs(
            args, ovmf_code=ovmf_code, ovmf_template=src_vars, seed_disk=seed_disk,
            live_efi_disk=live_efi_disk, source_sha=decompressed_backing_sha,
            product_sha=product_report["sha256"], accel=progress.accel,
        ) if cut_requested else None
        cut_token = None
        iteration_id = uuid.uuid4().hex
        pre_linux_checkpoint: checkpoint_controller.PreLinuxCheckpoint | None = None
        pre_linux_verified = False
        pre_linux_blocker: str | None = None
        linux_child: checkpoint_controller.LinuxChildOverlay | None = None
        linux_child_blocker: str | None = None
        active_overlay = overlay
        process_identity: checkpoint_controller.ProcessIdentity | None = None
        transaction_binding: guest_seed.TransactionBinding | None = None
        product_run: dict[str, Any] | None = None
        executed_product: dict[str, Any] | None = None
        controller_ack: dict[str, Any] | None = None
        checkpoint_chain: dict[str, Any] | None = None
        installed_root_uuid: str | None = None
        first_boot_id: str | None = None
        post_update_boot_id: str | None = None
        update_evidence: dict[str, Any] = {"verified": False, "version_changed": False, "boot_id_changed": False}
        rollback_evidence: dict[str, Any] = {"verified": False}
        post_uninstall_result: dict[str, Any] | None = None
        prior_ok = True
        baseline_chain_revalidated = False
        baseline_windows_identity: dict[str, str] | None = None
        guest_auth_proofs: list[dict[str, Any]] = []
        ssh_forward_proofs: list[dict[str, Any]] = []
        ssh_forward_blockers: list[str] = []

        phases = LIFECYCLE_PHASES
        base_log = evidence_dir / "base_windows_boot-serial.log"
        reference_product = None
        preparation_hashes = checkpoint_controller.CheckpointPreparationHashes() if resume else None
        if resume:
            progress.advance("verify_checkpoint", "guest_configuration_verified")
            pre_linux_checkpoint, cut_data = open_targeted_cut(
                checkpoint_dir, resume, cut_inputs, run_id=run_id, candidate_head=checkpoint_head,
                platform=platform, distro=args.distro, iso_sha=iso_sha_verified,
                transaction_id=transaction_id, overlay=overlay, backing=Path(backing_image),
                preparation=preparation_hashes,
            )
            pre_linux_verified = True
            progress.checkpoint = pre_linux_checkpoint.checkpoint_id
            baseline_windows_identity = cut_data["windows_identity"]
            offline["base_windows_boot"] = cut_data["baseline_bcd"]
            base_log = checkpoint_dir / "baseline.serial"
            reference_product, _ = guest_seed.parse_product_run(
                base_log.read_text(encoding="utf-8", errors="replace"), run_id=run_id,
            )
            if (reference_product is None or reference_product["transaction_id"] != transaction_id
                    or reference_product["exe_sha256"] != product_report["sha256"]):
                raise HarnessError("TARGETED baseline is unrelated to the requested product and transaction")
            if platform.endswith("bios-mbr"):
                ovmf_vars_copy = None
            else:
                ovmf_vars_copy = tmp_dir / "RESUMED_VARS.fd"
                checkpoint_controller._copy_owned(
                    checkpoint_dir / checkpoint_controller.CHECKPOINT_OVMF_VARS_NAME, ovmf_vars_copy,
                    pre_linux_checkpoint.ovmf["vars"]["sha256"],
                )
            phases = LIFECYCLE_PHASES[1:1 + next(
                i for i, phase in enumerate(LIFECYCLE_PHASES) if phase.name == target_phase
            )]

        for phase_index, phase in enumerate(phases):
            previous = phase_results[-1] if phase_results else {}
            progress.advance(phase.name, previous.get("failure_diagnosis") or
                             previous.get("skip_reason") or "guest_prepared")
            serial_log = evidence_dir / f"{phase.name}-serial.log"
            progress.serial = serial_log
            if not args.dry_run:
                serial_log.unlink(missing_ok=True)
            qmp_socket = tmp_dir / f"p{phase_index}.sock"
            handoff_checkpoint: checkpoint_controller.PreLinuxCheckpoint | None = None
            if phase.name == "linux_install_handoff" and not args.dry_run:
                try:
                    handoff_checkpoint = pre_linux_checkpoint if resume else load_verified_checkpoint(
                        checkpoint_dir,
                        run_id=run_id,
                        candidate_head=checkpoint_head,
                        platform=platform,
                        distro=args.distro,
                        iso_sha256=iso_sha_verified,
                    )
                except HarnessError as exc:
                    # Keep the first blocker: the capture failure is the cause,
                    # not the later handoff that re-uses it.
                    if pre_linux_blocker is None:
                        pre_linux_blocker = getattr(exc, "reason", type(exc).__name__)
                else:
                    try:
                        child_path = overlay.parent / f"linux-child-{iteration_id if resume else run_id}.qcow2"
                        if resume:
                            stack.callback(child_path.unlink, missing_ok=True)
                        linux_child = checkpoint_controller.create_linux_child_overlay(
                            handoff_checkpoint, child_path, preparation=preparation_hashes,
                        )
                        checkpoint_controller.verify_linux_child_overlay(
                            linux_child, handoff_checkpoint, preparation=preparation_hashes,
                        )
                        preparation_hashes = None
                        progress.checkpoint = handoff_checkpoint.checkpoint_id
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
            if (run_product and phase.name == "installed_linux_boot"
                    and prior_ok and not args.dry_run):
                prepare_installed_linux_serial_boot(active_overlay, tmp_dir)
            windows = phase.name in {"base_windows_boot", "windows_return_boot"}
            coordinated_phase = (
                ("baseline" if phase.name == "base_windows_boot" else "return")
                if coordinate_windows and windows else None
            )
            use_stdio = (interactive_linux and not windows or coordinated_phase is not None) and not args.dry_run

            # Only two phases use the guest NIC: the real Windows product needs
            # the signed catalog and ISO download, and the installed Linux
            # update needs its package repositories. Both are egress-only user
            # networking with no host forwarding.
            guest_network = run_product and phase.name == "base_windows_boot"
            network_isolation = None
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
                ssh_endpoint=(ssh_endpoint if (ssh_endpoint is not None and not windows) else None),
                pre_linux_checkpoint=handoff_checkpoint,
                require_pre_linux_checkpoint=(
                    phase.name == "linux_install_handoff" and not args.dry_run
                ),
                guest_network=guest_network,
            )
            if guest_network and not args.dry_run:
                # Audit the real QEMU arguments and the host loopback table
                # before the guest can boot with a NIC.
                network_isolation = audit_guest_network_isolation(qemu_command=cmd)
                if not network_isolation["isolated"]:
                    raise HarnessError(
                        "The guest network is not isolated: "
                        + ", ".join(
                            network_isolation["unexpected_host_loopback_listeners"]
                            + network_isolation["inbound_ports"]
                        )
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
                        "network_isolation": network_isolation,
                    }
                )
                continue

            if getattr(args, "baseline_only", False) and phase.name != "base_windows_boot":
                phase_results.append(
                    {
                        "phase": phase.name,
                        "executed": False,
                        "verified": False,
                        "skip_reason": "baseline_only_requested",
                        "required_markers": list(phase.default_markers),
                        "matched_markers": [],
                        "missing_markers": list(phase.default_markers),
                    }
                )
                prior_ok = False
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
            phase_timeout = args.phase_timeout_seconds
            if run_product and phase.name == "base_windows_boot":
                # The product downloads and verifies its own ISO in the guest
                # before the verified reboot-ready stage. The collector waits.
                phase_timeout = max(phase_timeout, 4200)
            matched_all = False
            matched: list[str] = []
            missing = list(phase.default_markers)
            qmp_error: str | None = None
            public_error_code: str | None = None
            windows_progress: dict[str, Any] | None = (
                {} if coordinated_phase == "baseline" else None
            )
            driver_info: dict[str, Any] = {}
            screendump_path: str | None = None

            if phase.name == "uninstall_and_rollback" and run_product and interactive_linux:
                # Production FULL acceptance executes the real Windows-side product
                # uninstall path (drive_installed_linux_uninstall.ps1 ->
                # Pages/UninstallLinux.xaml.cs) instead of Linux rm -rf or --rollback-lab-vm.
                pu_log = evidence_dir / "post_uninstall_windows_boot-serial.log"
                progress.serial = pu_log
                progress.advance("post_uninstall_windows_boot", "windows_product_uninstall_start")
                pu_started = time.monotonic()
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
                pu_error_code: str | None = None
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
                                    on_progress=progress.windows_milestone,
                                    request_ack_timeout_s=min(60.0, float(args.phase_timeout_seconds)),
                                    operation_idle_timeout_s=min(720.0, float(args.phase_timeout_seconds)),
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
                            pu_text_raw = pu_log.read_text(encoding="utf-8", errors="replace")
                            uninstall_ok, _, uninstall_errs = guest_seed.verify_product_uninstall_markers(
                                pu_text_raw, run_id=run_id
                            )
                            if not uninstall_ok:
                                raise HarnessError(
                                    f"Real Windows product uninstall verification failed: {uninstall_errs}"
                                )
                            pu_bcd = post_uninstall_offline_bcd(
                                pu_proc, pu_monitor, pu_log, guest_overlay, pu_console, owned_chain
                            )
                            verify_windows_identity(
                                pu_text_raw,
                                guest_overlay,
                                platform=platform, run_id=run_id, phase="post_uninstall",
                                baseline=baseline_windows_identity,
                            )
                            if pu_bcd != offline.get("base_windows_boot"):
                                if not offline.get("base_windows_boot"):
                                    raise HarnessError("Offline BCD changed after uninstall")
                                offline_verify_bcd_cleanup(
                                    guest_overlay,
                                    offline["base_windows_boot"],
                                    expected_active_sha256=pu_bcd,
                                )
                                bcd_cleanup_verified_phases.add("post_uninstall")
                            pu_flags, _, _ = guest_seed.verify_windows_integrity_pair(
                                base_log, pu_log,
                                baseline_bcd=(
                                    pu_bcd
                                    if "post_uninstall" in bcd_cleanup_verified_phases
                                    else offline.get("base_windows_boot")
                                ),
                                return_bcd=pu_bcd,
                            )
                            base_text = base_log.read_text(
                                encoding="utf-8", errors="replace"
                            )
                            pu_text = pu_log.read_text(encoding="utf-8", errors="replace")
                            product_observation = (executed_product or reference_product or {}).get(
                                "observation"
                            )
                            pu_binding = guest_seed.require_transaction_binding(
                                base_text, pu_text, run_id=run_id, phase="post_uninstall",
                                baseline_observation=product_observation,
                            )
                            pu_geom_ok, pu_geom_errs = guest_seed.verify_windows_geometry(
                                base_text, pu_text, run_id=run_id, phase="post_uninstall",
                                binding=pu_binding,
                                baseline_observation=product_observation,
                            )
                            if not all(pu_flags.values()) or not pu_geom_ok:
                                raise HarnessError(
                                    f"Post-uninstall integrity/geometry mismatch: flags={pu_flags} geom={pu_geom_errs}"
                                )
                            pu_ok = True
                    except (HarnessError, OSError, ValueError, TimeoutError, subprocess.TimeoutExpired) as exc:
                        pu_error = f"{type(exc).__name__}: {exc}"
                        pu_error_code = phase_error_code(exc)
                        try:
                            _tail = pu_log.read_text(encoding="utf-8", errors="replace")[-4000:]
                            print("GASLUX_POST_UNINSTALL_SERIAL_TAIL_BEGIN", flush=True)
                            print(_tail, flush=True)
                            print("GASLUX_POST_UNINSTALL_SERIAL_TAIL_END", flush=True)
                        except OSError:
                            pass
                    finally:
                        if pu_console is not None:
                            pu_console.close()
                        _terminate_process(pu_proc)
                pu_elapsed = round(time.monotonic() - pu_started, 2)
                rollback_evidence = {
                    "executed": True,
                    "rollback_mode": "windows_product_uninstall",
                    "driver": "drive_installed_linux_uninstall.ps1",
                    "efi_removed": pu_ok,
                    "win_entry_ok": pu_ok,
                    "rollback_exit_code": "0" if pu_ok else "1",
                    "verified": pu_ok,
                }
                post_uninstall_result = {
                    "executed": True,
                    "verified": pu_ok,
                    "elapsed_seconds": pu_elapsed,
                    "offline_bcd_sha256": pu_bcd,
                    "error": pu_error,
                }
                phase_results.append(
                    {
                        "phase": phase.name,
                        "executed": True,
                        "verified": pu_ok,
                        "failure_diagnosis": "ok" if pu_ok else "windows_product_uninstall_failed",
                        "clean_shutdown_verified": pu_ok,
                        "exit_code": 0 if pu_ok else (pu_proc.returncode or 1),
                        "elapsed_seconds": pu_elapsed,
                        "required_markers": list(phase.default_markers),
                        "matched_markers": ["GASLUX_WINDOWS_UNINSTALL_OK"] if pu_ok else [],
                        "missing_markers": [] if pu_ok else ["GASLUX_WINDOWS_UNINSTALL_OK"],
                        "serial_log": str(pu_log),
                        "serial_log_bytes": pu_log.stat().st_size if pu_log.is_file() else 0,
                        "serial_log_sha256": (
                            hashlib.sha256(pu_log.read_bytes()).hexdigest()
                            if pu_log.is_file() else None
                        ),
                        "screendump": None,
                        "qmp_error": pu_error,
                        "phase_error_code": pu_error_code,
                        "stderr_tail": "",
                    }
                )
                prior_ok = pu_ok
                continue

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
                    ssh_endpoint=None,
                    boot_from_cdrom=False,
                    snapshot=not persist_overlay,
                    serial_stdio=True,
                    guest_network=True,
                )
                apply_network_isolation = audit_guest_network_isolation(qemu_command=apply_cmd)
                if not apply_network_isolation["isolated"]:
                    raise HarnessError(
                        "The update_apply guest network is not isolated: "
                        + ", ".join(
                            apply_network_isolation["unexpected_host_loopback_listeners"]
                            + apply_network_isolation["inbound_ports"]
                        )
                    )
                progress.serial = apply_log
                progress.advance("update_apply", "update_boot_prepared")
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
                            if isinstance(apply_info.get("guest_auth"), dict):
                                guest_auth_proofs.append(apply_info["guest_auth"])
                            pkg_b = apply_info.get("pkg_before", "")
                            pkg_a = apply_info.get("pkg_after", "")
                            update_evidence.update(
                                {
                                    "pkg_name": apply_info.get("pkg_name") or _package_name(args.distro),
                                    "pkg_before": pkg_b,
                                    "pkg_after": pkg_a,
                                    "update_exit_code": apply_info.get("update_exit_code"),
                                    "version_changed": bool(pkg_b and pkg_a and pkg_b != pkg_a),
                                }
                            )
                            confirm_guest_shutdown(apply_proc, apply_monitor)
                            apply_ok = True
                    except (HarnessError, OSError, ValueError, TimeoutError, subprocess.TimeoutExpired) as exc:
                        qmp_error = f"{type(exc).__name__}: {exc}"
                        public_error_code = phase_error_code(exc)
                        missing.append("linux_clean_shutdown")
                        try:
                            _tail = apply_log.read_text(encoding="utf-8", errors="replace")[-4000:]
                            print("GASLUX_UPDATE_APPLY_SERIAL_TAIL_BEGIN", flush=True)
                            print(_tail, flush=True)
                            print("GASLUX_UPDATE_APPLY_SERIAL_TAIL_END", flush=True)
                        except OSError:
                            pass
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
                            "phase_error_code": public_error_code,
                            "stderr_tail": "",
                        }
                    )
                    prior_ok = False
                    continue

            if phase.name == "update_and_reboot" and use_stdio:
                progress.serial = serial_log
                progress.advance("update_verify", "package_updated_and_guest_powered_off")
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
                if network_isolation is not None:
                    # Re-audit while the guest NIC is live: a listener that
                    # appeared after the pre-start snapshot is still reachable.
                    runtime_audit = audit_guest_network_isolation(qemu_command=cmd)
                    network_isolation["runtime_audit"] = runtime_audit
                    network_isolation["isolated"] = bool(
                        network_isolation["isolated"] and runtime_audit["isolated"]
                    )
                    if not runtime_audit["isolated"]:
                        _terminate_process(proc)
                        raise HarnessError(
                            "The guest network lost isolation while the guest was active: "
                            + ", ".join(
                                runtime_audit["unexpected_host_loopback_listeners"]
                                + runtime_audit["inbound_ports"]
                            )
                        )
                shutdown_event = None
                exited_before_shutdown = False
                monitor = None
                try:
                    with windows_monitor(
                        qmp_socket, proc, failure_dump=evidence_dir / f"{phase.name}-failure.ppm",
                    ) as monitor:
                        accel_confirmed = isinstance(monitor[0], socket.socket)
                        if accel_confirmed:
                            active_kvm = checkpoint_controller.qmp_send(*monitor, "query-kvm")["return"]
                            if active_kvm.get("enabled") is not kvm_available:
                                raise HarnessError("QEMU acceleration differs from the selected mode")
                        progress.accel_confirmed = accel_confirmed
                        progress.last = "qmp_peer_connected"
                        progress.emit("milestone")
                        try:
                            process_identity = checkpoint_controller.read_process_identity(proc.pid)
                        except HarnessError:
                            # Without a stable process identity the cut stays closed.
                            process_identity = None
                        if (ssh_endpoint is not None and not windows
                                and process_identity is not None):
                            try:
                                ssh_inode = checkpoint_controller.verify_ssh_forward_owner(
                                    ssh_endpoint, process_identity)
                            except HarnessError as exc:
                                ssh_forward_blockers.append(
                                    f"{phase.name}: {getattr(exc, 'reason', type(exc).__name__)}")
                            else:
                                ssh_forward_proofs.append(
                                    {"phase": phase.name, "inode": ssh_inode})
                        if use_stdio and not windows and console is not None:
                            if run_product and phase.name == "linux_install_handoff":
                                # The real Libertix mini-ISO disables serial-getty@ttyS0
                                # and runs /libertix-install.sh automatically, emitting
                                # LIBERTIX_INSTALL_STAGE=installer-success + RC=0 before
                                # calling sync + reboot -f.
                                ok_mini, actual_matched, actual_missing = (
                                    wait_for_mini_iso_install_result(
                                        serial_log,
                                        timeout_seconds=args.phase_timeout_seconds,
                                        proc=proc,
                                        console=console,
                                    )
                                )
                                if not ok_mini:
                                    raise HarnessError(
                                        f"Mini-ISO installer markers missing: {actual_missing}"
                                    )
                                shutdown_event = confirm_guest_shutdown(
                                    proc, monitor, timeout_seconds=90.0, expect_reset=True,
                                )
                                driver_info = {
                                    "os_release_id": guest_seed.expected_os_release_id(args.distro),
                                    "installer_exit_code": "0",
                                    "mini_iso_auto_install": True,
                                }
                                matched_all = True
                                matched = actual_matched
                                missing = []
                            else:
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
                                    run_product=run_product,
                                    firmware=args.firmware,
                                )
                                if isinstance(driver_info.get("guest_auth"), dict):
                                    guest_auth_proofs.append(driver_info["guest_auth"])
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
                                    console, coordinated_phase, run_id, timeout_s=phase_timeout,
                                    startup_timeout_s=(args.phase_timeout_seconds
                                                       if coordinated_phase == "baseline" and run_product else None),
                                    on_ready=progress.advance,
                                    on_settle=lambda marker: progress.emit("milestone", last_confirmed=marker),
                                    on_servicing=lambda marker: progress.emit("milestone", last_confirmed=marker),
                                    on_progress=progress.windows_milestone,
                                    qmp_reset_probe=lambda: _drain_qmp_reset_count(monitor),
                                    request_ack_timeout_s=min(60.0, float(phase_timeout)),
                                    operation_idle_timeout_s=min(720.0, float(phase_timeout)),
                                    public_diagnostics=windows_progress,
                                )
                            matched_all, matched, missing = wait_for_serial_markers(
                                serial_log,
                                phase.default_markers,
                                timeout_seconds=0 if coordinated_phase is not None else phase_timeout,
                                proc=proc,
                                require_windows_integrity=windows,
                            )
                            exited_before_shutdown = proc.poll() is not None
                            if windows and matched_all:
                                phase_id = "baseline" if phase.name == "base_windows_boot" else "return"
                                pre_shutdown_serial = serial_log.read_text(encoding="utf-8", errors="replace")
                                allowed_resets = allowed_windows_settle_resets(pre_shutdown_serial, phase_id)
                                kwargs = {"allowed_guest_resets": allowed_resets} if allowed_resets else {}
                                if coordinated_phase is not None and console is not None:
                                    shutdown_event = confirm_windows_shutdown_with_console(
                                        proc, monitor, console, **kwargs,
                                    )
                                else:
                                    shutdown_event = confirm_windows_shutdown(
                                        proc, monitor, **kwargs,
                                    )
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
                    public_error_code = phase_error_code(exc)
                    matched_all = False
                    matched_all = False
                    if isinstance(exc, WindowsCollectorStartupTimeout):
                        missing.append("windows_collector_startup")
                    elif isinstance(exc, WindowsCollectorRequestAckTimeout):
                        missing.append("windows_collector_request_ack")
                    elif isinstance(exc, WindowsCollectorOperationStalled):
                        missing.append("windows_collector_operation_stalled")
                    else:
                        missing.append("windows_clean_shutdown" if windows else "linux_clean_shutdown")
                    # A marker timeout or QMP error can leave the guest silent
                    # before it writes anything, so the serial log alone cannot
                    # show what it was doing. Keep one host-side screen image in
                    # the private artifact; it decides nothing and is never
                    # published.
                    if screendump_path is None and monitor is not None:
                        dump = evidence_dir / f"{phase.name}-failure.ppm"
                        try:
                            captured = qmp_screendump(monitor, dump)
                        except (HarnessError, OSError, TypeError, ValueError):
                            captured = False
                        if captured:
                            screendump_path = str(dump)
                finally:
                    if console is not None:
                        console.close()
                    _terminate_process(proc)
                stderr_size = stderr.seek(0, os.SEEK_END)
                stderr.seek(max(0, stderr_size - 4000))
                stderr_tail = stderr.read().decode("utf-8", errors="replace")[-1000:]

            guest_ok = windows and matched_all and shutdown_event is not None
            if matched_all:
                progress.last = "guest_markers_and_shutdown_confirmed"
                progress.emit("milestone")
            offline_error = None
            identity_error = None
            product_provenance_pending = False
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
                    progress.advance("verify_windows_offline", "windows_identity_verified")
                    offline[phase.name] = offline_bcd(guest_overlay, guest_hashes["esp"])
                    if offline[phase.name] != offline["base_windows_boot"]:
                        if not run_product:
                            raise HarnessError("Offline BCD changed after Windows return")
                        offline_verify_bcd_cleanup(
                            guest_overlay,
                            offline["base_windows_boot"],
                            expected_active_sha256=offline[phase.name],
                        )
                        bcd_cleanup_verified_phases.add(phase.name)
                    verify_owned_state_checkpoint(
                        checkpoint, guest_overlay,
                        ovmf_vars_copy if args.firmware == "uefi-gpt" else None,
                    )
                    checkpoint_verified = True
                    if phase.name == "base_windows_boot" and run_product:
                        product_provenance_pending = True
                        product_run, product_errors = guest_seed.parse_product_run(
                            serial_log.read_text(encoding="utf-8", errors="replace"),
                            run_id=run_id,
                        )
                        if product_run is None:
                            raise HarnessError(
                                f"Unverified in-guest product run: {product_errors}"
                            )
                        if transaction_id is None:
                            transaction_id = product_run["transaction_id"]
                        elif transaction_id != product_run["transaction_id"]:
                            raise HarnessError(
                                "Host documents disagree with the in-guest transaction"
                            )
                        if owned_chain is None:
                            raise HarnessError("A product run requires the owned backing image")
                        documents = offline_recovery_documents(guest_overlay, transaction_id)
                        executed_product = verify_executed_product(
                            product_run,
                            documents,
                            expected_exe_sha256=product_report["sha256"],
                            expected_distro=args.distro,
                            expected_source_commit=expected_source_commit or candidate_head or base_sha or "",
                            expected_distro_iso_sha256=iso_sha_verified or "",
                            expected_mini_iso_sha256=expected_mini_iso_sha256 or "",
                            disk_size_bytes=owned_chain.virtual_size,
                        )
                        product_provenance_pending = False
                    if phase.name == "base_windows_boot" and process_identity is None:
                        pre_linux_blocker = "checkpoint_process_identity_missing"
                    if phase.name == "base_windows_boot" and process_identity is not None:
                        progress.advance("capture_checkpoint", "windows_offline_integrity_verified")
                        try:
                            pre_linux_checkpoint = (
                                checkpoint_controller.capture_pre_linux_checkpoint(
                                    overlay=guest_overlay,
                                    checkpoint_dir=checkpoint_dir,
                                    run_id=run_id,
                                    candidate_head=checkpoint_head,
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
                                    source_sha256=decompressed_backing_sha,
                                    transaction_id=transaction_id,
                                    allow_exited_process=True,
                                )
                            )
                            checkpoint_controller.verify_pre_linux_checkpoint(
                                pre_linux_checkpoint,
                                run_id=run_id,
                                candidate_head=checkpoint_head,
                                platform=platform or "",
                                distro=args.distro,
                                iso_sha256=iso_sha_verified or "",
                                transaction_id=transaction_id,
                            )
                        except HarnessError as exc:
                            pre_linux_checkpoint = None
                            pre_linux_verified = False
                            pre_linux_blocker = getattr(exc, "reason", type(exc).__name__)
                        else:
                            pre_linux_verified = True
                            pre_linux_verified = True
                            progress.checkpoint = pre_linux_checkpoint.checkpoint_id
                            progress.advance("verify_product_transaction", "disk_and_ovmf_checkpoint_verified")
                            if executed_product is not None:
                                controller_ack = checkpoint_controller.build_controller_checkpoint_ack(
                                    run_id=run_id,
                                    accepted_ack=executed_product["accepted_ack"],
                                    accepted_ack_sha256=executed_product["accepted_ack_sha256"],
                                    plan=executed_product["plan"],
                                    state=executed_product["state"],
                                    checkpoint=pre_linux_checkpoint,
                                    plan_sha256=executed_product["plan_sha256"],
                                    ledger_sha256=executed_product["ledger_sha256"],
                                    baseline_sha256=executed_product["baseline_sha256"],
                                )
                                checkpoint_chain = checkpoint_controller.verify_checkpoint_chain(
                                    run_id=run_id,
                                    product=executed_product,
                                    controller_ack=controller_ack,
                                    plan=executed_product["plan"],
                                    state=executed_product["state"],
                                    checkpoint=pre_linux_checkpoint,
                                )
                            if save_cut and checkpoint_chain and checkpoint_chain["verified"]:
                                cut_token = save_targeted_cut(
                                    checkpoint_dir, pre_linux_checkpoint, cut_inputs, serial_log,
                                    offline["base_windows_boot"], baseline_windows_identity,
                                )
                                progress.checkpoint = pre_linux_checkpoint.checkpoint_id
                                progress.emit("targeted_cut_saved")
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
                    elif product_provenance_pending:
                        pre_linux_blocker = "product_provenance_failed"
                        missing.append(pre_linux_blocker)
                        import sys as _sys
                        print(f"GASLUX_PRODUCT_PROVENANCE_ERROR: {type(exc).__name__}: {exc}", file=_sys.stderr, flush=True)
                    else:
                        offline_error = f"{type(exc).__name__}: {exc}"
                        public_error_code = phase_error_code(exc)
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
            elif product_provenance_pending:
                diagnosis = "product_provenance_failed"
            elif offline_error:
                diagnosis = "offline_bcd_failed"
            elif "windows_collector_startup" in missing:
                diagnosis = "windows_collector_startup_timeout"
            elif "windows_collector_request_ack" in missing:
                diagnosis = "windows_collector_request_ack_timeout"
            elif "windows_collector_operation_stalled" in missing:
                diagnosis = "windows_collector_operation_stalled"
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
                        "windows_progress": windows_progress,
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
                    "phase_error_code": public_error_code,
                    "stderr_tail": stderr_tail,
                    "network_isolation": network_isolation,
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
                    progress.serial = pu_log
                    progress.advance("post_uninstall_windows_boot", "linux_rollback_verified")
                    pu_started = time.monotonic()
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
                                        on_progress=progress.windows_milestone,
                                        request_ack_timeout_s=min(60.0, float(args.phase_timeout_seconds)),
                                        operation_idle_timeout_s=min(720.0, float(args.phase_timeout_seconds)),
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
                                    if not run_product or not offline.get("base_windows_boot"):
                                        raise HarnessError("Offline BCD changed after uninstall")
                                    offline_verify_bcd_cleanup(
                                        guest_overlay,
                                        offline["base_windows_boot"],
                                        expected_active_sha256=pu_bcd,
                                    )
                                    bcd_cleanup_verified_phases.add("post_uninstall")
                                pu_flags, _, _ = guest_seed.verify_windows_integrity_pair(
                                    base_log, pu_log,
                                    baseline_bcd=(
                                        pu_bcd
                                        if "post_uninstall" in bcd_cleanup_verified_phases
                                        else offline.get("base_windows_boot")
                                    ),
                                    return_bcd=pu_bcd,
                                )
                                base_text = base_log.read_text(
                                    encoding="utf-8", errors="replace"
                                )
                                pu_text = pu_log.read_text(encoding="utf-8", errors="replace")
                                pu_binding = None
                                product_observation = (executed_product or reference_product or {}).get(
                                    "observation"
                                )
                                try:
                                    pu_binding = guest_seed.require_transaction_binding(
                                        base_text, pu_text, run_id=run_id, phase="post_uninstall",
                                        baseline_observation=product_observation,
                                    )
                                except ValueError:
                                    pu_binding = None
                                pu_geom_ok, pu_geom_errs = guest_seed.verify_windows_geometry(
                                    base_text, pu_text, run_id=run_id, phase="post_uninstall",
                                    binding=pu_binding,
                                    baseline_observation=product_observation,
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
                        "elapsed_seconds": round(time.monotonic() - pu_started, 2),
                    }

            phase_end = time.monotonic()
            phase_results[-1]["elapsed_seconds"] = round(phase_end - phase_started, 2)
            phase_results[-1]["finished_at_seconds"] = round(phase_end - progress.started, 2)

        progress.serial = None
        progress.advance("verify_results", phase_results[-1].get("failure_diagnosis") or "phase_skipped")
        if args.dry_run:
            integrity_flags = {field: False for field in guest_seed.INTEGRITY_FIELDS}
            baseline_hashes: dict[str, str] = {}
            return_hashes: dict[str, str] = {}
            geometry_verified = False
        else:
            ret_log = evidence_dir / "windows_return_boot-serial.log"
            integrity_flags, baseline_hashes, return_hashes = guest_seed.verify_windows_integrity_pair(
                base_log,
                ret_log,
                baseline_bcd=(
                    offline.get("windows_return_boot")
                    if "windows_return_boot" in bcd_cleanup_verified_phases
                    else offline.get("base_windows_boot")
                ),
                return_bcd=offline.get("windows_return_boot"),
            )
            base_text = base_log.read_text(encoding="utf-8", errors="replace") if base_log.is_file() else ""
            ret_text = ret_log.read_text(encoding="utf-8", errors="replace") if ret_log.is_file() else ""
            product_observation = (executed_product or reference_product or {}).get("observation")
            try:
                transaction_binding = guest_seed.require_transaction_binding(
                    base_text, ret_text, run_id=run_id, phase="return",
                    baseline_observation=product_observation,
                )
            except ValueError:
                transaction_binding = None
            geometry_verified, _ = guest_seed.verify_windows_geometry(
                base_text, ret_text, run_id=run_id, phase="return",
                binding=transaction_binding,
                baseline_observation=product_observation,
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
                        linux_child, pre_linux_checkpoint, after_guest_writes=True,
                    )
                    checkpoint_controller.revalidate_checkpoint_sources(pre_linux_checkpoint)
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
        product_report = {"executed": False, **product_report}
        if executed_product is not None:
            # The host quotes the product's own acknowledged transaction and
            # adds the checkpoint it captured and verified after the clean cut.
            plan_doc = executed_product["plan"]
            state_doc = executed_product["state"]
            # The receipt is the only document with a checkpointId. The product
            # ACK is preserved byte for byte as the product accepted it.
            ack_doc = controller_ack
            product_dir = evidence_dir / "product"
            product_dir.mkdir(parents=True, exist_ok=True)
            for name, document in (
                ("installation-plan.json", plan_doc),
                ("installation-state.json", state_doc),
                ("controller-checkpoint-ack.json", ack_doc),
                ("checkpoint-chain.json", checkpoint_chain),
            ):
                (product_dir / name).write_text(
                    json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8"
                )
            accepted_ack_bytes = base64.b64decode(
                executed_product["accepted_ack_raw_b64"], validate=True
            )
            (product_dir / "product-reboot-ready-ack.json").write_bytes(accepted_ack_bytes)
            product_report = {
                **product_report,
                **{
                    key: value for key, value in executed_product.items()
                    if key not in (
                        "plan", "state", "baseline",
                        "accepted_ack", "accepted_ack_raw_b64",
                    )
                },
                "accepted_ack": executed_product["accepted_ack"],
                "controller_checkpoint_ack": controller_ack,
                "controller_checkpoint_id": (
                    controller_ack.get("checkpoint_id") if controller_ack else None
                ),
                "checkpoint_chain": checkpoint_chain,
                "evidence_directory": str(product_dir),
            }
        # R5/R6: the host documents must carry one transaction id in the plan,
        # the durable state ledger and the structured acknowledgement. The
        # receipt never asserts a binding that the documents do not prove.
        host_binding = checkpoint_controller.host_transaction_binding(
            plan_doc,
            state_doc,
            ack_doc,
            checkpoint=(
                pre_linux_checkpoint
                if (pre_linux_verified and pre_linux_checkpoint is not None) else None
            ),
            run_id=run_id,
        )
        secure_boot_observation_binding: dict[str, Any] | None = None
        secure_boot_observation_blocker: str | None = None
        if getattr(args, "secure_boot_observation", None):
            receipt_tx = (
                transaction_binding.receipt()["recovery_run_id"]
                if transaction_binding is not None else None
            )
            try:
                if not host_binding["verified"] or host_binding.get("plan_id") != receipt_tx:
                    raise HarnessError("host transaction binding is not verified")
                secure_boot_observation_binding = secure_boot_observation_host_binding(
                    Path(args.secure_boot_observation),
                    candidate_head=candidate_head,
                    media_sha256=iso_sha_verified,
                    firmware=args.firmware,
                    ovmf_code_sha256=ovmf_code_sha256,
                    ovmf_vars_template_sha256=ovmf_vars_template_sha256,
                    secure_boot_capable=ovmf_secure_boot_capable,
                    transaction_id=receipt_tx,
                )
            except HarnessError as exc:
                secure_boot_observation_blocker = str(exc)
        guest_authentication = {
            "authenticated": bool(guest_auth_proofs),
            "method": "serial-console-login",
            "run_id": run_id,
            "proofs": guest_auth_proofs,
        }
        ssh_transport = (
            {
                **ssh_endpoint.receipt(),
                "forward_owner_verified": bool(ssh_forward_proofs),
                "forward_owner_proofs": ssh_forward_proofs,
                "forward_owner_blockers": ssh_forward_blockers,
            }
            if ssh_endpoint is not None else None
        )
        # Every phase that receives a NIC was audited before QEMU started and
        # no unexpected host loopback listener was reachable from the guest.
        network_isolation_verified = bool(
            not args.dry_run
            and any(item.get("network_isolation") for item in phase_results)
            and all(
                item["network_isolation"]["isolated"]
                for item in phase_results if item.get("network_isolation")
            )
        )
        installer_iso_provenance = _extract_installer_iso_provenance(
            phase_results,
            distro_iso_sha256=iso_sha_verified,
            candidate_head=candidate_head,
            base_sha=base_sha,
            expected_source_commit=expected_source_commit,
            product_report=product_report,
        )
        baseline_only = bool(getattr(args, "baseline_only", False))
        base_phase_verified = any(
            item.get("phase") == "base_windows_boot" and item.get("verified") is True
            for item in phase_results
        )
        baseline_verified = (
            baseline_only
            and not resume
            and base_phase_verified
            and network_isolation_verified
            and bool(pre_linux_verified and pre_linux_checkpoint is not None)
            and bool(product_report.get("verified"))
            and bool(product_report.get("executed"))
            and product_report.get("ack_consumed") is True
            and product_report.get("product_exit_code") == 0
            and bool(offline.get("base_windows_boot"))
        )
        full_verified = (
            not resume
            and not baseline_only
            and all_phases_ok
            and network_isolation_verified
            and all(integrity_flags.values())
            and geometry_verified
            and transaction_binding is not None
            and host_binding["verified"]
            and checkpoint_verified
            and bool(guest_authentication["authenticated"])
            and ssh_transport is not None
            and bool(ssh_transport.get("fingerprint_pinned"))
            and bool(ssh_transport.get("forward_owner_verified"))
            and bool(product_report.get("verified"))
            and bool(product_report.get("executed"))
            and bool(product_report.get("plan_geometry_verified"))
            and product_report.get("ack_consumed") is True
            and product_report.get("product_exit_code") == 0
            and bool(checkpoint_chain and checkpoint_chain.get("verified"))
            and bool(installer_iso_provenance.get("verified"))
            and bool(update_evidence.get("verified"))
            and post_uninstall_verified
        )
        target_verified = bool(
            resume and all_phases_ok and pre_linux_verified and linux_child is not None
            and (not any(phase.name == "windows_return_boot" for phase in phases)
                 or (all(integrity_flags.values()) and geometry_verified and transaction_binding is not None))
            and (not any(phase.name == "update_and_reboot" for phase in phases)
                 or update_evidence.get("verified"))
            and (target_phase != "uninstall_and_rollback" or post_uninstall_verified)
        )
        receipt = {
            "schema": "gaslux-vm-lifecycle-receipt-v1",
            "level": "TARGETED" if resume else "FULL",
            "iteration_id": iteration_id,
            "targeted_checkpoint_token": cut_token or resume,
            "targeted_through": target_phase,
            "targeted_verified": target_verified,
            "elapsed_seconds": round(time.monotonic() - progress.started, 2),
            "run_id": run_id,
            "distro": args.distro,
            "os_release_id": guest_seed.expected_os_release_id(args.distro),
            "firmware": args.firmware,
            "windows_platform_requested": platform,
            "windows_identity_authenticated": False,
            "candidate_head": candidate_head,
            "base_sha": base_sha,
            "status": "dry_run_validated" if args.dry_run else (
                "targeted_verified" if target_verified else
                "full_lifecycle_verified" if full_verified else "incomplete_or_unverified"
            ),
            "qemu_accel": "kvm" if kvm_available else "tcg",
            "qemu_cpu_model": "host" if kvm_available else "max",
            "qemu_accel_confirmed": progress.accel_confirmed,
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
            "secure_boot_observation_binding": secure_boot_observation_binding,
            "secure_boot_observation_blocker": secure_boot_observation_blocker,
            "distro_iso_sha256": iso_sha_verified,
            "installer_iso_provenance": installer_iso_provenance,
            "pre_linux_checkpoint": (
                pre_linux_checkpoint.receipt() if pre_linux_checkpoint is not None else None
            ),
            "pre_linux_checkpoint_verified": bool(
                pre_linux_verified and pre_linux_checkpoint is not None
            ),
            "pre_linux_checkpoint_blocker": pre_linux_blocker,
            "linux_child_overlay": linux_child.receipt() if linux_child is not None else None,
            "linux_child_overlay_blocker": linux_child_blocker,
            "product": product_report,
            "checkpoint_chain": checkpoint_chain,
            "guest_authentication": guest_authentication,
            "ssh_transport": ssh_transport,
            "installed_root_uuid": installed_root_uuid,
            "first_boot_id": first_boot_id,
            "post_update_boot_id": post_update_boot_id,
            "windows_integrity_verified": integrity_flags,
            "windows_geometry_verified": geometry_verified,
            "windows_plan_geometry_verified": bool(
                product_report.get("plan_geometry_verified")
            ),
            "network_isolation_verified": network_isolation_verified,
            "windows_baseline_hashes": baseline_hashes,
            "windows_return_hashes": return_hashes,
            "update_evidence": update_evidence,
            "rollback_evidence": rollback_evidence,
            "post_uninstall_windows_boot": post_uninstall_result,
            "post_uninstall_windows_verified": post_uninstall_verified,
            "physical_disk_touched": False,
            "baseline_only": baseline_only,
            "baseline_verified": baseline_verified,
            "full_lifecycle_verified": full_verified,
            "release_eligible": False,
            "phases": phase_results,
        }
        receipt_path.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        return receipt


def _extract_installer_iso_provenance(
    phase_results: list[dict[str, Any]],
    *,
    distro_iso_sha256: str | None,
    candidate_head: str | None,
    base_sha: str | None,
    expected_source_commit: str | None = None,
    product_report: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Bind actual Libertix mini-ISO provenance to the authenticated plan.

    Reuses ``product_report["plan"]["distribution"]["liveIsoSha256"]`` produced
    by ``offline_recovery_documents()`` + ``verify_executed_product()`` rather
    than accepting an optional parallel digest parameter. Never substitutes
    ``distro_iso_sha256`` (e.g. Linux Mint ISO) for mini-ISO provenance.
    """
    build_record = re.compile(
        r"^LIBERTIX stage=[a-z0-9-]+ build=([0-9]{8}-[0-9]{6}-[0-9a-f]{7,40})"
        r" source_commit=([0-9a-f]{40})\s*$",
        re.MULTILINE,
    )
    embedded_records: set[tuple[str, str]] = set()
    installer_mini_iso_sha256: str | None = None
    report = product_report if isinstance(product_report, dict) else {}
    plan = report.get("plan") if isinstance(report.get("plan"), dict) else {}
    distribution = plan.get("distribution") if isinstance(plan.get("distribution"), dict) else {}

    raw_plan_live_sha = distribution.get("liveIsoSha256") or report.get("live_iso_sha256")
    plan_live_iso_sha256 = (
        raw_plan_live_sha.lower()
        if isinstance(raw_plan_live_sha, str)
        and re.fullmatch(r"[0-9a-fA-F]{64}", raw_plan_live_sha)
        else None
    )
    raw_report_mini_sha = report.get("installer_mini_iso_sha256")
    if isinstance(raw_report_mini_sha, str) and re.fullmatch(
        r"[0-9a-fA-F]{64}", raw_report_mini_sha
    ):
        installer_mini_iso_sha256 = raw_report_mini_sha.lower()

    for phase in phase_results:
        if phase.get("phase") != "linux_install_handoff":
            continue
        serial_log = phase.get("serial_log")
        if isinstance(serial_log, str):
            try:
                text = Path(serial_log).read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            embedded_records.update(build_record.findall(text))
    embedded_build_id, embedded_source_commit = (
        next(iter(embedded_records)) if len(embedded_records) == 1 else (None, None)
    )

    raw_expected = (expected_source_commit or "").strip().lower()
    authorized_source_commit = (
        raw_expected if re.fullmatch(r"[0-9a-f]{40}", raw_expected) else None
    )
    commit_conflict = bool(
        candidate_head
        and report.get("candidate_sha")
        and str(report.get("candidate_sha")).lower() != candidate_head.lower()
    )
    build_commit_suffix = (
        embedded_build_id.rsplit("-", 1)[-1] if embedded_build_id else None
    )
    full_commit_match = bool(
        not commit_conflict
        and embedded_source_commit
        and authorized_source_commit
        and re.fullmatch(r"[0-9a-f]{40}", authorized_source_commit.lower())
        and embedded_source_commit == authorized_source_commit.lower()
    )
    matches_authorized_commit = bool(
        full_commit_match
        and build_commit_suffix
        and len(build_commit_suffix) >= 7
        and authorized_source_commit
        and authorized_source_commit.lower().startswith(build_commit_suffix.lower())
    )
    matches_plan_live_iso_sha256 = bool(
        plan_live_iso_sha256
        and installer_mini_iso_sha256
        and installer_mini_iso_sha256 == plan_live_iso_sha256
    )
    verified = bool(
        matches_plan_live_iso_sha256
        and matches_authorized_commit
        and report.get("installer_mini_iso_source_commit") == authorized_source_commit
        and bool(report.get("windows_install_log_sha256"))
        and (
            distro_iso_sha256 is None
            or installer_mini_iso_sha256.lower() != distro_iso_sha256.lower()
        )
    )
    return {
        "distro_iso_sha256": distro_iso_sha256,
        "plan_live_iso_sha256": plan_live_iso_sha256,
        "installer_mini_iso_sha256": installer_mini_iso_sha256,
        "matches_plan_live_iso_sha256": matches_plan_live_iso_sha256,
        "authorized_source_commit": authorized_source_commit,
        "embedded_source_commit": embedded_source_commit,
        "full_commit_match": full_commit_match,
        "candidate_head": candidate_head,
        "base_sha": base_sha,
        "embedded_build_id": embedded_build_id,
        "build_commit_suffix": build_commit_suffix,
        "matches_authorized_commit": matches_authorized_commit,
        "commit_conflict": commit_conflict or len(embedded_records) > 1,
        "verified": verified,
    }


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
    parser.add_argument("--expected-source-commit", help="Optional 40-hex published release source commit for provenance verification.")
    parser.add_argument("--expected-mini-iso-sha256", help="Optional 64-hex published mini-ISO SHA-256 for independent provenance verification.")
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
    parser.add_argument("--secure-boot-observation",
                        help="Secure Boot observation JSON, already retrieved by the caller over a "
                             "host-controlled channel, to bind by digest to this run's candidate, "
                             "media, firmware and transaction. The runner does not fetch it from the VM.")
    parser.add_argument("--interactive-linux", action="store_true")
    parser.add_argument("--coordinate-windows-collector", action="store_true",
                        help="Request return collectors only during their intended Windows phases.")
    parser.add_argument("--installation-plan",
                        help="Optional host installation-plan.json for the transaction binding.")
    parser.add_argument("--installation-state",
                        help="Optional durable installation-state.json for the same binding.")
    parser.add_argument("--acknowledgement",
                        help="Optional structured unattended acknowledgement document.")
    parser.add_argument("--linux-user", default="gaslux")
    parser.add_argument("--linux-password", default="")
    parser.add_argument(
        "--decompressed-backing-sha256",
        help="SHA-256 of the decompressed backing image; required to authenticate "
             "the pre-Linux checkpoint source. Missing means source_authenticated=false.",
    )
    parser.add_argument("--product-exe",
                        help="Compiled product executable bound to the candidate SHA.")
    parser.add_argument("--product-manifest",
                        help="Product build manifest written by the build job.")
    parser.add_argument("--product-sha256",
                        help="Expected SHA-256 of the compiled product executable.")
    parser.add_argument("--run-product", action="store_true",
                        help="Run the bound compiled product unattended in the Windows guest "
                             "and require its plan, ledger and acknowledged checkpoint.")
    parser.add_argument("--ssh-run-keys", action="store_true",
                        help="Prepare per-run SSH host/client keys and a pinned known_hosts.")
    parser.add_argument("--persist-overlay", action="store_true")
    parser.add_argument("--force-tcg", action="store_true")
    parser.add_argument("--save-targeted-checkpoint", action="store_true",
                        help="Save a private pre-Linux cut after Windows and transaction verification.")
    parser.add_argument("--resume-targeted", help="Token from a verified cut in the same private workspace.")
    parser.add_argument("--checkpoint-transaction-id", help="Expected transaction ID for TARGETED resume.")
    parser.add_argument("--target-phase", choices=[p.name for p in LIFECYCLE_PHASES[1:]],
                        help="Run the real downstream dependency chain through this phase.")
    parser.add_argument("--baseline-only", action="store_true",
                        help="Run only base_windows_boot and product execution; never certifies full_lifecycle_verified.")
    parser.add_argument("--dry-run", action="store_true")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    try:
        args = parse_args(argv)
        receipt = run_lifecycle(args)
        if args.baseline_only:
            required = "baseline_verified"
        elif args.resume_targeted:
            required = "targeted_verified"
        else:
            required = "full_lifecycle_verified"
        if not args.dry_run and receipt.get(required) is not True:
            print(
                "GASLUX_LIFECYCLE_ERROR: real lifecycle is incomplete or unverified",
                file=sys.stderr,
            )
            return 3
        return 0
    except HarnessError as exc:
        print(f"GASLUX_LIFECYCLE_ERROR: {exc}", file=sys.stderr)
        return 2
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        # Host errors can include command arguments or path details. Report the
        # type here and retain the current phase in the progress stream.
        print(f"GASLUX_LIFECYCLE_ERROR: {type(exc).__name__}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
