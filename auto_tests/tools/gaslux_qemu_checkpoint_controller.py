#!/usr/bin/env python3
"""Host-only QEMU controller and pre-Linux checkpoint cut for Gaslux VM work.

This module owns four fail-closed boundaries that the lifecycle runner cannot
prove on its own:

1. Guest-transport proof. QMP keeps the SO_PEERCRED check of the launched QEMU
   process and adds the process start time (or a pidfd) so a recycled PID
   cannot answer. VNC is allowed only on a Unix socket inside the private
   workspace or on 127.0.0.1 with a listening socket proven to belong to the
   QEMU process. SSH uses a QEMU hostfwd on 127.0.0.1 with a host-chosen port,
   a per-run host key, and a pinned fingerprint. Password and
   trust-on-first-use are rejected.

   The guest is stopped by a clean, guest-initiated shutdown only: the probe
   types the poweroff on the guest console, and ACPI is the fallback. A read
   timeout on QMP is a typed qmp_read_timeout error, never a raw TimeoutError.

2. Media gate. The guest may receive the live ISO and the live EFI disk only
   after the pre-Linux checkpoint passes. Before that the QEMU command must not
   reference them. The ACK is coordination; this gate is the penhor.

3. Offline checkpoint of the stopped guest: overlay, its whole backing chain
   and OVMF_VARS are copied into a private checkpoint directory with dev/ino,
   size, SHA-256, QCOW2 header facts and virtual size. A canonical manifest
   fixes one checkpoint_id. Any missing or divergent field fails closed.

4. Child overlay for the Linux guest. The installed Linux starts from a child
   of the checkpoint copy, so a guest write can never reach the cut layer.

The VNC image is untrusted input: this module reads only timing and sends
pointer/key events. It never parses pixel data into a decision.

No new dependency is used: only the Python standard library plus the existing
qemu-img, ssh-keygen and virt-customize tools already required by the runner.
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import socket
import stat
import struct
import subprocess
import sys
import time
from typing import Any, Iterator

TOOLS_DIR = Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

from gaslux_vm_boot_harness import HarnessError  # noqa: E402

CONTROLLER_SCHEMA = "gaslux-qemu-guest-transport-v1"
PRE_LINUX_CHECKPOINT_SCHEMA = "gaslux-vm-pre-linux-checkpoint-v1"
CHECKPOINT_MANIFEST_NAME = "manifest.json"
CHECKPOINT_LAYER_PREFIX = "layer-"
CHECKPOINT_OVMF_VARS_NAME = "OVMF_VARS.fd"
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
SSH_FINGERPRINT_RE = re.compile(r"^SHA256:[A-Za-z0-9+/]{43}$")
LOOPBACK_HOST = "127.0.0.1"
QEMU_SUN_PATH_LIMIT = 108
VNC_PORTS = range(5900, 6000)
SSH_FORBIDDEN_OPTION_RE = re.compile(
    r"^(?:StrictHostKeyChecking=(?:no|accept-new|off)"
    r"|UserKnownHostsFile=/dev/null"
    r"|PreferredAuthentications=(?:password|keyboard-interactive)"
    r"|PubkeyAuthentication=no"
    r"|PasswordAuthentication=yes"
    r"|HostbasedAuthentication=yes"
    r"|UpdateHostKeys=yes)$"
)


class CheckpointError(HarnessError):
    """Fail-closed controller failure carrying a stable reason code."""

    def __init__(self, reason: str, detail: str = "") -> None:
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason


def _require(condition: bool, reason: str, detail: str = "") -> None:
    if not condition:
        raise CheckpointError(reason, detail)


# --------------------------------------------------------------------------
# Owned files, private workspaces and hashing
# --------------------------------------------------------------------------
def _owned_private_dir(path: Path, *, create: bool, empty: bool = False) -> os.stat_result:
    if not path.is_absolute():
        raise CheckpointError("checkpoint_relative_path", str(path))
    if path.is_symlink():
        raise CheckpointError("checkpoint_symlink", str(path))
    if create and not path.exists():
        os.mkdir(path, 0o700)
    if not path.is_dir():
        raise CheckpointError("checkpoint_dir_missing", str(path))
    if path.resolve(strict=True) != path:
        raise CheckpointError("checkpoint_dir_unresolved", str(path))
    info = path.stat()
    if os.name == "posix" and (info.st_uid != os.getuid()
                               or stat.S_IMODE(info.st_mode) != 0o700):
        raise CheckpointError("checkpoint_dir_unowned", str(path))
    if empty:
        leftovers = sorted(entry.name for entry in path.iterdir())
        if leftovers:
            raise CheckpointError("checkpoint_dir_not_empty", ",".join(leftovers))
    return info


def _owned_regular(path: Path) -> os.stat_result:
    """Return stat for one owned, single-link regular file; never follow links."""
    if not path.is_absolute():
        raise CheckpointError("checkpoint_relative_path", str(path))
    if path.is_symlink():
        raise CheckpointError("checkpoint_symlink", str(path))
    try:
        info = path.lstat()
    except FileNotFoundError as exc:
        raise CheckpointError("checkpoint_file_missing", str(path)) from exc
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise CheckpointError("checkpoint_file_unowned", str(path))
    if os.name == "posix" and info.st_uid != os.getuid():
        raise CheckpointError("checkpoint_file_unowned", str(path))
    return info


def sha256_file(path: Path) -> str:
    _owned_regular(path)
    digest = hashlib.sha256()
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        before = os.fstat(fd)
        with os.fdopen(fd, "rb", closefd=False) as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
        after = os.fstat(fd)
    finally:
        os.close(fd)
    if (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
            after.st_size, after.st_mtime_ns, after.st_ctime_ns):
        raise CheckpointError("checkpoint_file_changed_while_hashing", str(path))
    return digest.hexdigest()


class CheckpointPreparationHashes:
    """Reuse SHA-256 reads within one pre-launch pass on owned files.

    A changed file always fails the pass. Callers discard this object before
    running the guest and perform independent verification after shutdown.
    """

    def __init__(self) -> None:
        self._files: dict[Path, tuple[tuple[int, ...], str]] = {}

    @staticmethod
    def _identity(path: Path) -> tuple[int, ...]:
        info = _owned_regular(path)
        return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns

    def digest(self, path: Path) -> str:
        # Windows ctime denotes creation time. Only reuse reads where Linux
        # supplies inode change time, including on explicit mtime restoration.
        if not sys.platform.startswith("linux"):
            return sha256_file(path)
        identity = self._identity(path)
        previous = self._files.get(path)
        if previous is not None:
            _require(previous[0] == identity, "checkpoint_changed_during_preparation", str(path))
            return previous[1]
        digest = sha256_file(path)
        _require(identity == self._identity(path), "checkpoint_changed_during_preparation", str(path))
        self._files[path] = (identity, digest)
        return digest


def _copy_owned(source: Path, target: Path, expected_sha256: str | None = None) -> str:
    """Copy one owned file into the checkpoint directory and hash the copy."""
    _owned_regular(source)
    digest = hashlib.sha256()
    src_fd = os.open(source, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        dst_fd = os.open(
            target, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600
        )
    except FileExistsError as exc:
        os.close(src_fd)
        raise CheckpointError("checkpoint_target_exists", str(target)) from exc
    try:
        with os.fdopen(src_fd, "rb", closefd=False) as reader:
            while True:
                chunk = reader.read(1024 * 1024)
                if not chunk:
                    break
                digest.update(chunk)
                written = 0
                while written < len(chunk):
                    written += os.write(dst_fd, chunk[written:])
        os.fsync(dst_fd)
    finally:
        os.close(src_fd)
        os.close(dst_fd)
    actual = digest.hexdigest()
    if expected_sha256 is not None and actual != expected_sha256:
        raise CheckpointError("checkpoint_copy_diverged", f"{source} -> {target}")
    if sha256_file(target) != actual:
        raise CheckpointError("checkpoint_copy_changed", str(target))
    return actual


# --------------------------------------------------------------------------
# QCOW2 header facts (no referenced path is ever opened)
# --------------------------------------------------------------------------
def read_qcow2_header(path: Path) -> dict[str, Any]:
    _owned_regular(path)
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        info = os.fstat(fd)
        with os.fdopen(fd, "rb", closefd=False) as stream:
            header = stream.read(104)
            if len(header) < 72 or header[:4] != b"QFI\xfb":
                raise CheckpointError("qcow2_header_invalid", str(path))
            version = struct.unpack_from(">I", header, 4)[0]
            backing_offset = struct.unpack_from(">Q", header, 8)[0]
            backing_size = struct.unpack_from(">I", header, 16)[0]
            cluster_bits = struct.unpack_from(">I", header, 20)[0]
            virtual_size = struct.unpack_from(">Q", header, 24)[0]
            crypt_method = struct.unpack_from(">I", header, 32)[0]
            if (version not in (2, 3) or not 9 <= cluster_bits <= 21
                    or not virtual_size or crypt_method):
                raise CheckpointError("qcow2_header_unsupported", str(path))
            cluster_size = 1 << cluster_bits
            if info.st_size < cluster_size:
                raise CheckpointError("qcow2_header_truncated", str(path))
            if backing_offset:
                if not 0 < backing_size <= 1023 or backing_offset + backing_size > cluster_size:
                    raise CheckpointError("qcow2_backing_reference_invalid", str(path))
                stream.seek(backing_offset)
                raw = stream.read(backing_size)
                if len(raw) != backing_size:
                    raise CheckpointError("qcow2_header_truncated", str(path))
                try:
                    backing_path: str | None = os.fsdecode(raw)
                except UnicodeDecodeError as exc:
                    raise CheckpointError("qcow2_backing_path_invalid", str(path)) from exc
            else:
                backing_path = None
            return {
                "header_version": version,
                "virtual_size": virtual_size,
                "backing_path": backing_path,
                "file_size": info.st_size,
            }
    finally:
        os.close(fd)


# --------------------------------------------------------------------------
# QEMU process identity: peer credentials plus start time / pidfd
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class ProcessIdentity:
    """Stable identity of one QEMU process across PID reuse."""

    pid: int
    uid: int
    start_time_ticks: int

    def receipt(self) -> dict[str, Any]:
        return {
            "schema": CONTROLLER_SCHEMA,
            "pid": self.pid,
            "uid": self.uid,
            "start_time_ticks": self.start_time_ticks,
        }


def proc_start_time_ticks(pid: int) -> int:
    if not isinstance(pid, int) or pid <= 0:
        raise CheckpointError("process_pid_invalid", repr(pid))
    try:
        raw = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="strict")
    except OSError as exc:
        raise CheckpointError("process_unavailable", str(pid)) from exc
    close = raw.rfind(")")
    if close == -1:
        raise CheckpointError("process_stat_invalid", str(pid))
    fields = raw[close + 2:].split()
    if len(fields) < 20:
        raise CheckpointError("process_stat_invalid", str(pid))
    try:
        return int(fields[19])
    except ValueError as exc:
        raise CheckpointError("process_stat_invalid", str(pid)) from exc


def read_process_identity(pid: int) -> ProcessIdentity:
    """Read the PID start time so a recycled PID cannot impersonate QEMU."""
    start = proc_start_time_ticks(pid)
    try:
        info = os.stat(f"/proc/{pid}")
    except OSError as exc:
        raise CheckpointError("process_unavailable", str(pid)) from exc
    return ProcessIdentity(pid=pid, uid=info.st_uid, start_time_ticks=start)


def open_process_pidfd(pid: int) -> int | None:
    """Pin the process where the kernel supports pidfd; None means unsupported."""
    opener = getattr(os, "pidfd_open", None)
    if opener is None or os.name != "posix":
        return None
    try:
        return opener(pid, 0)
    except OSError:
        return None


def assert_process_identity(identity: ProcessIdentity) -> None:
    _require(isinstance(identity, ProcessIdentity), "process_identity_missing")
    _require(identity.pid > 0 and identity.start_time_ticks > 0,
             "process_identity_incomplete", repr(identity))
    if os.name == "posix":
        _require(identity.uid == os.getuid(), "process_identity_uid_mismatch", str(identity.uid))
    _require(proc_start_time_ticks(identity.pid) == identity.start_time_ticks,
             "process_pid_reused", str(identity.pid))


def assert_process_identity_retired(identity: ProcessIdentity) -> bool:
    """Accept a proven QEMU identity whose process exited cleanly.

    The guest shuts down before the cut, so the QEMU process is normally gone
    at capture time. A missing /proc entry is accepted; a live PID must still
    match the recorded start time (no PID reuse). Returns True when the process
    is still live, False when it exited.
    """
    _require(isinstance(identity, ProcessIdentity), "process_identity_missing")
    _require(identity.pid > 0 and identity.start_time_ticks > 0,
             "process_identity_incomplete", repr(identity))
    if os.name == "posix":
        _require(identity.uid == os.getuid(), "process_identity_uid_mismatch",
                 str(identity.uid))
    try:
        current = proc_start_time_ticks(identity.pid)
    except CheckpointError as exc:
        if exc.reason == "process_unavailable":
            return False
        raise
    _require(current == identity.start_time_ticks, "process_pid_reused",
             str(identity.pid))
    return True


def assert_peer_credentials(sock: socket.socket, identity: ProcessIdentity) -> dict[str, int]:
    """SO_PEERCRED plus start time: the socket peer is this QEMU instance."""
    assert_process_identity(identity)
    if not hasattr(socket, "SO_PEERCRED"):
        raise CheckpointError("peer_credentials_unavailable")
    try:
        raw = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        peer_pid, peer_uid, _ = struct.unpack("3i", raw)
    except (OSError, struct.error) as exc:
        raise CheckpointError("peer_credentials_unavailable") from exc
    _require(peer_pid == identity.pid, "peer_pid_mismatch", f"{peer_pid}!={identity.pid}")
    _require(peer_uid == identity.uid, "peer_uid_mismatch", f"{peer_uid}!={identity.uid}")
    assert_process_identity(identity)
    return {"peer_pid": peer_pid, "peer_uid": peer_uid}


# --------------------------------------------------------------------------
# Endpoint ownership proof through /proc
# --------------------------------------------------------------------------
def _socket_inodes_for_pid(pid: int) -> set[int]:
    inodes: set[int] = set()
    fd_dir = Path(f"/proc/{pid}/fd")
    try:
        entries = list(fd_dir.iterdir())
    except OSError as exc:
        raise CheckpointError("process_fd_unavailable", str(pid)) from exc
    for entry in entries:
        try:
            target = os.readlink(entry)
        except OSError:
            continue
        match = re.fullmatch(r"socket:\[(\d+)\]", target)
        if match:
            inodes.add(int(match.group(1)))
    return inodes


def _listening_inodes(host: str, port: int) -> set[int]:
    try:
        address = socket.inet_aton(host)
    except OSError as exc:
        raise CheckpointError("endpoint_host_invalid", host) from exc
    wanted = f"{address[::-1].hex().upper()}:{port:04X}"
    inodes: set[int] = set()
    try:
        lines = Path("/proc/net/tcp").read_text(encoding="utf-8", errors="replace").splitlines()[1:]
    except OSError as exc:
        raise CheckpointError("proc_net_tcp_unavailable") from exc
    for line in lines:
        fields = line.split()
        if len(fields) < 10:
            continue
        if fields[1].upper() == wanted and fields[3] == "0A":
            try:
                inodes.add(int(fields[9]))
            except ValueError:
                continue
    return inodes


def verify_loopback_listener_owner(host: str, port: int, identity: ProcessIdentity) -> int:
    """Prove the listening socket on loopback belongs to this QEMU process."""
    _require(host == LOOPBACK_HOST, "endpoint_not_loopback", host)
    _require(isinstance(port, int) and 1024 <= port <= 65535, "endpoint_port_invalid", str(port))
    assert_process_identity(identity)
    listening = _listening_inodes(host, port)
    _require(bool(listening), "endpoint_not_listening", f"{host}:{port}")
    owned = listening & _socket_inodes_for_pid(identity.pid)
    _require(bool(owned), "endpoint_not_owned_by_qemu", f"{host}:{port}")
    return sorted(owned)[0]


# --------------------------------------------------------------------------
# QMP
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class QmpEndpoint:
    socket_path: Path
    workspace: Path

    def qemu_args(self) -> list[str]:
        self.validate()
        return ["-qmp", f"unix:{self.socket_path},server,nowait"]

    def validate(self) -> None:
        if os.name != "posix":
            raise CheckpointError("qmp_requires_posix")
        if not self.socket_path.is_absolute() or self.socket_path.is_symlink():
            raise CheckpointError("qmp_path_invalid", str(self.socket_path))
        _owned_private_dir(self.workspace, create=False)
        if self.socket_path.parent != self.workspace:
            raise CheckpointError("qmp_path_outside_workspace", str(self.socket_path))
        if len(os.fsencode(str(self.socket_path))) >= QEMU_SUN_PATH_LIMIT:
            raise CheckpointError("qmp_path_too_long", str(self.socket_path))


class QmpLineReader:
    """Line reader over a QMP socket that survives a socket read timeout.

    socket.makefile() poisons itself after a read timeout ("cannot read from
    timed out object"), so a waiting reader could never send the ACPI fallback
    or read the later SHUTDOWN event. This reader keeps its own buffer: a
    timeout returns no data and the next read continues with the same buffer.
    """

    def __init__(self, sock: socket.socket) -> None:
        self._sock = sock
        self._buffer = bytearray()

    def readline(self) -> bytes:
        while True:
            index = self._buffer.find(b"\n")
            if index >= 0:
                line = bytes(self._buffer[:index + 1])
                del self._buffer[:index + 1]
                return line
            chunk = self._sock.recv(65536)
            if not chunk:
                if self._buffer:
                    line = bytes(self._buffer)
                    self._buffer.clear()
                    return line
                return b""
            self._buffer.extend(chunk)


def _qmp_read_line(sock: socket.socket, reader, *, command: str) -> bytes:
    """Read one QMP line; a socket read timeout is a typed controller error."""
    try:
        line = reader.readline()
    except TimeoutError as exc:
        raise CheckpointError("qmp_read_timeout", command) from exc
    except OSError as exc:
        raise CheckpointError("qmp_read_failed", f"{command}: {exc}") from exc
    if not line:
        raise CheckpointError("qmp_disconnected", command)
    return line


def qmp_send(sock: socket.socket, reader, command: str,
             arguments: dict[str, Any] | None = None, *, timeout: float = 15.0) -> dict[str, Any]:
    payload: dict[str, Any] = {"execute": command}
    if arguments is not None:
        payload["arguments"] = arguments
    sock.settimeout(timeout)
    sock.sendall((json.dumps(payload) + "\n").encode("utf-8"))
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        line = _qmp_read_line(sock, reader, command=command)
        message = json.loads(line)
        if "error" in message:
            raise CheckpointError("qmp_error", f"{command}: {message['error']}")
        if "return" in message:
            return message
    raise CheckpointError("qmp_timeout", command)


@contextmanager
def qmp_connect(endpoint: QmpEndpoint, identity: ProcessIdentity,
                *, timeout: float = 15.0) -> Iterator[tuple[socket.socket, Any]]:
    """Subscribe to QMP with peer credentials and PID-reuse protection."""
    endpoint.validate()
    assert_process_identity(identity)
    deadline = time.monotonic() + timeout
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        sock.settimeout(timeout)
        while True:
            try:
                sock.connect(str(endpoint.socket_path))
                break
            except (FileNotFoundError, ConnectionRefusedError) as exc:
                if time.monotonic() >= deadline:
                    raise CheckpointError("qmp_connect_timeout", str(endpoint.socket_path)) from exc
                time.sleep(0.05)
        assert_peer_credentials(sock, identity)
        reader = QmpLineReader(sock)
        greeting = json.loads(_qmp_read_line(sock, reader, command="greeting"))
        _require("QMP" in greeting, "qmp_greeting_invalid")
        qmp_send(sock, reader, "qmp_capabilities")
        yield sock, reader
    finally:
        sock.close()


def request_clean_shutdown(proc: subprocess.Popen[Any], monitor: tuple[socket.socket, Any],
                           identity: ProcessIdentity, *,
                           timeout_seconds: float = 90.0,
                           clean_shutdown_requested: bool = False,
                           acpi_fallback_after_seconds: float | None = None) -> dict[str, Any]:
    """Require a guest-initiated shutdown and QEMU exit 0.

    The caller asks for the poweroff on the guest console first (SSH or serial
    console) and sets clean_shutdown_requested. ACPI system_powerdown is sent
    only when no clean request was made, or as the alternative after
    acpi_fallback_after_seconds without a patch (a booted guest only). A guest
    that does not stop raises guest_clean_shutdown_unverified: no cut happens.
    """
    sock, reader = monitor
    assert_process_identity(identity)
    acpi_used = False
    if not clean_shutdown_requested:
        qmp_send(sock, reader, "system_powerdown")
        acpi_used = True
    if acpi_fallback_after_seconds is not None and not (
            isinstance(acpi_fallback_after_seconds, (int, float)) and
            acpi_fallback_after_seconds > 0):
        raise CheckpointError("acpi_fallback_invalid", str(acpi_fallback_after_seconds))
    fallback_at = (
        time.monotonic() + float(acpi_fallback_after_seconds)
        if acpi_fallback_after_seconds is not None else None)
    deadline = time.monotonic() + timeout_seconds
    while True:
        now = time.monotonic()
        remaining = deadline - now
        if remaining <= 0:
            raise CheckpointError("guest_clean_shutdown_unverified",
                                  f"no guest-shutdown event in {int(timeout_seconds)}s")
        if fallback_at is not None and not acpi_used and now >= fallback_at:
            qmp_send(sock, reader, "system_powerdown")
            acpi_used = True
            fallback_at = None
            continue
        wait = remaining
        if fallback_at is not None and not acpi_used:
            wait = min(wait, max(0.01, fallback_at - now))
        sock.settimeout(wait)
        try:
            line = _qmp_read_line(sock, reader, command="shutdown_wait")
        except CheckpointError as exc:
            if exc.reason == "qmp_read_timeout":
                if fallback_at is not None and not acpi_used:
                    continue
                raise CheckpointError("guest_clean_shutdown_unverified",
                                      f"no guest-shutdown event in {int(timeout_seconds)}s") from exc
            raise CheckpointError("qmp_disconnected_before_shutdown") from exc
        event = json.loads(line)
        if event.get("event") != "SHUTDOWN":
            continue
        data = event.get("data", {})
        if data.get("guest") is not True or data.get("reason") != "guest-shutdown":
            raise CheckpointError("shutdown_not_guest_initiated", json.dumps(data, sort_keys=True))
        try:
            rc = proc.wait(timeout=max(0.0, deadline - time.monotonic()))
        except subprocess.TimeoutExpired as exc:
            raise CheckpointError("guest_clean_shutdown_unverified", "qemu exit") from exc
        _require(rc == 0, "shutdown_exit_nonzero", str(rc))
        return {**event, "acpi_fallback_used": acpi_used}


# --------------------------------------------------------------------------
# VNC: unix socket in the private workspace or proven loopback
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class VncEndpoint:
    kind: str
    address: str
    port: int | None = None
    workspace: Path | None = None

    def qemu_args(self) -> list[str]:
        if self.kind == "unix":
            return ["-vnc", f"unix:{self.address}"]
        return ["-vnc", f"{self.address}:{(self.port or 0) - 5900}"]

    def receipt(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "address": self.address,
            "port": self.port,
            "loopback_only": self.kind == "unix" or self.address == LOOPBACK_HOST,
        }


def unix_vnc_endpoint(workspace: Path, name: str = "vnc.sock") -> VncEndpoint:
    """VNC on a Unix socket inside the owned private workspace only."""
    _owned_private_dir(workspace, create=False)
    _require("/" not in name and name not in (".", ".."), "vnc_name_invalid", name)
    path = workspace / name
    _require(len(os.fsencode(str(path))) < QEMU_SUN_PATH_LIMIT, "vnc_path_too_long", str(path))
    return VncEndpoint(kind="unix", address=str(path), workspace=workspace)


def loopback_vnc_endpoint(port: int) -> VncEndpoint:
    """VNC on 127.0.0.1 only; 0.0.0.0 and remote hosts are rejected."""
    _require(isinstance(port, int) and port in VNC_PORTS, "vnc_port_invalid", str(port))
    return VncEndpoint(kind="tcp", address=LOOPBACK_HOST, port=port)


def assert_vnc_endpoint_allowed(endpoint: VncEndpoint) -> None:
    _require(isinstance(endpoint, VncEndpoint), "vnc_endpoint_missing")
    if endpoint.kind == "unix":
        _require(bool(endpoint.address.startswith("/")), "vnc_path_invalid", endpoint.address)
        workspace = endpoint.workspace
        _require(workspace is not None, "vnc_workspace_missing")
        _owned_private_dir(workspace, create=False)
        _require(Path(endpoint.address).parent == workspace, "vnc_path_outside_workspace")
    elif endpoint.kind == "tcp":
        _require(endpoint.address == LOOPBACK_HOST, "vnc_not_loopback", endpoint.address)
        _require(endpoint.port in VNC_PORTS, "vnc_port_invalid", str(endpoint.port))
    else:
        raise CheckpointError("vnc_kind_invalid", endpoint.kind)


def verify_vnc_peer(endpoint: VncEndpoint, identity: ProcessIdentity,
                    *, timeout: float = 15.0) -> dict[str, Any]:
    """Prove the VNC socket is the launched QEMU process before any event."""
    assert_vnc_endpoint_allowed(endpoint)
    if endpoint.kind == "tcp":
        inode = verify_loopback_listener_owner(endpoint.address, endpoint.port or 0, identity)
        return {"kind": "tcp", "inode": inode, "verified": True}
    path = Path(endpoint.address)
    try:
        info = path.lstat()
    except FileNotFoundError as exc:
        raise CheckpointError("vnc_socket_missing", str(path)) from exc
    _require(stat.S_ISSOCK(info.st_mode), "vnc_not_a_socket", str(path))
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        sock.settimeout(timeout)
        sock.connect(str(path))
        credentials = assert_peer_credentials(sock, identity)
    finally:
        sock.close()
    return {"kind": "unix", "verified": True, **credentials}


def _recv_exact(sock: socket.socket, count: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < count:
        chunk = sock.recv(count - len(chunks))
        if not chunk:
            raise CheckpointError("vnc_disconnected")
        chunks.extend(chunk)
    return bytes(chunks)


def vnc_handshake(sock: socket.socket, *, timeout: float = 15.0) -> dict[str, Any]:
    """Minimal RFB handshake. Only security type None is accepted."""
    sock.settimeout(timeout)
    version = _recv_exact(sock, 12)
    if version not in (b"RFB 003.003\n", b"RFB 003.007\n", b"RFB 003.008\n"):
        raise CheckpointError("vnc_version_invalid", repr(version))
    sock.sendall(b"RFB 003.008\n")
    if version == b"RFB 003.003\n":
        types = [struct.unpack(">I", _recv_exact(sock, 4))[0]]
    else:
        count = _recv_exact(sock, 1)[0]
        if not count:
            raise CheckpointError("vnc_security_none")
        types = list(_recv_exact(sock, count))
    if 1 not in types:
        raise CheckpointError("vnc_security_none", ",".join(str(item) for item in types))
    if version != b"RFB 003.003\n":
        sock.sendall(b"\x01")
    result = struct.unpack(">I", _recv_exact(sock, 4))[0]
    if result != 0:
        raise CheckpointError("vnc_security_rejected", str(result))
    sock.sendall(b"\x01")
    head = _recv_exact(sock, 24)
    width, height = struct.unpack(">HH", head[:4])
    name_length = struct.unpack(">I", head[20:24])[0]
    if name_length > 4096:
        raise CheckpointError("vnc_server_name_too_long", str(name_length))
    name = _recv_exact(sock, name_length) if name_length else b""
    return {
        "width": width,
        "height": height,
        "server_name_sha256": hashlib.sha256(name).hexdigest(),
        # The framebuffer itself is untrusted input and is never decoded here.
        "framebuffer_trusted": False,
    }


def vnc_request_update(sock: socket.socket, width: int, height: int,
                       *, incremental: bool = True) -> None:
    """Ask for one framebuffer update; a real viewer always does this.

    The update is never decoded here. Asking for it keeps the client in the
    state QEMU expects from a live viewer, so key events are processed.
    """
    _require(0 < width <= 0xFFFF and 0 < height <= 0xFFFF,
             "vnc_framebuffer_size_invalid", f"{width}x{height}")
    sock.sendall(struct.pack(">BBHHHH", 3, 1 if incremental else 0, 0, 0, width, height))


def vnc_send_pointer(sock: socket.socket, x: int, y: int, buttons: int = 0) -> None:
    _require(0 <= x < 65536 and 0 <= y < 65536 and 0 <= buttons <= 0xFF,
             "vnc_pointer_invalid", f"{x},{y},{buttons}")
    sock.sendall(struct.pack(">BBHH", 5, buttons, x, y))


def vnc_send_key(sock: socket.socket, keysym: int, down: bool) -> None:
    _require(isinstance(keysym, int) and 0 <= keysym <= 0xFFFFFFFF, "vnc_keysym_invalid")
    sock.sendall(struct.pack(">BBxxI", 4, 1 if down else 0, keysym))


VNC_KEYSYMS = {
    "\n": 0xFF0D,
    " ": 0x20,
    "-": 0x2D,
    ".": 0x2E,
    "/": 0x2F,
    "_": 0x5F,
}
VNC_CTRL_L = 0xFFE3
VNC_ALT_L = 0xFFE9
VNC_F2 = 0xFFBF


def vnc_keysym(char: str) -> int:
    """Map one printable ASCII character of a console command to a keysym."""
    if char in VNC_KEYSYMS:
        return VNC_KEYSYMS[char]
    if len(char) == 1 and ("a" <= char <= "z" or "0" <= char <= "9"):
        return ord(char)
    raise CheckpointError("vnc_keysym_unsupported", repr(char))


def vnc_type_text(sock: socket.socket, text: str, *, delay: float = 0.05) -> None:
    """Type ASCII text with RFB key events; no pixel data is read."""
    for char in text:
        keysym = vnc_keysym(char)
        vnc_send_key(sock, keysym, True)
        vnc_send_key(sock, keysym, False)
        if delay > 0:
            time.sleep(delay)


def vnc_press_chord(sock: socket.socket, *keysyms: int) -> None:
    for keysym in keysyms:
        vnc_send_key(sock, keysym, True)
    for keysym in reversed(keysyms):
        vnc_send_key(sock, keysym, False)


def vnc_console_client(sock: socket.socket, *, timeout: float = 15.0) -> dict[str, Any]:
    """Complete the RFB handshake and declare a key-event-only client."""
    info = vnc_handshake(sock, timeout=timeout)
    sock.settimeout(timeout)
    sock.sendall(struct.pack(">B3xBBBBHHHBBB3x", 0, 32, 24, 0, 1, 0xFF, 0xFF, 0xFF, 16, 8, 0))
    sock.sendall(struct.pack(">BBH", 2, 0, 0))
    return info


def vnc_boot_default_entry(sock: socket.socket) -> dict[str, Any]:
    """Select the highlighted boot entry; the live ISO menu waits forever."""
    vnc_send_key(sock, VNC_KEYSYMS["\n"], True)
    vnc_send_key(sock, VNC_KEYSYMS["\n"], False)
    return {"menu_enter_sent": True}


def request_console_poweroff(sock: socket.socket, *,
                             settle_seconds: float = 10.0) -> dict[str, Any]:
    """Ask for a clean poweroff on the guest text console over VNC.

    The Mint live session logs in as mint with an empty password and runs sudo
    without a password, so a text console reaches systemctl poweroff without
    any ACPI event. The command is a normal poweroff: never force and never a
    host-side kill.
    """
    _require(settle_seconds >= 0, "vnc_settle_invalid", str(settle_seconds))
    vnc_press_chord(sock, VNC_CTRL_L, VNC_ALT_L, VNC_F2)
    time.sleep(settle_seconds)
    vnc_type_text(sock, "\n", delay=0.11)
    time.sleep(settle_seconds / 2)
    vnc_type_text(sock, "mint\n", delay=0.11)
    time.sleep(settle_seconds)
    vnc_type_text(sock, "\n", delay=0.11)
    time.sleep(settle_seconds / 2)
    vnc_type_text(sock, "sudo systemctl poweroff\n", delay=0.11)
    return {"channel": "vnc-text-console", "virtual_terminal": 2,
            "acpi_used": False}


SERIAL_PASSWORD_PROMPT = "Password:"
SERIAL_LOGIN_PROMPT = "login:"
SERIAL_SHELL_MARKERS = ("$ ", "# ")


def serial_console_poweroff(send, read_text, *, username: str = "mint",
                             command: str = "sudo systemctl poweroff",
                             step_timeout: float = 45.0,
                             poll_seconds: float = 1.0,
                             password_delay_seconds: float = 2.0,
                             attempts: int = 2,
                             clock=time.monotonic, sleep=time.sleep) -> dict[str, Any]:
    """Log in on the serial console that showed the login prompt and power off.

    The caller must already have seen the login prompt. The helper types the
    live user name, waits before it sends the empty password so login has
    flushed its input queue, and types the normal poweroff command only after
    a shell prompt. A failed login is retried only when getty shows a fresh
    login prompt. It never forces and never kills QEMU.
    """
    _require(callable(send) and callable(read_text), "serial_console_io_invalid")
    _require(isinstance(username, str)
             and re.fullmatch(r"[a-z][a-z0-9_-]{0,31}", username) is not None,
             "serial_console_user_invalid", str(username))
    _require(isinstance(command, str) and 1 <= len(command) <= 200
             and "\n" not in command and "\r" not in command,
             "serial_console_command_invalid", str(command))
    _require(isinstance(step_timeout, (int, float)) and step_timeout > 0,
             "serial_console_timeout_invalid", str(step_timeout))
    _require(isinstance(poll_seconds, (int, float)) and poll_seconds > 0,
             "serial_console_poll_invalid", str(poll_seconds))
    _require(isinstance(password_delay_seconds, (int, float))
             and password_delay_seconds >= 0,
             "serial_console_delay_invalid", str(password_delay_seconds))
    _require(isinstance(attempts, int) and 1 <= attempts <= 3,
             "serial_console_attempts_invalid", str(attempts))

    def wait_after(start: int, markers: tuple[str, ...]) -> str | None:
        deadline = clock() + float(step_timeout)
        while True:
            window = read_text()[start:]
            for marker in markers:
                if marker in window:
                    return marker
            if clock() >= deadline:
                return None
            sleep(poll_seconds)

    receipt: dict[str, Any] = {
        "channel": "serial-ttyS0", "login_prompt_seen": False,
        "password_prompt_seen": False, "shell_prompt_seen": False,
        "poweroff_command_sent": False, "acpi_used": False, "attempts": 0,
    }
    if SERIAL_LOGIN_PROMPT not in read_text():
        return receipt
    receipt["login_prompt_seen"] = True

    for attempt in range(1, attempts + 1):
        receipt["attempts"] = attempt
        if attempt > 1:
            text = read_text()
            index = text.rfind("Login incorrect")
            start = index + len("Login incorrect") if index >= 0 else len(text)
            if wait_after(start, (SERIAL_LOGIN_PROMPT,)) is None:
                break
        start = len(read_text())
        send((username + "\r").encode("ascii"))
        seen = wait_after(start, (SERIAL_PASSWORD_PROMPT, *SERIAL_SHELL_MARKERS,
                                  "Login incorrect", SERIAL_LOGIN_PROMPT))
        if seen == SERIAL_PASSWORD_PROMPT:
            receipt["password_prompt_seen"] = True
            if password_delay_seconds > 0:
                sleep(float(password_delay_seconds))
            start = len(read_text())
            send(b"\r")
            seen = wait_after(start, (*SERIAL_SHELL_MARKERS,
                                      "Login incorrect", SERIAL_LOGIN_PROMPT))
        if seen in SERIAL_SHELL_MARKERS:
            receipt["shell_prompt_seen"] = True
            send((command + "\r").encode("ascii"))
            receipt["poweroff_command_sent"] = True
            return receipt
    return receipt


# --------------------------------------------------------------------------
# SSH: QEMU hostfwd on loopback, per-run host key, pinned fingerprint
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class SshEndpoint:
    port: int
    host_key: Path
    known_hosts: Path
    client_key: Path | None = None
    fingerprint: str | None = None

    def qemu_args(self, netdev_id: str = "sshfwd") -> list[str]:
        self.validate()
        return [
            "-netdev",
            f"user,id={netdev_id},restrict=on,hostfwd=tcp:{LOOPBACK_HOST}:{self.port}-:22",
            "-device",
            f"virtio-net-pci,netdev={netdev_id}",
        ]

    def validate(self) -> None:
        _require(isinstance(self.port, int) and 1024 <= self.port <= 65535,
                 "ssh_port_invalid", str(self.port))
        _require(self.host_key.is_absolute() and not self.host_key.is_symlink(),
                 "ssh_host_key_path_invalid", str(self.host_key))
        _owned_regular(self.host_key)
        _require(self.known_hosts.is_absolute() and not self.known_hosts.is_symlink(),
                 "ssh_known_hosts_path_invalid", str(self.known_hosts))
        if self.client_key is not None:
            _owned_regular(self.client_key)
        if self.fingerprint is not None:
            _require(SSH_FINGERPRINT_RE.fullmatch(self.fingerprint) is not None,
                     "ssh_fingerprint_invalid", self.fingerprint)
            assert_pinned_known_hosts(self.known_hosts, fingerprint=self.fingerprint,
                                      port=self.port)

    def receipt(self) -> dict[str, Any]:
        return {
            "host": LOOPBACK_HOST,
            "port": self.port,
            "hostfwd": f"tcp:{LOOPBACK_HOST}:{self.port}-:22",
            "host_key_fingerprint": self.fingerprint,
            "fingerprint_pinned": self.fingerprint is not None,
            "password_authentication_allowed": False,
            "trust_on_first_use_allowed": False,
        }


def allocate_loopback_port() -> int:
    """Let the host pick a free loopback port, then close and require the bind."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind((LOOPBACK_HOST, 0))
        port = sock.getsockname()[1]
    _require(1024 <= port <= 65535, "ssh_port_invalid", str(port))
    return port


def verify_ssh_forward_owner(endpoint: SshEndpoint, identity: ProcessIdentity) -> int:
    """Prove the hostfwd listener on 127.0.0.1 belongs to the QEMU process."""
    endpoint.validate()
    return verify_loopback_listener_owner(LOOPBACK_HOST, endpoint.port, identity)


def generate_run_host_key(directory: Path, *, name: str = "ssh_host_ed25519_key",
                          comment: str = "gaslux-run") -> tuple[Path, Path]:
    """Create a per-run ED25519 host key with no passphrase in a private dir."""
    _owned_private_dir(directory, create=False)
    key = directory / name
    _require(not key.exists(), "ssh_host_key_exists", str(key))
    if shutil.which("ssh-keygen") is None:
        raise CheckpointError("ssh_keygen_missing")
    subprocess.run(
        ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", comment, "-f", str(key)],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    os.chmod(key, 0o600)
    _owned_regular(key)
    return key, key.with_name(name + ".pub")


def host_key_fingerprint(key: Path) -> str:
    """Return the SHA256 fingerprint of a host key or public key."""
    _owned_regular(key)
    if shutil.which("ssh-keygen") is None:
        raise CheckpointError("ssh_keygen_missing")
    result = subprocess.run(
        ["ssh-keygen", "-l", "-E", "sha256", "-f", str(key)],
        capture_output=True, text=True,
    )
    if result.returncode != 0:
        raise CheckpointError("ssh_fingerprint_invalid", result.stderr.strip()[:96])
    fields = result.stdout.split()
    if not fields or len(fields) < 2 or not SSH_FINGERPRINT_RE.fullmatch(fields[1]):
        raise CheckpointError("ssh_fingerprint_invalid", result.stdout.strip())
    return fields[1]


def write_pinned_known_hosts(path: Path, *, port: int, public_key: Path,
                             fingerprint: str) -> None:
    """Pin one host key with StrictHostKeyChecking=yes; no wildcards."""
    _owned_regular(public_key)
    _require(SSH_FINGERPRINT_RE.fullmatch(fingerprint) is not None,
             "ssh_fingerprint_invalid", fingerprint)
    text = public_key.read_text(encoding="utf-8").strip()
    fields = text.split()
    _require(len(fields) >= 2 and fields[1], "ssh_public_key_invalid", str(public_key))
    if path.exists():
        raise CheckpointError("ssh_known_hosts_exists", str(path))
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    try:
        os.write(fd, f"[{LOOPBACK_HOST}]:{port} {fields[0]} {fields[1]}\n".encode("ascii"))
    finally:
        os.close(fd)
    assert_pinned_known_hosts(path, fingerprint=fingerprint, port=port)


def assert_pinned_known_hosts(path: Path, *, fingerprint: str, port: int) -> None:
    """Reject unknown, wildcarded or duplicate host keys in the pinned file."""
    _owned_regular(path)
    lines = [line for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    _require(len(lines) == 1, "ssh_known_hosts_not_pinned", str(len(lines)))
    fields = lines[0].split()
    _require(len(fields) == 3, "ssh_known_hosts_not_pinned", lines[0][:96])
    _require(fields[0] == f"[{LOOPBACK_HOST}]:{port}", "ssh_known_hosts_host_mismatch", fields[0])
    _require("*" not in lines[0] and "?" not in fields[0], "ssh_known_hosts_wildcard")
    pub = path.with_name(path.name + ".pub-check")
    fd = os.open(pub, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    try:
        os.write(fd, f"{fields[1]} {fields[2]}\n".encode("ascii"))
    finally:
        os.close(fd)
    try:
        actual = host_key_fingerprint(pub)
    finally:
        os.unlink(pub)
    _require(actual == fingerprint, "ssh_host_key_unknown", f"{actual}!={fingerprint}")


def validate_ssh_options(argv: list[str]) -> None:
    """Reject trust-on-first-use, unknown-host acceptance and password auth."""
    pending = ""
    for item in argv:
        if pending:
            value, pending = item, ""
        elif item == "-o":
            pending = "-o"
            continue
        elif item.startswith("-o") and len(item) > 2:
            value = item[2:]
        elif item.startswith("-") and "=" in item:
            value = item[1:]
        else:
            value = ""
        if value and SSH_FORBIDDEN_OPTION_RE.match(value.strip()):
            raise CheckpointError("ssh_insecure_option", item)
    _require(not pending, "ssh_option_incomplete")


def ssh_command(endpoint: SshEndpoint, remote_command: str,
                *, user: str = "gaslux") -> list[str]:
    """Hardened key-only SSH client command with a pinned host key."""
    endpoint.validate()
    _require(bool(re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", user)), "ssh_user_invalid", user)
    _require(bool(remote_command) and "\n" not in remote_command, "ssh_command_invalid")
    if endpoint.client_key is None:
        raise CheckpointError("ssh_client_key_missing")
    argv = [
        "ssh", "-p", str(endpoint.port),
        "-i", str(endpoint.client_key),
        "-o", "IdentitiesOnly=yes",
        "-o", "BatchMode=yes",
        "-o", "StrictHostKeyChecking=yes",
        "-o", f"UserKnownHostsFile={endpoint.known_hosts}",
        "-o", "GlobalKnownHostsFile=/dev/null",
        "-o", "PasswordAuthentication=no",
        "-o", "KbdInteractiveAuthentication=no",
        "-o", "HostbasedAuthentication=no",
        "-o", "PreferredAuthentications=publickey",
        "-o", "ConnectTimeout=15",
        f"{user}@{LOOPBACK_HOST}",
        remote_command,
    ]
    validate_ssh_options(argv)
    return argv


def ssh_exec(endpoint: SshEndpoint, remote_command: str, *, user: str = "gaslux",
             timeout: float = 120.0) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ssh_command(endpoint, remote_command, user=user),
        capture_output=True, text=True, timeout=timeout,
    )


def inject_guest_host_key(overlay: Path, public_key: Path, private_key: Path,
                          *, fingerprint: str) -> dict[str, Any]:
    """Install the per-run host key into the overlay before the first boot."""
    _owned_regular(overlay)
    _owned_regular(public_key)
    _owned_regular(private_key)
    _require(SSH_FINGERPRINT_RE.fullmatch(fingerprint) is not None,
             "ssh_fingerprint_invalid", fingerprint)
    _require(fingerprint == host_key_fingerprint(public_key), "ssh_host_key_unknown")
    if shutil.which("virt-customize") is None:
        raise CheckpointError("virt_customize_missing")
    subprocess.run(
        [
            "virt-customize", "--no-network", "--format", "qcow2", "-a", str(overlay),
            "--mkdir", "/etc/ssh",
            "--upload", f"{private_key}:/etc/ssh/ssh_host_ed25519_key",
            "--upload", f"{public_key}:/etc/ssh/ssh_host_ed25519_key.pub",
            "--chmod", "0600:/etc/ssh/ssh_host_ed25519_key",
            "--chmod", "0644:/etc/ssh/ssh_host_ed25519_key.pub",
        ],
        check=True, stdout=subprocess.DEVNULL,
    )
    return {
        "host_key_fingerprint": fingerprint,
        "private_key_sha256": sha256_file(private_key),
        "injected": ["/etc/ssh/ssh_host_ed25519_key", "/etc/ssh/ssh_host_ed25519_key.pub"],
    }


def generate_run_client_key(directory: Path, *,
                            name: str = "ssh_client_ed25519_key") -> tuple[Path, Path]:
    """Create the per-run ED25519 client key; never a stored or shared key."""
    return generate_run_host_key(directory, name=name, comment="gaslux-run-client")


def inject_guest_ssh_access(overlay: Path, host_private_key: Path,
                            host_public_key: Path, client_public_key: Path, *,
                            user: str) -> dict[str, Any]:
    """Install the per-run host key and one authorized client key offline.

    Used only on a disposable overlay before the installed Linux guest boots.
    No password, no shared key and no trust-on-first-use is written.
    """
    _owned_regular(overlay)
    _owned_regular(host_private_key)
    _owned_regular(host_public_key)
    _owned_regular(client_public_key)
    _require(isinstance(user, str)
             and re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", user) is not None,
             "ssh_user_invalid", str(user))
    _require(host_key_fingerprint(host_public_key) == host_key_fingerprint(host_private_key),
             "ssh_host_key_pair_mismatch")
    if shutil.which("virt-customize") is None:
        raise CheckpointError("virt_customize_missing")
    home = f"/home/{user}/.ssh"
    subprocess.run(
        [
            "virt-customize", "--no-network", "--format", "qcow2", "-a", str(overlay),
            "--mkdir", "/etc/ssh",
            "--upload", f"{host_private_key}:/etc/ssh/ssh_host_ed25519_key",
            "--upload", f"{host_public_key}:/etc/ssh/ssh_host_ed25519_key.pub",
            "--chmod", "0600:/etc/ssh/ssh_host_ed25519_key",
            "--chmod", "0644:/etc/ssh/ssh_host_ed25519_key.pub",
            "--mkdir", home,
            "--upload", f"{client_public_key}:{home}/authorized_keys",
            "--chmod", f"0700:{home}",
            "--chmod", f"0600:{home}/authorized_keys",
            "--run-command", f"chown -R {user} {home}",
        ],
        check=True, stdout=subprocess.DEVNULL,
    )
    return {
        "user": user,
        "host_key_fingerprint": host_key_fingerprint(host_public_key),
        "client_public_key_sha256": sha256_file(client_public_key),
        "authorized_keys_path": f"{home}/authorized_keys",
        "password_authentication_allowed": False,
    }


def prove_ssh_guest_authenticated(endpoint: SshEndpoint, *, user: str,
                                  expected_token: str, run_id: str,
                                  timeout: float = 120.0) -> dict[str, Any]:
    """Authenticate to the guest over SSH with the pinned per-run key.

    The host key fingerprint is pinned in known_hosts, so ssh refuses any other
    host key. Key-only authentication is enforced by ssh_command. The guest
    must return the per-run token, the run id and the expected user name in one
    line; otherwise this fails closed as ssh_guest_authentication_failed.
    """
    endpoint.validate()
    if endpoint.client_key is None or endpoint.fingerprint is None:
        raise CheckpointError("ssh_guest_auth_unprepared")
    _require(isinstance(user, str) and re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", user),
             "ssh_user_invalid", str(user))
    _require(isinstance(expected_token, str)
             and re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", expected_token) is not None,
             "ssh_guest_token_invalid", str(expected_token))
    _require(isinstance(run_id, str) and bool(run_id)
             and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", run_id),
             "ssh_guest_run_invalid", str(run_id))
    command = (
        "printf 'GASLUX_SSH_AUTH=%s:%s:%s\\n' "
        f"'{expected_token}' '{run_id}' \"$(id -un)\""
    )
    result = ssh_exec(endpoint, command, user=user, timeout=timeout)
    expected_line = f"GASLUX_SSH_AUTH={expected_token}:{run_id}:{user}"
    lines = [line.strip() for line in result.stdout.splitlines()]
    if result.returncode != 0 or expected_line not in lines:
        raise CheckpointError(
            "ssh_guest_authentication_failed",
            f"rc={result.returncode} stderr={result.stderr.strip()[:120]}",
        )
    return {
        "authenticated": True,
        "method": "ssh-key-pinned",
        "user": user,
        "run_id": run_id,
        "token": expected_token,
        "host_key_fingerprint": endpoint.fingerprint,
        "fingerprint_pinned": True,
        "password_authentication_used": False,
        "trust_on_first_use_used": False,
    }


# --------------------------------------------------------------------------
# Guest media gate
# --------------------------------------------------------------------------
def assert_guest_media_gated(argv: list[str], media_paths: list[Path],
                             checkpoint_verified: bool) -> None:
    """ISO and live EFI disk may appear only after a verified checkpoint."""
    names = [str(path) for path in media_paths if path is not None]
    if not names:
        return
    referenced = [name for name in names if any(name in item for item in argv)]
    if referenced and not checkpoint_verified:
        raise CheckpointError("guest_media_before_checkpoint", ",".join(referenced))


# --------------------------------------------------------------------------
# Pre-Linux checkpoint
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class CheckpointLayer:
    index: int
    role: str
    source_path: str
    copy_name: str
    dev: int
    ino: int
    size: int
    sha256: str
    header_version: int
    virtual_size: int
    backing_path: str | None

    def receipt(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "role": self.role,
            "source_path": self.source_path,
            "copy_name": self.copy_name,
            "dev": self.dev,
            "ino": self.ino,
            "size": self.size,
            "sha256": self.sha256,
            "header_version": self.header_version,
            "virtual_size": self.virtual_size,
            "backing_path": self.backing_path,
        }


MANIFEST_KEYS = frozenset({
    "schema", "run_id", "candidate_head", "platform", "distro", "iso_sha256",
    "transaction_id", "layers", "ovmf", "transport", "process", "source",
})
LAYER_KEYS = frozenset({
    "index", "role", "source_path", "copy_name", "dev", "ino", "size", "sha256",
    "header_version", "virtual_size", "backing_path",
})


@dataclass(frozen=True)
class PreLinuxCheckpoint:
    """Canonical manifest of the cut guest state plus its copy identity."""

    run_id: str
    candidate_head: str
    platform: str
    distro: str
    iso_sha256: str
    layers: tuple[CheckpointLayer, ...]
    ovmf: dict[str, Any]
    transport: dict[str, Any]
    process: dict[str, Any]
    source: dict[str, Any]
    directory: Path
    checkpoint_id: str
    transaction_id: str | None = None

    def manifest(self) -> dict[str, Any]:
        return {
            "schema": PRE_LINUX_CHECKPOINT_SCHEMA,
            "run_id": self.run_id,
            "candidate_head": self.candidate_head,
            "platform": self.platform,
            "distro": self.distro,
            "iso_sha256": self.iso_sha256,
            "transaction_id": self.transaction_id,
            "layers": [layer.receipt() for layer in self.layers],
            "ovmf": self.ovmf,
            "transport": self.transport,
            "process": self.process,
            "source": self.source,
        }

    def canonical_bytes(self) -> bytes:
        return json.dumps(self.manifest(), sort_keys=True, separators=(",", ":")).encode("utf-8")

    def computed_id(self) -> str:
        return hashlib.sha256(self.canonical_bytes()).hexdigest()

    def receipt(self) -> dict[str, Any]:
        return {
            **self.manifest(),
            "checkpoint_id": self.checkpoint_id,
            "checkpoint_directory": str(self.directory),
            "checkpoint_verified": True,
        }


def _walk_chain(overlay: Path) -> list[tuple[Path, dict[str, Any], os.stat_result]]:
    """Walk overlay -> backing -> ... without opening any referenced path."""
    layers: list[tuple[Path, dict[str, Any], os.stat_result]] = []
    seen: set[Path] = set()
    current = overlay
    while True:
        info = _owned_regular(current)
        facts = read_qcow2_header(current)
        if current in seen:
            raise CheckpointError("checkpoint_chain_cycle", str(current))
        seen.add(current)
        layers.append((current, facts, info))
        if len(layers) > 16:
            raise CheckpointError("checkpoint_chain_too_long", str(overlay))
        if facts["backing_path"] is None:
            return layers
        backing = Path(facts["backing_path"])
        if not backing.is_absolute():
            raise CheckpointError("checkpoint_chain_relative", str(backing))
        current = backing


def capture_pre_linux_checkpoint(
    *,
    overlay: Path,
    checkpoint_dir: Path,
    run_id: str,
    candidate_head: str,
    platform: str,
    distro: str,
    iso_sha256: str,
    ovmf_vars: Path | None,
    ovmf_code: Path | None,
    process: ProcessIdentity,
    transport: dict[str, Any],
    source_sha256: str | None = None,
    allow_exited_process: bool = False,
    transaction_id: str | None = None,
) -> PreLinuxCheckpoint:
    """Copy the stopped guest chain and OVMF vars into a private directory.

    With allow_exited_process the caller states that the recorded QEMU process
    already exited after the verified clean shutdown; a missing PID is accepted
    and a live PID must still match the recorded start time. The manifest
    records whether the process was alive at capture.
    """
    _require(bool(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", run_id or "")),
             "checkpoint_run_invalid", run_id)
    # A workflow_dispatch run has no candidate head: the trusted harness commit
    # is the base, and the manifest records the empty head like the final gate.
    _require((candidate_head or "") == ""
             or SHA40_RE.fullmatch(candidate_head or "") is not None,
             "checkpoint_candidate_invalid", candidate_head or "")
    _require(SHA256_RE.fullmatch(iso_sha256 or "") is not None,
             "checkpoint_iso_invalid", iso_sha256 or "")
    _require(bool(distro), "checkpoint_distro_invalid")
    _require(bool(platform), "checkpoint_platform_invalid")
    _require(isinstance(allow_exited_process, bool), "checkpoint_process_flag_invalid")
    _require(transaction_id is None
             or (isinstance(transaction_id, str)
                 and TRANSACTION_ID_RE.fullmatch(transaction_id) is not None),
             "checkpoint_transaction_invalid", repr(transaction_id))
    if allow_exited_process:
        process_alive = assert_process_identity_retired(process)
    else:
        assert_process_identity(process)
        process_alive = True
    _require(isinstance(transport, dict) and "qmp" in transport,
             "checkpoint_transport_incomplete")
    _require(transport["qmp"].get("peer_pid") == process.pid,
             "checkpoint_qmp_peer_mismatch")
    _owned_private_dir(checkpoint_dir, create=True, empty=True)

    layers: list[CheckpointLayer] = []
    for index, (path, facts, info) in enumerate(_walk_chain(overlay)):
        role = "overlay" if index == 0 else f"backing-{index}"
        copy_name = f"{CHECKPOINT_LAYER_PREFIX}{index}.qcow2"
        digest = sha256_file(path)
        if _copy_owned(path, checkpoint_dir / copy_name, expected_sha256=digest) != digest:
            raise CheckpointError("checkpoint_copy_diverged", copy_name)
        layers.append(CheckpointLayer(
            index=index,
            role=role,
            source_path=str(path),
            copy_name=copy_name,
            dev=info.st_dev,
            ino=info.st_ino,
            size=info.st_size,
            sha256=digest,
            header_version=facts["header_version"],
            virtual_size=facts["virtual_size"],
            backing_path=facts["backing_path"],
        ))
    sizes = {layer.virtual_size for layer in layers}
    _require(len(sizes) == 1, "checkpoint_chain_size_mismatch", str(sorted(sizes)))

    ovmf: dict[str, Any] = {"vars": None, "code_sha256": None}
    if ovmf_code is not None:
        # OVMF code is a read-only system firmware image (root-owned on the
        # runner); hash it without the owned-file gate that applies to guest
        # chain layers, but still refuse symlinks and non-regular files.
        if not ovmf_code.is_absolute():
            raise CheckpointError("checkpoint_relative_path", str(ovmf_code))
        info = ovmf_code.lstat()
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            raise CheckpointError("checkpoint_file_unowned", str(ovmf_code))
        digest = hashlib.sha256()
        fd = os.open(ovmf_code, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        try:
            with os.fdopen(fd, "rb", closefd=False) as stream:
                for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                    digest.update(chunk)
        finally:
            os.close(fd)
        ovmf["code_sha256"] = digest.hexdigest()
    if ovmf_vars is not None:
        vars_info = _owned_regular(ovmf_vars)
        vars_digest = sha256_file(ovmf_vars)
        _copy_owned(ovmf_vars, checkpoint_dir / CHECKPOINT_OVMF_VARS_NAME,
                    expected_sha256=vars_digest)
        ovmf["vars"] = {
            "copy_name": CHECKPOINT_OVMF_VARS_NAME,
            "source_path": str(ovmf_vars),
            "dev": vars_info.st_dev,
            "ino": vars_info.st_ino,
            "size": vars_info.st_size,
            "sha256": vars_digest,
        }

    source = {
        "authenticated": False,
        "sha256": None,
        "reason": "decompressed_backing_sha256_missing",
    }
    if source_sha256 is not None:
        _require(SHA256_RE.fullmatch(source_sha256) is not None,
                 "checkpoint_source_hash_invalid", source_sha256)
        source = {"authenticated": True, "sha256": source_sha256, "reason": None}

    process_receipt = process.receipt()
    process_receipt["exited_at_capture"] = not process_alive
    checkpoint = PreLinuxCheckpoint(
        run_id=run_id,
        candidate_head=candidate_head.lower(),
        platform=platform,
        distro=distro,
        iso_sha256=iso_sha256,
        layers=tuple(layers),
        ovmf=ovmf,
        transport=transport,
        process=process_receipt,
        source=source,
        directory=checkpoint_dir,
        checkpoint_id="",
        transaction_id=transaction_id,
    )
    checkpoint_id = checkpoint.computed_id()
    checkpoint = PreLinuxCheckpoint(**{**checkpoint.__dict__, "checkpoint_id": checkpoint_id})
    _write_manifest(checkpoint)
    return checkpoint


def _write_manifest(checkpoint: PreLinuxCheckpoint) -> None:
    payload = {**checkpoint.manifest(), "checkpoint_id": checkpoint.checkpoint_id}
    target = checkpoint.directory / CHECKPOINT_MANIFEST_NAME
    fd = os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    try:
        os.write(fd, (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8"))
    finally:
        os.close(fd)


def load_verified_checkpoint(directory: Path) -> PreLinuxCheckpoint:
    """Read the manifest strictly and rebuild the checkpoint without trust."""
    _owned_private_dir(directory, create=False)
    manifest_path = directory / CHECKPOINT_MANIFEST_NAME
    _owned_regular(manifest_path)
    try:
        raw = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise CheckpointError("checkpoint_manifest_invalid", str(exc)) from exc
    if not isinstance(raw, dict):
        raise CheckpointError("checkpoint_manifest_invalid", "not an object")
    stored_id = raw.pop("checkpoint_id", None)
    if set(raw) != MANIFEST_KEYS:
        raise CheckpointError("checkpoint_manifest_keys",
                              ",".join(sorted(set(raw) ^ MANIFEST_KEYS)))
    if raw["schema"] != PRE_LINUX_CHECKPOINT_SCHEMA:
        raise CheckpointError("checkpoint_schema_invalid", str(raw["schema"]))
    layers_raw = raw["layers"]
    if not isinstance(layers_raw, list) or not layers_raw:
        raise CheckpointError("checkpoint_manifest_incomplete", "layers")
    layers: list[CheckpointLayer] = []
    for index, entry in enumerate(layers_raw):
        if not isinstance(entry, dict) or set(entry) != LAYER_KEYS:
            raise CheckpointError("checkpoint_manifest_incomplete", f"layers[{index}]")
        _require(entry["index"] == index, "checkpoint_layer_order", str(entry["index"]))
        _require(SHA256_RE.fullmatch(str(entry["sha256"])) is not None,
                 "checkpoint_layer_hash_invalid", str(entry["sha256"]))
        _require(isinstance(entry["virtual_size"], int) and entry["virtual_size"] > 0,
                 "checkpoint_layer_size_invalid", str(entry["virtual_size"]))
        layers.append(CheckpointLayer(**entry))
    for field_name in ("ovmf", "transport", "process", "source"):
        if not isinstance(raw[field_name], dict):
            raise CheckpointError("checkpoint_manifest_incomplete", field_name)
    if not isinstance(stored_id, str) or not SHA256_RE.fullmatch(stored_id):
        raise CheckpointError("checkpoint_id_missing")
    transaction_id = raw["transaction_id"]
    _require(transaction_id is None
             or (isinstance(transaction_id, str)
                 and TRANSACTION_ID_RE.fullmatch(transaction_id) is not None),
             "checkpoint_transaction_invalid", repr(transaction_id))
    checkpoint = PreLinuxCheckpoint(
        run_id=raw["run_id"],
        candidate_head=raw["candidate_head"],
        platform=raw["platform"],
        distro=raw["distro"],
        iso_sha256=raw["iso_sha256"],
        layers=tuple(layers),
        ovmf=raw["ovmf"],
        transport=raw["transport"],
        process=raw["process"],
        source=raw["source"],
        directory=directory,
        checkpoint_id=stored_id,
        transaction_id=transaction_id,
    )
    if checkpoint.computed_id() != stored_id:
        raise CheckpointError("checkpoint_id_mismatch", checkpoint.computed_id())
    return checkpoint


def verify_checkpoint_copies(checkpoint: PreLinuxCheckpoint,
                             *, preparation: CheckpointPreparationHashes | None = None) -> None:
    """Verify every copy in the checkpoint directory."""
    digest = preparation.digest if preparation else sha256_file
    _owned_private_dir(checkpoint.directory, create=False)
    for layer in checkpoint.layers:
        copy = checkpoint.directory / layer.copy_name
        if not copy.exists():
            raise CheckpointError("checkpoint_layer_missing", layer.copy_name)
        if digest(copy) != layer.sha256:
            raise CheckpointError("checkpoint_layer_changed", layer.copy_name)
    vars_entry = checkpoint.ovmf.get("vars")
    if vars_entry:
        copy = checkpoint.directory / str(vars_entry.get("copy_name", ""))
        if not copy.exists():
            raise CheckpointError("checkpoint_ovmf_missing", copy.name)
        if digest(copy) != vars_entry.get("sha256"):
            raise CheckpointError("checkpoint_ovmf_changed", copy.name)


def revalidate_checkpoint_sources(checkpoint: PreLinuxCheckpoint) -> None:
    """Prove nothing wrote to the guest layers after the cut."""
    for layer in checkpoint.layers:
        source = Path(layer.source_path)
        info = _owned_regular(source)
        if (info.st_dev, info.st_ino, info.st_size) != (layer.dev, layer.ino, layer.size):
            raise CheckpointError("checkpoint_overlay_changed_after_cut", layer.role)
        if sha256_file(source) != layer.sha256:
            raise CheckpointError("checkpoint_overlay_changed_after_cut", layer.role)


def verify_pre_linux_checkpoint(
    checkpoint: PreLinuxCheckpoint,
    *,
    run_id: str,
    candidate_head: str,
    platform: str,
    distro: str,
    iso_sha256: str,
    transaction_id: str | None = None,
    preparation: CheckpointPreparationHashes | None = None,
) -> dict[str, Any]:
    """Fail closed on any missing, divergent or unauthenticated manifestation."""
    _require(isinstance(checkpoint, PreLinuxCheckpoint), "checkpoint_missing")
    if transaction_id is not None:
        _require(TRANSACTION_ID_RE.fullmatch(transaction_id) is not None,
                 "checkpoint_transaction_invalid", transaction_id)
        _require(checkpoint.transaction_id is not None,
                 "checkpoint_transaction_missing")
        _require(checkpoint.transaction_id == transaction_id,
                 "checkpoint_transaction_mismatch", str(checkpoint.transaction_id))
    _require(checkpoint.run_id == run_id, "checkpoint_run_mismatch", checkpoint.run_id)
    _require(checkpoint.candidate_head == (candidate_head or "").lower(),
             "checkpoint_candidate_mismatch", checkpoint.candidate_head)
    _require(checkpoint.platform == platform, "checkpoint_platform_mismatch", checkpoint.platform)
    _require(checkpoint.distro == distro, "checkpoint_distro_mismatch", checkpoint.distro)
    _require(checkpoint.iso_sha256 == iso_sha256, "checkpoint_iso_mismatch",
             checkpoint.iso_sha256)
    _require(checkpoint.computed_id() == checkpoint.checkpoint_id,
             "checkpoint_id_mismatch", checkpoint.checkpoint_id)
    _require(len(checkpoint.layers) >= 1, "checkpoint_manifest_incomplete", "layers")
    bios_platform = str(getattr(checkpoint, "platform", "")).endswith("bios-mbr")
    if not bios_platform:
        _require(checkpoint.ovmf.get("vars") is not None, "checkpoint_ovmf_missing", "vars")
        _require(SHA256_RE.fullmatch(str(checkpoint.ovmf.get("code_sha256") or "")) is not None,
                 "checkpoint_ovmf_code_missing")
    if not checkpoint.source.get("authenticated"):
        raise CheckpointError("checkpoint_source_unauthenticated",
                             str(checkpoint.source.get("reason") or "unknown"))
    _require(SHA256_RE.fullmatch(str(checkpoint.source.get("sha256") or "")) is not None,
             "checkpoint_source_hash_missing")
    process = checkpoint.process
    _require(isinstance(process.get("pid"), int) and process["pid"] > 0,
             "checkpoint_process_missing", "pid")
    _require(isinstance(process.get("start_time_ticks"), int)
             and process["start_time_ticks"] > 0,
             "checkpoint_process_missing", "start_time_ticks")
    qmp = checkpoint.transport.get("qmp")
    _require(isinstance(qmp, dict) and qmp.get("peer_pid") == process["pid"],
             "checkpoint_transport_incomplete", "qmp")
    for name in ("vnc", "ssh"):
        entry = checkpoint.transport.get(name)
        _require(isinstance(entry, dict) and isinstance(entry.get("used"), bool),
                 "checkpoint_transport_incomplete", name)
        if entry["used"]:
            _require(entry.get("verified") is True, "checkpoint_endpoint_unverified", name)
    verify_checkpoint_copies(checkpoint, preparation=preparation)
    revalidate_checkpoint_sources(checkpoint)
    return checkpoint.receipt()


# --------------------------------------------------------------------------
# Child overlay for the Linux guest
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class LinuxChildOverlay:
    path: Path
    parent_copy: Path
    parent_sha256: str
    sha256: str
    virtual_size: int
    identity: tuple[int, int]

    def receipt(self) -> dict[str, Any]:
        return {
            "path": str(self.path),
            "parent_copy": str(self.parent_copy),
            "parent_sha256": self.parent_sha256,
            "sha256": self.sha256,
            "virtual_size": self.virtual_size,
            "dev": self.identity[0],
            "ino": self.identity[1],
        }


def create_linux_child_overlay(checkpoint: PreLinuxCheckpoint, child: Path,
                               *, preparation: CheckpointPreparationHashes | None = None) -> LinuxChildOverlay:
    """Create the child of the checkpoint copy; the Linux guest boots from it."""
    verify_checkpoint_copies(checkpoint, preparation=preparation)
    parent = checkpoint.directory / checkpoint.layers[0].copy_name
    _require(parent.resolve().parent == checkpoint.directory,
             "linux_child_parent_outside_checkpoint", str(parent))
    if not child.is_absolute() or child.is_symlink() or child.exists():
        raise CheckpointError("linux_child_path_invalid", str(child))
    _owned_private_dir(child.parent, create=False)
    if shutil.which("qemu-img") is None:
        raise CheckpointError("qemu_img_missing")
    subprocess.run(
        ["qemu-img", "create", "-f", "qcow2", "-b", str(parent), "-F", "qcow2", str(child)],
        check=True, stdout=subprocess.DEVNULL,
    )
    info = _owned_regular(child)
    facts = read_qcow2_header(child)
    _require(facts["backing_path"] == str(parent), "linux_child_backing_mismatch",
             str(facts["backing_path"]))
    _require(facts["virtual_size"] == checkpoint.layers[0].virtual_size,
             "linux_child_size_mismatch", str(facts["virtual_size"]))
    digest = preparation.digest if preparation else sha256_file
    _require(digest(parent) == checkpoint.layers[0].sha256,
             "linux_child_parent_changed")
    return LinuxChildOverlay(
        path=child,
        parent_copy=parent,
        parent_sha256=checkpoint.layers[0].sha256,
        sha256=sha256_file(child),
        virtual_size=facts["virtual_size"],
        identity=(info.st_dev, info.st_ino),
    )


def verify_linux_child_overlay(child: LinuxChildOverlay, checkpoint: PreLinuxCheckpoint,
                               *, after_guest_writes: bool = False,
                               preparation: CheckpointPreparationHashes | None = None) -> None:
    """Verify ownership and backing, plus unchanged child bytes before boot."""
    info = _owned_regular(child.path)
    if (info.st_dev, info.st_ino) != child.identity:
        raise CheckpointError("linux_child_replaced", str(child.path))
    facts = read_qcow2_header(child.path)
    if facts["backing_path"] != str(checkpoint.directory / checkpoint.layers[0].copy_name):
        raise CheckpointError("linux_child_backing_mismatch", str(facts["backing_path"]))
    if facts["virtual_size"] != child.virtual_size:
        raise CheckpointError("linux_child_size_mismatch", str(facts["virtual_size"]))
    if not after_guest_writes and sha256_file(child.path) != child.sha256:
        raise CheckpointError("linux_child_changed", str(child.path))
    _require(not (after_guest_writes and preparation), "checkpoint_post_boot_requires_fresh_hash")
    verify_checkpoint_copies(checkpoint, preparation=preparation)


def host_plan_binds_transaction(plan: dict[str, Any] | None, transaction_id: str | None) -> bool:
    """One host transaction id in the plan, the state ledger and the ACK.

    The product writes the same 32-hex transaction id into installation-plan
    (planId), installation-state (planId) and every unattended status and
    acknowledgement (transactionId). A missing or divergent value stays closed.
    """
    if plan is None or not transaction_id:
        return False
    plan_txn = plan.get("transactionId") or plan.get("planId")
    return isinstance(plan_txn, str) and plan_txn == transaction_id


TRANSACTION_ID_RE = re.compile(r"^[0-9a-f]{32}$")
CHECKPOINT_ID_RE = re.compile(r"^[0-9a-f]{64}$")


def host_transaction_binding(plan: dict[str, Any] | None,
                             state: dict[str, Any] | None,
                             acknowledgement: dict[str, Any] | None,
                             *,
                             checkpoint: PreLinuxCheckpoint | None = None,
                             run_id: str | None = None,
                             ) -> dict[str, Any]:
    """Bind one host transaction to the checkpoint the controller captured.

    The plan and the durable state ledger must hold the same 32-hex planId, the
    structured acknowledgement must name that transaction, and the ack
    checkpointId must equal the checkpoint captured and verified by the
    controller in this same run. A well-formed hexadecimal checkpointId alone
    proves nothing: without a captured, verified checkpoint that also carries
    the same transaction and run id, the binding stays closed.
    """
    plan_id = plan.get("planId") if isinstance(plan, dict) else None
    state_id = state.get("planId") if isinstance(state, dict) else None
    if isinstance(acknowledgement, dict):
        ack_id = acknowledgement.get("transactionId")
        if ack_id is None:
            ack_id = acknowledgement.get("transaction_id")
        checkpoint_id = acknowledgement.get("checkpointId")
        if checkpoint_id is None:
            checkpoint_id = acknowledgement.get("checkpoint_id")
    else:
        ack_id = None
        checkpoint_id = None
    plan_valid = isinstance(plan_id, str) and bool(TRANSACTION_ID_RE.fullmatch(plan_id))
    state_matches = plan_valid and state_id == plan_id
    ack_matches = plan_valid and ack_id == plan_id
    checkpoint_format_valid = (
        isinstance(checkpoint_id, str) and bool(CHECKPOINT_ID_RE.fullmatch(checkpoint_id))
    )
    errors: list[str] = []
    if not checkpoint_format_valid:
        errors.append("ack_checkpoint_id_missing")
    if not isinstance(checkpoint, PreLinuxCheckpoint):
        errors.append("captured_checkpoint_missing")
    else:
        if checkpoint.computed_id() != checkpoint.checkpoint_id:
            errors.append("captured_checkpoint_id_mismatch")
        if not run_id or checkpoint.run_id != run_id:
            errors.append("captured_checkpoint_run_mismatch")
        if not plan_valid or checkpoint.transaction_id != plan_id:
            errors.append("captured_checkpoint_transaction_mismatch")
        if checkpoint_format_valid and checkpoint.checkpoint_id != checkpoint_id:
            errors.append("ack_checkpoint_mismatch")
    checkpoint_bound = (
        checkpoint_format_valid
        and isinstance(checkpoint, PreLinuxCheckpoint)
        and not errors
    )
    return {
        "plan_id": plan_id,
        "state_matches": state_matches,
        "acknowledgement_matches": ack_matches,
        "run_id": run_id,
        "checkpoint_id": checkpoint_id if checkpoint_format_valid else None,
        "captured_checkpoint_id": (
            checkpoint.checkpoint_id if isinstance(checkpoint, PreLinuxCheckpoint) else None
        ),
        "checkpoint_verified": checkpoint_bound,
        "checkpoint_binding_errors": errors,
        "verified": bool(plan_valid and state_matches and ack_matches and checkpoint_bound),
    }


CONTROLLER_CHECKPOINT_ACK_SCHEMA = "gaslux-controller-checkpoint-ack-v1"
PRODUCT_ACK_FIELDS = frozenset({"schemaVersion", "sequence", "transactionId"})


def build_controller_checkpoint_ack(
    *,
    run_id: str,
    accepted_ack: dict[str, Any],
    accepted_ack_sha256: str,
    plan: dict[str, Any],
    state: dict[str, Any],
    checkpoint: "PreLinuxCheckpoint",
    plan_sha256: str,
    ledger_sha256: str,
    baseline_sha256: str,
) -> dict[str, Any]:
    """Build the controller's checkpoint receipt after the product ACK exists.

    The receipt is a host-produced document. It never claims that the product
    accepted it: it quotes the exact product ACK (fields, sequence and SHA-256)
    and adds the checkpoint the controller captured and verified afterwards.
    """
    _require(
        isinstance(accepted_ack, dict) and set(accepted_ack) == PRODUCT_ACK_FIELDS,
        "controller_receipt_product_ack_fields",
        "the product ACK must contain exactly schemaVersion, sequence and transactionId",
    )
    _require(
        type(accepted_ack.get("schemaVersion")) is int
        and accepted_ack["schemaVersion"] == 1
        and type(accepted_ack.get("sequence")) is int
        and accepted_ack["sequence"] >= 1,
        "controller_receipt_product_ack_schema",
    )
    transaction_id = accepted_ack.get("transactionId")
    _require(
        isinstance(transaction_id, str)
        and TRANSACTION_ID_RE.fullmatch(transaction_id) is not None,
        "controller_receipt_transaction",
    )
    _require(
        isinstance(accepted_ack_sha256, str)
        and CHECKPOINT_ID_RE.fullmatch(accepted_ack_sha256) is not None,
        "controller_receipt_product_ack_digest",
    )
    plan_id = plan.get("planId") if isinstance(plan, dict) else None
    state_id = state.get("planId") if isinstance(state, dict) else None
    _require(plan_id == transaction_id, "controller_receipt_plan_binding")
    _require(state_id == transaction_id, "controller_receipt_ledger_binding")
    runtime = plan.get("runtime")
    _require(
        isinstance(runtime, dict) and runtime.get("recoveryRunId") == transaction_id,
        "controller_receipt_recovery_run",
    )
    for name, digest in (
        ("plan", plan_sha256),
        ("ledger", ledger_sha256),
        ("baseline", baseline_sha256),
    ):
        _require(
            isinstance(digest, str) and CHECKPOINT_ID_RE.fullmatch(digest) is not None,
            f"controller_receipt_{name}_digest",
        )
    _require(isinstance(checkpoint, PreLinuxCheckpoint), "controller_receipt_checkpoint_missing")
    _require(
        checkpoint.computed_id() == checkpoint.checkpoint_id,
        "controller_receipt_checkpoint_id_mismatch",
    )
    _require(
        checkpoint.transaction_id == transaction_id,
        "controller_receipt_checkpoint_transaction_mismatch",
    )
    _require(
        bool(run_id) and checkpoint.run_id == run_id,
        "controller_receipt_checkpoint_run_mismatch",
    )
    return {
        "schema": CONTROLLER_CHECKPOINT_ACK_SCHEMA,
        "producer": "gaslux-vm-lifecycle-runner",
        "run_id": run_id,
        "transaction_id": transaction_id,
        "plan_id": plan_id,
        "plan_sha256": plan_sha256,
        "ledger_sha256": ledger_sha256,
        "baseline_sha256": baseline_sha256,
        "accepted_product_ack": {
            "schemaVersion": accepted_ack["schemaVersion"],
            "sequence": accepted_ack["sequence"],
            "sha256": accepted_ack_sha256,
        },
        "checkpoint_id": checkpoint.checkpoint_id,
        "linux_media_authorized": True,
    }


def verify_checkpoint_chain(
    *,
    run_id: str,
    product: dict[str, Any],
    controller_ack: dict[str, Any] | None,
    plan: dict[str, Any] | None,
    state: dict[str, Any] | None,
    checkpoint: "PreLinuxCheckpoint" | None,
) -> dict[str, Any]:
    """Recompute the causal chain product ACK -> checkpoint -> media gate.

    Each step is checked from the documents, never from a receipt flag. The
    product ACK carries no controller field, so acceptance cannot depend on the
    checkpoint that the controller produces later (no circular dependency).
    """
    import base64

    steps: list[dict[str, Any]] = []

    def step(name: str, verified: bool, expected: Any = None, actual: Any = None) -> None:
        steps.append({
            "step": name,
            "verified": bool(verified),
            "expected": expected,
            "actual": actual,
        })

    accepted = product.get("accepted_ack")
    raw_b64 = product.get("accepted_ack_raw_b64")
    claimed_ack_sha = product.get("accepted_ack_sha256")
    try:
        raw = base64.b64decode(raw_b64, validate=True) if isinstance(raw_b64, str) else b""
        raw_sha = hashlib.sha256(raw).hexdigest()
        raw_document = json.loads(raw.decode("utf-8")) if raw else None
    except (ValueError, TypeError, UnicodeError):
        raw, raw_sha, raw_document = b"", "", None
    step(
        "product_ack_exact",
        isinstance(accepted, dict)
        and set(accepted) == PRODUCT_ACK_FIELDS
        and raw_document == accepted
        and raw_sha == claimed_ack_sha,
        sorted(PRODUCT_ACK_FIELDS),
        sorted(accepted) if isinstance(accepted, dict) else None,
    )
    transaction_id = product.get("transaction_id")
    step(
        "product_transaction",
        isinstance(accepted, dict)
        and isinstance(transaction_id, str)
        and accepted.get("transactionId") == transaction_id,
        transaction_id,
        accepted.get("transactionId") if isinstance(accepted, dict) else None,
    )
    plan_id = plan.get("planId") if isinstance(plan, dict) else None
    runtime = plan.get("runtime") if isinstance(plan, dict) else None
    step(
        "plan_binding",
        plan_id == transaction_id
        and isinstance(runtime, dict)
        and runtime.get("recoveryRunId") == transaction_id
        and isinstance(product.get("plan_sha256"), str)
        and CHECKPOINT_ID_RE.fullmatch(product["plan_sha256"]) is not None,
        transaction_id,
        plan_id,
    )
    state_id = state.get("planId") if isinstance(state, dict) else None
    step(
        "ledger_binding",
        state_id == transaction_id and bool(product.get("ledger_sha256")),
        transaction_id,
        state_id,
    )
    step(
        "product_ack_consumed",
        product.get("ack_consumed") is True and product.get("product_exit_code") == 0,
        {"ack_consumed": True, "product_exit_code": 0},
        {
            "ack_consumed": product.get("ack_consumed"),
            "product_exit_code": product.get("product_exit_code"),
        },
    )
    receipt = controller_ack if isinstance(controller_ack, dict) else {}
    accepted_receipt = receipt.get("accepted_product_ack")
    receipt_ok = (
        receipt.get("schema") == CONTROLLER_CHECKPOINT_ACK_SCHEMA
        and receipt.get("run_id") == run_id
        and receipt.get("transaction_id") == transaction_id
        and receipt.get("plan_id") == plan_id
        and receipt.get("plan_sha256") == product.get("plan_sha256")
        and receipt.get("ledger_sha256") == product.get("ledger_sha256")
        and receipt.get("baseline_sha256") == product.get("baseline_sha256")
        and isinstance(accepted_receipt, dict)
        and accepted_receipt.get("sha256") == claimed_ack_sha
        and accepted_receipt.get("sequence")
        == (accepted.get("sequence") if isinstance(accepted, dict) else None)
        and set(receipt) >= {
            "schema", "run_id", "transaction_id", "accepted_product_ack", "checkpoint_id"
        }
    )
    step("controller_receipt_quotes_ack", receipt_ok, claimed_ack_sha,
         accepted_receipt.get("sha256") if isinstance(accepted_receipt, dict) else None)
    captured_id = (
        checkpoint.checkpoint_id if isinstance(checkpoint, PreLinuxCheckpoint) else None
    )
    computed_id = (
        checkpoint.computed_id() if isinstance(checkpoint, PreLinuxCheckpoint) else None
    )
    checkpoint_ok = (
        isinstance(checkpoint, PreLinuxCheckpoint)
        and captured_id is not None
        and computed_id == captured_id
        and checkpoint.transaction_id == transaction_id
        and checkpoint.run_id == run_id
        and receipt.get("checkpoint_id") == captured_id
    )
    step("checkpoint_binding", checkpoint_ok, captured_id, receipt.get("checkpoint_id"))
    step(
        "linux_media_authorization",
        checkpoint_ok
        and receipt.get("linux_media_authorized") is True
        and receipt.get("checkpoint_id") == captured_id,
        captured_id,
        receipt.get("checkpoint_id"),
    )
    step(
        "no_circular_dependency",
        isinstance(accepted, dict)
        and "checkpointId" not in accepted
        and "checkpoint_id" not in accepted
        and accepted_receipt.get("sha256") == claimed_ack_sha
        and raw_document == accepted,
        "product ACK without checkpoint fields",
        sorted(accepted) if isinstance(accepted, dict) else None,
    )
    return {
        "schema": "gaslux-checkpoint-chain-v1",
        "run_id": run_id,
        "transaction_id": transaction_id,
        "product_ack_sha256": claimed_ack_sha,
        "checkpoint_id": captured_id,
        "verified": all(item["verified"] for item in steps),
        "steps": steps,
    }


def host_transaction_id(plan: dict[str, Any] | None,
                       state: dict[str, Any] | None,
                       acknowledgement: dict[str, Any] | None) -> str | None:
    """Return the one 32-hex transaction id that all host documents agree on."""
    plan_id = plan.get("planId") if isinstance(plan, dict) else None
    if not isinstance(plan_id, str) or TRANSACTION_ID_RE.fullmatch(plan_id) is None:
        return None
    if not isinstance(state, dict) or state.get("planId") != plan_id:
        return None
    if not isinstance(acknowledgement, dict):
        return None
    ack_id = acknowledgement.get("transactionId")
    if ack_id is None:
        ack_id = acknowledgement.get("transaction_id")
    if ack_id != plan_id:
        return None
    return plan_id


# --------------------------------------------------------------------------
# Portable checkpoint export/import, R2 free-tier quota, and retention
# --------------------------------------------------------------------------
PORTABLE_CHECKPOINT_SCHEMA = "gaslux-vm-portable-checkpoint-v1"
PORTABLE_MANIFEST_NAME = "portable-manifest.json"
LOCAL_IDENTITY_SCHEMA = "gaslux-vm-local-checkpoint-identity-v1"
LOCAL_IDENTITY_NAME = "local-identity.json"
CHECKPOINT_R2_PREFIX = "gaslux-checkpoints/"
R2_FREE_TIER_STORAGE_BYTES = 10_000_000_000  # 10 GB decimal (conservative)
R2_FREE_TIER_CLASS_A_OPS = 1_000_000
R2_FREE_TIER_CLASS_B_OPS = 10_000_000
PORTABLE_MAX_EXTRACTED_BYTES_DEFAULT = 256 * 1024 * 1024 * 1024  # 256 GiB cap
PORTABLE_OPTIONAL_FILES = frozenset({"targeted.json", "baseline.serial"})
PORTABLE_LAYER_NAME_RE = re.compile(r"^layer-(?:[0-9]|1[0-5])\.qcow2$")
PORTABLE_DELETABLE_KEY_RE = re.compile(
    r"^[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*\.(?:tar\.zst|tar|meta\.json)$"
)
PORTABLE_PROTECTED_SUBSTRINGS = (
    "windows", "win11", "win10", "winre", "golden", "base-image", "base_image",
)


def _canonical_json_bytes(payload: dict[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _portable_content_id(body: dict[str, Any]) -> str:
    return hashlib.sha256(_canonical_json_bytes(body)).hexdigest()


def _is_allowed_portable_member(name: str) -> bool:
    if not name or "/" in name or "\\" in name or name in (".", ".."):
        return False
    if name in (PORTABLE_MANIFEST_NAME, CHECKPOINT_MANIFEST_NAME, CHECKPOINT_OVMF_VARS_NAME):
        return True
    if name in PORTABLE_OPTIONAL_FILES:
        return True
    return PORTABLE_LAYER_NAME_RE.fullmatch(name) is not None


def _require_zstd() -> str:
    binary = shutil.which("zstd")
    if not binary:
        raise CheckpointError("portable_zstd_missing")
    return binary


def _write_private_json(path: Path, payload: dict[str, Any]) -> str:
    encoded = (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8")
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    try:
        written = 0
        while written < len(encoded):
            written += os.write(fd, encoded[written:])
        os.fsync(fd)
    finally:
        os.close(fd)
    return hashlib.sha256(encoded).hexdigest()


def _record_local_file_identity(path: Path, copy_name: str, expected_sha256: str) -> dict[str, Any]:
    info = _owned_regular(path)
    actual_sha = sha256_file(path)
    _require(actual_sha == expected_sha256, "portable_file_sha256_mismatch", copy_name)
    return {
        "copy_name": copy_name,
        "dev": info.st_dev,
        "ino": info.st_ino,
        "size": info.st_size,
        "sha256": actual_sha,
    }


def export_portable_checkpoint(
    checkpoint: PreLinuxCheckpoint,
    bundle_path: Path,
    *,
    compression: str = "zstd",
    zstd_level: int = 3,
    include_targeted_metadata: bool = True,
    verify_sources: bool = True,
    clock=time.monotonic,
) -> dict[str, Any]:
    """Export an intact checkpoint into a deterministic, content-addressed bundle.

    Preserves the original manifest verbatim (including original dev/ino and
    source paths as provenance) and computes a portable content_id independent
    of the local filesystem inodes where the bundle will later be imported.
    """
    import io
    import tarfile

    t_start = clock()
    _require(isinstance(checkpoint, PreLinuxCheckpoint), "checkpoint_missing")
    _require(compression in ("zstd", "none"), "portable_compression_invalid", str(compression))
    _require(isinstance(zstd_level, int) and 1 <= zstd_level <= 19,
             "portable_compression_level_invalid", str(zstd_level))
    _require(bundle_path.is_absolute() and not bundle_path.is_symlink(),
             "portable_bundle_path_invalid", str(bundle_path))
    _require(not bundle_path.exists(), "portable_bundle_exists", str(bundle_path))
    _owned_private_dir(bundle_path.parent, create=False)
    _require(checkpoint.computed_id() == checkpoint.checkpoint_id,
             "checkpoint_id_mismatch", checkpoint.checkpoint_id)

    t_verify_start = clock()
    verify_checkpoint_copies(checkpoint)
    if verify_sources:
        revalidate_checkpoint_sources(checkpoint)
    verify_seconds = round(clock() - t_verify_start, 4)

    content_files: list[dict[str, Any]] = []
    entries_to_pack: list[tuple[str, Path]] = []

    manifest_path = checkpoint.directory / CHECKPOINT_MANIFEST_NAME
    manifest_info = _owned_regular(manifest_path)
    manifest_sha = sha256_file(manifest_path)
    content_files.append({
        "name": CHECKPOINT_MANIFEST_NAME,
        "role": "manifest",
        "size": manifest_info.st_size,
        "sha256": manifest_sha,
    })
    entries_to_pack.append((CHECKPOINT_MANIFEST_NAME, manifest_path))

    for layer in checkpoint.layers:
        layer_path = checkpoint.directory / layer.copy_name
        layer_info = _owned_regular(layer_path)
        _require(layer_info.st_size == layer.size, "checkpoint_layer_size_mismatch", layer.copy_name)
        content_files.append({
            "name": layer.copy_name,
            "role": layer.role,
            "size": layer_info.st_size,
            "sha256": layer.sha256,
        })
        entries_to_pack.append((layer.copy_name, layer_path))

    vars_entry = checkpoint.ovmf.get("vars")
    if vars_entry:
        vars_name = str(vars_entry.get("copy_name") or CHECKPOINT_OVMF_VARS_NAME)
        vars_path = checkpoint.directory / vars_name
        vars_info = _owned_regular(vars_path)
        content_files.append({
            "name": vars_name,
            "role": "ovmf_vars",
            "size": vars_info.st_size,
            "sha256": str(vars_entry["sha256"]),
        })
        entries_to_pack.append((vars_name, vars_path))

    if include_targeted_metadata:
        for opt_name in sorted(PORTABLE_OPTIONAL_FILES):
            opt_path = checkpoint.directory / opt_name
            if opt_path.exists():
                opt_info = _owned_regular(opt_path)
                opt_sha = sha256_file(opt_path)
                content_files.append({
                    "name": opt_name,
                    "role": "targeted_metadata",
                    "size": opt_info.st_size,
                    "sha256": opt_sha,
                })
                entries_to_pack.append((opt_name, opt_path))

    content_body = {
        "schema": PORTABLE_CHECKPOINT_SCHEMA,
        "original_checkpoint_id": checkpoint.checkpoint_id,
        "original_manifest": checkpoint.manifest(),
        "content_files": content_files,
        "compression": compression,
    }
    content_id = _portable_content_id(content_body)
    portable_manifest = {**content_body, "content_id": content_id}
    portable_manifest_bytes = (
        json.dumps(portable_manifest, indent=2, sort_keys=True) + "\n"
    ).encode("utf-8")

    uncompressed_bytes = len(portable_manifest_bytes) + sum(item["size"] for item in content_files)
    tmp_tar = bundle_path.with_name(f".{bundle_path.name}.tmp.tar")
    _require(not tmp_tar.exists() and not tmp_tar.is_symlink(),
             "portable_temp_exists", str(tmp_tar))

    t_archive_start = clock()
    archive_seconds = 0.0
    compress_seconds = 0.0
    try:
        tar_fd = os.open(tmp_tar, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        try:
            with os.fdopen(tar_fd, "wb") as raw_out:
                with tarfile.open(fileobj=raw_out, mode="w", format=tarfile.PAX_FORMAT) as archive:
                    pm_info = tarfile.TarInfo(name=PORTABLE_MANIFEST_NAME)
                    pm_info.size = len(portable_manifest_bytes)
                    pm_info.mode = 0o600
                    pm_info.uid = 0
                    pm_info.gid = 0
                    pm_info.uname = ""
                    pm_info.gname = ""
                    pm_info.mtime = 0
                    archive.addfile(pm_info, io.BytesIO(portable_manifest_bytes))

                    for arcname, file_path in entries_to_pack:
                        _require(_is_allowed_portable_member(arcname),
                                 "portable_member_disallowed", arcname)
                        info = _owned_regular(file_path)
                        ti = tarfile.TarInfo(name=arcname)
                        ti.size = info.st_size
                        ti.mode = 0o600
                        ti.uid = 0
                        ti.gid = 0
                        ti.uname = ""
                        ti.gname = ""
                        ti.mtime = 0
                        fd = os.open(file_path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
                        try:
                            with os.fdopen(fd, "rb") as stream:
                                archive.addfile(ti, stream)
                        except Exception:
                            raise
                raw_out.flush()
                os.fsync(raw_out.fileno())
        except Exception:
            if tmp_tar.exists():
                tmp_tar.unlink(missing_ok=True)
            raise
        archive_seconds = round(clock() - t_archive_start, 4)

        if compression == "zstd":
            zstd_bin = _require_zstd()
            t_comp_start = clock()
            try:
                subprocess.run(
                    [zstd_bin, "-q", f"-{zstd_level}", "-T0", "--no-progress",
                     str(tmp_tar), "-o", str(bundle_path)],
                    check=True,
                )
            except Exception:
                bundle_path.unlink(missing_ok=True)
                raise
            finally:
                tmp_tar.unlink(missing_ok=True)
            os.chmod(bundle_path, 0o600)
            compress_seconds = round(clock() - t_comp_start, 4)
        else:
            os.replace(tmp_tar, bundle_path)
            os.chmod(bundle_path, 0o600)
    finally:
        if tmp_tar.exists():
            tmp_tar.unlink(missing_ok=True)

    t_hash_start = clock()
    bundle_info = _owned_regular(bundle_path)
    bundle_sha256 = sha256_file(bundle_path)
    bundle_hash_seconds = round(clock() - t_hash_start, 4)
    total_seconds = round(clock() - t_start, 4)
    ratio = round(bundle_info.st_size / uncompressed_bytes, 4) if uncompressed_bytes > 0 else 1.0

    return {
        "schema": PORTABLE_CHECKPOINT_SCHEMA,
        "bundle_path": str(bundle_path),
        "bundle_sha256": bundle_sha256,
        "bundle_size_bytes": bundle_info.st_size,
        "uncompressed_bytes": uncompressed_bytes,
        "compression": compression,
        "compression_ratio": ratio,
        "content_id": content_id,
        "original_checkpoint_id": checkpoint.checkpoint_id,
        "transaction_id": checkpoint.transaction_id,
        "run_id": checkpoint.run_id,
        "candidate_head": checkpoint.candidate_head,
        "platform": checkpoint.platform,
        "distro": checkpoint.distro,
        "iso_sha256": checkpoint.iso_sha256,
        "content_files": content_files,
        "timings": {
            "verify_seconds": verify_seconds,
            "archive_seconds": archive_seconds,
            "compress_seconds": compress_seconds,
            "bundle_hash_seconds": bundle_hash_seconds,
            "total_seconds": total_seconds,
        },
    }


def import_portable_checkpoint(
    bundle_path: Path,
    destination_dir: Path,
    *,
    expected_bundle_sha256: str,
    expected_content_id: str,
    expected_transaction_id: str | None = None,
    expected_candidate_head: str | None = None,
    expected_platform: str | None = None,
    expected_distro: str | None = None,
    expected_iso_sha256: str | None = None,
    expected_source_sha256: str | None = None,
    expected_ovmf_code_sha256: str | None = None,
    max_extracted_bytes: int = PORTABLE_MAX_EXTRACTED_BYTES_DEFAULT,
    clock=time.monotonic,
) -> tuple[PreLinuxCheckpoint, dict[str, Any]]:
    """Authenticate, extract, and bind a portable checkpoint to new local inodes.

    The original manifest.json (with its original runner dev/ino provenance) is
    preserved unmodified. A fresh local-identity.json binds the imported files
    to this runner's (dev, ino, size, sha256) so post-import mutation or
    replacement still fails closed.
    """
    import tarfile

    t_start = clock()
    _require(SHA256_RE.fullmatch(expected_bundle_sha256 or "") is not None,
             "portable_expected_bundle_hash_invalid")
    _require(SHA256_RE.fullmatch(expected_content_id or "") is not None,
             "portable_expected_content_id_invalid")
    _require(isinstance(max_extracted_bytes, int) and max_extracted_bytes > 0,
             "portable_max_extracted_invalid")
    _owned_regular(bundle_path)
    _owned_private_dir(destination_dir, create=True, empty=True)

    t_hash_start = clock()
    actual_bundle_sha = sha256_file(bundle_path)
    _require(actual_bundle_sha == expected_bundle_sha256,
             "portable_bundle_sha256_mismatch", actual_bundle_sha)
    bundle_hash_seconds = round(clock() - t_hash_start, 4)

    t_extract_start = clock()
    is_zstd = bundle_path.name.endswith(".zst")
    tmp_tar: Path | None = None
    if is_zstd:
        zstd_bin = _require_zstd()
        tmp_tar = destination_dir / ".import.tmp.tar"
        try:
            subprocess.run(
                [zstd_bin, "-q", "-d", str(bundle_path), "-o", str(tmp_tar)],
                check=True,
            )
            os.chmod(tmp_tar, 0o600)
        except Exception as exc:
            if tmp_tar.exists():
                tmp_tar.unlink(missing_ok=True)
            raise CheckpointError("portable_decompress_failed", str(exc)) from exc
        tar_source = tmp_tar
    else:
        tar_source = bundle_path

    seen_names: set[str] = set()
    extracted_total = 0
    try:
        with tarfile.open(tar_source, mode="r") as archive:
            members = archive.getmembers()
            _require(bool(members), "portable_archive_empty")
            for member in members:
                if not member.isreg():
                    raise CheckpointError("portable_member_not_regular", member.name)
                if not _is_allowed_portable_member(member.name):
                    raise CheckpointError("portable_member_disallowed", member.name)
                if member.name in seen_names:
                    raise CheckpointError("portable_member_duplicate", member.name)
                if member.size < 0:
                    raise CheckpointError("portable_member_size_invalid", member.name)
                extracted_total += member.size
                if extracted_total > max_extracted_bytes:
                    raise CheckpointError("portable_archive_too_large", str(extracted_total))
                seen_names.add(member.name)

            for member in members:
                target = destination_dir / member.name
                extracted = archive.extractfile(member)
                _require(extracted is not None, "portable_member_unreadable", member.name)
                fd = os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
                try:
                    with extracted, os.fdopen(fd, "wb") as out:
                        while True:
                            chunk = extracted.read(1024 * 1024)
                            if not chunk:
                                break
                            out.write(chunk)
                        out.flush()
                        os.fsync(out.fileno())
                except Exception:
                    target.unlink(missing_ok=True)
                    raise
    except tarfile.TarError as exc:
        raise CheckpointError("portable_archive_invalid", str(exc)) from exc
    finally:
        if tmp_tar is not None and tmp_tar.exists():
            tmp_tar.unlink(missing_ok=True)
    extract_seconds = round(clock() - t_extract_start, 4)

    t_verify_start = clock()
    pm_path = destination_dir / PORTABLE_MANIFEST_NAME
    _require(pm_path.exists(), "portable_manifest_missing")
    _owned_regular(pm_path)
    try:
        pm = json.loads(pm_path.read_text(encoding="utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise CheckpointError("portable_manifest_invalid", str(exc)) from exc
    _require(isinstance(pm, dict), "portable_manifest_invalid")
    stored_content_id = pm.pop("content_id", None)
    _require(pm.get("schema") == PORTABLE_CHECKPOINT_SCHEMA,
             "portable_schema_invalid", str(pm.get("schema")))
    _require(isinstance(stored_content_id, str)
             and SHA256_RE.fullmatch(stored_content_id) is not None,
             "portable_content_id_invalid")
    computed_content_id = _portable_content_id(pm)
    _require(computed_content_id == stored_content_id,
             "portable_content_id_mismatch", computed_content_id)
    _require(computed_content_id == expected_content_id,
             "portable_expected_content_id_mismatch", computed_content_id)

    checkpoint = load_verified_checkpoint(destination_dir)
    _require(checkpoint.checkpoint_id == pm.get("original_checkpoint_id"),
             "portable_checkpoint_id_mismatch", checkpoint.checkpoint_id)
    _require(checkpoint.manifest() == pm.get("original_manifest"),
             "portable_original_manifest_mismatch")

    if expected_transaction_id is not None:
        _require(checkpoint.transaction_id == expected_transaction_id,
                 "checkpoint_transaction_mismatch", str(checkpoint.transaction_id))
    if expected_candidate_head is not None:
        _require(checkpoint.candidate_head == expected_candidate_head.lower(),
                 "checkpoint_candidate_mismatch", checkpoint.candidate_head)
    if expected_platform is not None:
        _require(checkpoint.platform == expected_platform,
                 "checkpoint_platform_mismatch", checkpoint.platform)
    if expected_distro is not None:
        _require(checkpoint.distro == expected_distro,
                 "checkpoint_distro_mismatch", checkpoint.distro)
    if expected_iso_sha256 is not None:
        _require(checkpoint.iso_sha256 == expected_iso_sha256,
                 "checkpoint_iso_mismatch", checkpoint.iso_sha256)
    if expected_source_sha256 is not None:
        _require(checkpoint.source.get("authenticated") is True
                 and checkpoint.source.get("sha256") == expected_source_sha256,
                 "checkpoint_source_mismatch", str(checkpoint.source.get("sha256")))
    if expected_ovmf_code_sha256 is not None:
        _require(checkpoint.ovmf.get("code_sha256") == expected_ovmf_code_sha256,
                 "checkpoint_ovmf_code_mismatch", str(checkpoint.ovmf.get("code_sha256")))

    content_files = pm.get("content_files")
    _require(isinstance(content_files, list) and bool(content_files),
             "portable_content_files_invalid")
    listed_names = set()
    for entry in content_files:
        _require(isinstance(entry, dict), "portable_content_files_invalid")
        name = entry.get("name")
        size = entry.get("size")
        sha = entry.get("sha256")
        _require(isinstance(name, str) and _is_allowed_portable_member(name),
                 "portable_member_disallowed", str(name))
        _require(name not in listed_names, "portable_member_duplicate", name)
        _require(isinstance(size, int) and size >= 0, "portable_member_size_invalid", name)
        _require(isinstance(sha, str) and SHA256_RE.fullmatch(sha) is not None,
                 "portable_member_hash_invalid", name)
        listed_names.add(name)
        fpath = destination_dir / name
        info = _owned_regular(fpath)
        _require(info.st_size == size, "portable_file_size_mismatch", name)
        _require(sha256_file(fpath) == sha, "portable_file_sha256_mismatch", name)

    _require(seen_names == listed_names | {PORTABLE_MANIFEST_NAME},
             "portable_archive_manifest_mismatch")
    verify_checkpoint_copies(checkpoint)
    for layer in checkpoint.layers:
        facts = read_qcow2_header(destination_dir / layer.copy_name)
        _require(facts["virtual_size"] == layer.virtual_size,
                 "checkpoint_layer_size_mismatch", layer.copy_name)
        _require(facts["header_version"] == layer.header_version,
                 "checkpoint_layer_header_mismatch", layer.copy_name)
    verify_seconds = round(clock() - t_verify_start, 4)

    t_bind_start = clock()
    local_files: list[dict[str, Any]] = []
    for layer in checkpoint.layers:
        local_files.append(_record_local_file_identity(
            destination_dir / layer.copy_name, layer.copy_name, layer.sha256,
        ))
    vars_entry = checkpoint.ovmf.get("vars")
    if vars_entry:
        vars_name = str(vars_entry.get("copy_name") or CHECKPOINT_OVMF_VARS_NAME)
        local_files.append(_record_local_file_identity(
            destination_dir / vars_name, vars_name, str(vars_entry["sha256"]),
        ))

    # Build a local runnable chain pointing at the authenticated imported layers
    # without altering the original layer-*.qcow2 provenance copies.
    rebased_layers: list[dict[str, Any]] = []
    local_chain_paths: dict[int, Path] = {}
    for layer in sorted(checkpoint.layers, key=lambda item: item.index, reverse=True):
        if layer.backing_path is None:
            local_chain_paths[layer.index] = destination_dir / layer.copy_name
            continue
        backing_target = local_chain_paths.get(layer.index + 1)
        _require(backing_target is not None, "portable_chain_broken", layer.copy_name)
        if shutil.which("qemu-img") is None:
            raise CheckpointError("qemu_img_missing")
        rebased_name = f"local-{layer.copy_name}"
        rebased_path = destination_dir / rebased_name
        _copy_owned(destination_dir / layer.copy_name, rebased_path, expected_sha256=layer.sha256)
        subprocess.run(
            ["qemu-img", "rebase", "-u", "-f", "qcow2",
             "-b", str(backing_target), "-F", "qcow2", str(rebased_path)],
            check=True, stdout=subprocess.DEVNULL,
        )
        rebased_facts = read_qcow2_header(rebased_path)
        _require(rebased_facts["backing_path"] == str(backing_target),
                 "portable_rebase_backing_mismatch", rebased_name)
        _require(rebased_facts["virtual_size"] == layer.virtual_size,
                 "portable_rebase_size_mismatch", rebased_name)
        rebased_info = _owned_regular(rebased_path)
        rebased_sha = sha256_file(rebased_path)
        rebased_layers.append({
            "index": layer.index,
            "copy_name": rebased_name,
            "backing_path": str(backing_target),
            "dev": rebased_info.st_dev,
            "ino": rebased_info.st_ino,
            "size": rebased_info.st_size,
            "sha256": rebased_sha,
            "virtual_size": rebased_facts["virtual_size"],
        })
        local_chain_paths[layer.index] = rebased_path
    rebased_layers.sort(key=lambda item: item["index"])
    local_parent_name = local_chain_paths[0].name

    local_identity = {
        "schema": LOCAL_IDENTITY_SCHEMA,
        "content_id": computed_content_id,
        "original_checkpoint_id": checkpoint.checkpoint_id,
        "bundle_sha256": actual_bundle_sha,
        "imported_at_unix": int(time.time()),
        "local_dir": str(destination_dir),
        "local_parent_name": local_parent_name,
        "original_source_inodes": [
            {"role": layer.role, "dev": layer.dev, "ino": layer.ino, "source_path": layer.source_path}
            for layer in checkpoint.layers
        ],
        "files": local_files,
        "rebased_layers": rebased_layers,
    }
    local_identity_sha = _write_private_json(destination_dir / LOCAL_IDENTITY_NAME, local_identity)
    bind_local_seconds = round(clock() - t_bind_start, 4)
    total_seconds = round(clock() - t_start, 4)

    receipt = {
        "schema": PORTABLE_CHECKPOINT_SCHEMA,
        "content_id": computed_content_id,
        "original_checkpoint_id": checkpoint.checkpoint_id,
        "bundle_sha256": actual_bundle_sha,
        "destination_dir": str(destination_dir),
        "local_identity_sha256": local_identity_sha,
        "local_parent_name": local_parent_name,
        "local_files": local_files,
        "rebased_layers": rebased_layers,
        "original_source_inodes_preserved_as_provenance": True,
        "fresh_local_identity_established": True,
        "timings": {
            "bundle_hash_seconds": bundle_hash_seconds,
            "extract_seconds": extract_seconds,
            "verify_seconds": verify_seconds,
            "bind_local_seconds": bind_local_seconds,
            "total_seconds": total_seconds,
        },
    }
    return checkpoint, receipt


def verify_imported_checkpoint_local_identity(
    checkpoint: PreLinuxCheckpoint,
    *,
    preparation: CheckpointPreparationHashes | None = None,
) -> dict[str, Any]:
    """Verify an imported checkpoint still matches its fresh local (dev, ino, size, sha256)."""
    _owned_private_dir(checkpoint.directory, create=False)
    identity_path = checkpoint.directory / LOCAL_IDENTITY_NAME
    _owned_regular(identity_path)
    try:
        record = json.loads(identity_path.read_text(encoding="utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise CheckpointError("checkpoint_local_identity_invalid", str(exc)) from exc
    _require(isinstance(record, dict) and record.get("schema") == LOCAL_IDENTITY_SCHEMA,
             "checkpoint_local_identity_invalid")
    _require(record.get("original_checkpoint_id") == checkpoint.checkpoint_id,
             "checkpoint_local_identity_mismatch", "checkpoint_id")
    _require(record.get("local_dir") == str(checkpoint.directory),
             "checkpoint_local_identity_mismatch", "local_dir")
    files = record.get("files")
    _require(isinstance(files, list) and bool(files), "checkpoint_local_identity_invalid")
    digest = preparation.digest if preparation else sha256_file
    expected_names = {layer.copy_name for layer in checkpoint.layers}
    vars_entry = checkpoint.ovmf.get("vars")
    if vars_entry:
        expected_names.add(str(vars_entry.get("copy_name") or CHECKPOINT_OVMF_VARS_NAME))
    seen: set[str] = set()
    for entry in files:
        name = entry.get("copy_name")
        _require(isinstance(name, str) and name in expected_names and name not in seen,
                 "checkpoint_local_identity_invalid", str(name))
        seen.add(name)
        fpath = checkpoint.directory / name
        info = _owned_regular(fpath)
        if (info.st_dev, info.st_ino, info.st_size) != (
                entry.get("dev"), entry.get("ino"), entry.get("size")):
            raise CheckpointError("checkpoint_local_identity_changed", name)
        if digest(fpath) != entry.get("sha256"):
            raise CheckpointError("checkpoint_local_identity_changed", name)
    _require(seen == expected_names, "checkpoint_local_identity_incomplete")
    for entry in record.get("rebased_layers") or []:
        name = str(entry.get("copy_name") or "")
        _require(bool(name) and "/" not in name, "checkpoint_local_identity_invalid", name)
        fpath = checkpoint.directory / name
        info = _owned_regular(fpath)
        if (info.st_dev, info.st_ino, info.st_size) != (
                entry.get("dev"), entry.get("ino"), entry.get("size")):
            raise CheckpointError("checkpoint_local_identity_changed", name)
        if digest(fpath) != entry.get("sha256"):
            raise CheckpointError("checkpoint_local_identity_changed", name)
    return record


def create_portable_child_overlay(
    checkpoint: PreLinuxCheckpoint,
    child: Path,
    *,
    preparation: CheckpointPreparationHashes | None = None,
) -> LinuxChildOverlay:
    """Create a disposable child overlay backed by the imported local rebased chain."""
    record = verify_imported_checkpoint_local_identity(checkpoint, preparation=preparation)
    parent_name = str(record.get("local_parent_name") or "")
    _require(bool(parent_name) and "/" not in parent_name, "portable_local_parent_missing")
    parent = checkpoint.directory / parent_name
    _require(parent.resolve().parent == checkpoint.directory,
             "linux_child_parent_outside_checkpoint", str(parent))
    if not child.is_absolute() or child.is_symlink() or child.exists():
        raise CheckpointError("linux_child_path_invalid", str(child))
    _owned_private_dir(child.parent, create=False)
    if shutil.which("qemu-img") is None:
        raise CheckpointError("qemu_img_missing")
    subprocess.run(
        ["qemu-img", "create", "-f", "qcow2", "-b", str(parent), "-F", "qcow2", str(child)],
        check=True, stdout=subprocess.DEVNULL,
    )
    info = _owned_regular(child)
    facts = read_qcow2_header(child)
    _require(facts["backing_path"] == str(parent), "linux_child_backing_mismatch",
             str(facts["backing_path"]))
    _require(facts["virtual_size"] == checkpoint.layers[0].virtual_size,
             "linux_child_size_mismatch", str(facts["virtual_size"]))
    digest = preparation.digest if preparation else sha256_file
    parent_sha = digest(parent)
    return LinuxChildOverlay(
        path=child,
        parent_copy=parent,
        parent_sha256=parent_sha,
        sha256=sha256_file(child),
        virtual_size=facts["virtual_size"],
        identity=(info.st_dev, info.st_ino),
    )


def verify_portable_child_overlay(
    child: LinuxChildOverlay,
    checkpoint: PreLinuxCheckpoint,
    *,
    after_guest_writes: bool = False,
    preparation: CheckpointPreparationHashes | None = None,
) -> None:
    """Verify a child overlay derived from an imported portable checkpoint."""
    info = _owned_regular(child.path)
    if (info.st_dev, info.st_ino) != child.identity:
        raise CheckpointError("linux_child_replaced", str(child.path))
    facts = read_qcow2_header(child.path)
    if facts["backing_path"] != str(child.parent_copy):
        raise CheckpointError("linux_child_backing_mismatch", str(facts["backing_path"]))
    if facts["virtual_size"] != child.virtual_size:
        raise CheckpointError("linux_child_size_mismatch", str(facts["virtual_size"]))
    if not after_guest_writes and sha256_file(child.path) != child.sha256:
        raise CheckpointError("linux_child_changed", str(child.path))
    _require(not (after_guest_writes and preparation), "checkpoint_post_boot_requires_fresh_hash")
    verify_imported_checkpoint_local_identity(checkpoint, preparation=preparation)
    digest = preparation.digest if preparation else sha256_file
    if digest(child.parent_copy) != child.parent_sha256:
        raise CheckpointError("linux_child_parent_changed", str(child.parent_copy))


def verify_pre_linux_checkpoint_portable(
    checkpoint: PreLinuxCheckpoint,
    *,
    run_id: str,
    candidate_head: str,
    platform: str,
    distro: str,
    iso_sha256: str,
    transaction_id: str | None = None,
    preparation: CheckpointPreparationHashes | None = None,
) -> dict[str, Any]:
    """Verify an imported portable checkpoint using its fresh local identity binding."""
    _require(isinstance(checkpoint, PreLinuxCheckpoint), "checkpoint_missing")
    if transaction_id is not None:
        _require(TRANSACTION_ID_RE.fullmatch(transaction_id) is not None,
                 "checkpoint_transaction_invalid", transaction_id)
        _require(checkpoint.transaction_id is not None, "checkpoint_transaction_missing")
        _require(checkpoint.transaction_id == transaction_id,
                 "checkpoint_transaction_mismatch", str(checkpoint.transaction_id))
    _require(checkpoint.run_id == run_id, "checkpoint_run_mismatch", checkpoint.run_id)
    _require(checkpoint.candidate_head == (candidate_head or "").lower(),
             "checkpoint_candidate_mismatch", checkpoint.candidate_head)
    _require(checkpoint.platform == platform, "checkpoint_platform_mismatch", checkpoint.platform)
    _require(checkpoint.distro == distro, "checkpoint_distro_mismatch", checkpoint.distro)
    _require(checkpoint.iso_sha256 == iso_sha256, "checkpoint_iso_mismatch",
             checkpoint.iso_sha256)
    _require(checkpoint.computed_id() == checkpoint.checkpoint_id,
             "checkpoint_id_mismatch", checkpoint.checkpoint_id)
    _require(len(checkpoint.layers) >= 1, "checkpoint_manifest_incomplete", "layers")
    bios_platform = str(getattr(checkpoint, "platform", "")).endswith("bios-mbr")
    if not bios_platform:
        _require(checkpoint.ovmf.get("vars") is not None, "checkpoint_ovmf_missing", "vars")
        _require(SHA256_RE.fullmatch(str(checkpoint.ovmf.get("code_sha256") or "")) is not None,
                 "checkpoint_ovmf_code_missing")
    if not checkpoint.source.get("authenticated"):
        raise CheckpointError("checkpoint_source_unauthenticated",
                             str(checkpoint.source.get("reason") or "unknown"))
    _require(SHA256_RE.fullmatch(str(checkpoint.source.get("sha256") or "")) is not None,
             "checkpoint_source_hash_missing")
    process = checkpoint.process
    _require(isinstance(process.get("pid"), int) and process["pid"] > 0,
             "checkpoint_process_missing", "pid")
    _require(isinstance(process.get("start_time_ticks"), int)
             and process["start_time_ticks"] > 0,
             "checkpoint_process_missing", "start_time_ticks")
    qmp = checkpoint.transport.get("qmp")
    _require(isinstance(qmp, dict) and qmp.get("peer_pid") == process["pid"],
             "checkpoint_transport_incomplete", "qmp")
    for name in ("vnc", "ssh"):
        entry = checkpoint.transport.get(name)
        _require(isinstance(entry, dict) and isinstance(entry.get("used"), bool),
                 "checkpoint_transport_incomplete", name)
        if entry["used"]:
            _require(entry.get("verified") is True, "checkpoint_endpoint_unverified", name)
    verify_checkpoint_copies(checkpoint, preparation=preparation)
    local_identity = verify_imported_checkpoint_local_identity(checkpoint, preparation=preparation)
    return {
        **checkpoint.receipt(),
        "local_identity_verified": True,
        "content_id": local_identity["content_id"],
    }


def evaluate_r2_quota_budget(
    *,
    existing_bytes: int,
    bundle_bytes: int,
    retention_days: float = 1.0,
    max_retained: int = 1,
    class_a_ops_used: int = 0,
    class_b_ops_used: int = 0,
    estimated_class_a_ops: int = 4,
    estimated_class_b_ops: int = 10,
    safety_margin_ratio: float = 0.80,
) -> dict[str, Any]:
    """Fail closed unless adding a portable checkpoint stays inside R2 free tier."""
    for name, value in (
        ("existing_bytes", existing_bytes),
        ("bundle_bytes", bundle_bytes),
        ("class_a_ops_used", class_a_ops_used),
        ("class_b_ops_used", class_b_ops_used),
        ("estimated_class_a_ops", estimated_class_a_ops),
        ("estimated_class_b_ops", estimated_class_b_ops),
    ):
        _require(isinstance(value, int) and value >= 0, "r2_quota_input_invalid", name)
    _require(isinstance(max_retained, int) and max_retained >= 1,
             "r2_quota_input_invalid", "max_retained")
    _require(isinstance(retention_days, (int, float)) and retention_days > 0,
             "r2_quota_input_invalid", "retention_days")
    _require(isinstance(safety_margin_ratio, (int, float)) and 0.0 < safety_margin_ratio <= 1.0,
             "r2_quota_input_invalid", "safety_margin_ratio")

    storage_cap_bytes = int(R2_FREE_TIER_STORAGE_BYTES * safety_margin_ratio)
    class_a_cap = int(R2_FREE_TIER_CLASS_A_OPS * safety_margin_ratio)
    class_b_cap = int(R2_FREE_TIER_CLASS_B_OPS * safety_margin_ratio)
    projected_storage_bytes = existing_bytes + (bundle_bytes * max_retained)
    projected_class_a_ops = class_a_ops_used + estimated_class_a_ops
    projected_class_b_ops = class_b_ops_used + estimated_class_b_ops
    gb_month_increment = round((bundle_bytes * max_retained / 1_000_000_000) * (retention_days / 30.0), 6)

    if projected_storage_bytes > storage_cap_bytes:
        raise CheckpointError(
            "r2_quota_exceeded",
            f"projected_bytes={projected_storage_bytes} > cap_bytes={storage_cap_bytes}",
        )
    if projected_class_a_ops > class_a_cap:
        raise CheckpointError(
            "r2_quota_exceeded",
            f"projected_class_a_ops={projected_class_a_ops} > cap={class_a_cap}",
        )
    if projected_class_b_ops > class_b_cap:
        raise CheckpointError(
            "r2_quota_exceeded",
            f"projected_class_b_ops={projected_class_b_ops} > cap={class_b_cap}",
        )

    return {
        "within_free_tier": True,
        "additional_cost_usd": 0.0,
        "free_tier_storage_bytes": R2_FREE_TIER_STORAGE_BYTES,
        "storage_cap_bytes": storage_cap_bytes,
        "existing_bytes": existing_bytes,
        "bundle_bytes": bundle_bytes,
        "max_retained": max_retained,
        "projected_storage_bytes": projected_storage_bytes,
        "remaining_headroom_bytes": storage_cap_bytes - projected_storage_bytes,
        "estimated_gb_month_increment": gb_month_increment,
        "projected_class_a_ops": projected_class_a_ops,
        "projected_class_b_ops": projected_class_b_ops,
        "safety_margin_ratio": safety_margin_ratio,
    }


def is_deletable_checkpoint_key(key: str, *, prefix: str = CHECKPOINT_R2_PREFIX) -> bool:
    """Return True only for checkpoint bundle keys strictly inside the checkpoint prefix."""
    if not isinstance(key, str) or not key or not isinstance(prefix, str) or not prefix.endswith("/"):
        return False
    if ".." in key or "\\" in key or key.startswith("/"):
        return False
    if not key.startswith(prefix):
        return False
    lowered = key.lower()
    if any(token in lowered for token in PORTABLE_PROTECTED_SUBSTRINGS):
        return False
    return PORTABLE_DELETABLE_KEY_RE.fullmatch(key[len(prefix):]) is not None


def plan_checkpoint_retention(
    objects: list[dict[str, Any]],
    *,
    prefix: str = CHECKPOINT_R2_PREFIX,
    max_count: int = 2,
    max_age_seconds: int = 7 * 86400,
    max_total_bytes: int | None = None,
    now_unix: int | None = None,
) -> dict[str, Any]:
    """Select expired/excess checkpoint objects while protecting all non-checkpoint images."""
    _require(isinstance(max_count, int) and max_count >= 0,
             "retention_input_invalid", "max_count")
    _require(isinstance(max_age_seconds, int) and max_age_seconds >= 0,
             "retention_input_invalid", "max_age_seconds")
    if max_total_bytes is not None:
        _require(isinstance(max_total_bytes, int) and max_total_bytes >= 0,
                 "retention_input_invalid", "max_total_bytes")
    now = int(time.time()) if now_unix is None else int(now_unix)

    eligible: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []
    for obj in objects:
        key = str(obj.get("key") or "")
        size_bytes = int(obj.get("size_bytes", 0))
        modified = int(obj.get("last_modified_unix", 0))
        if not is_deletable_checkpoint_key(key, prefix=prefix):
            skipped.append({"key": key, "reason": "protected_or_non_checkpoint"})
            continue
        eligible.append({
            "key": key,
            "size_bytes": max(0, size_bytes),
            "last_modified_unix": modified,
        })

    # Newest first so bounded retention keeps the freshest valid checkpoints.
    eligible.sort(key=lambda item: (item["last_modified_unix"], item["key"]), reverse=True)
    keep: list[dict[str, Any]] = []
    delete: list[dict[str, Any]] = []
    kept_bytes = 0
    freed_bytes = 0
    for item in eligible:
        age = max(0, now - item["last_modified_unix"])
        reason = None
        if age > max_age_seconds:
            reason = "expired_age"
        elif len(keep) >= max_count:
            reason = "exceeds_max_count"
        elif max_total_bytes is not None and kept_bytes + item["size_bytes"] > max_total_bytes:
            reason = "exceeds_max_bytes"
        if reason is not None:
            delete.append({**item, "reason": reason})
            freed_bytes += item["size_bytes"]
        else:
            keep.append(item)
            kept_bytes += item["size_bytes"]

    return {
        "prefix": prefix,
        "keep": keep,
        "delete": delete,
        "skipped_non_checkpoint": skipped,
        "remaining_bytes": kept_bytes,
        "freed_bytes": freed_bytes,
    }

