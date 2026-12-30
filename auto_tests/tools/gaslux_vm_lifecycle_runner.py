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
import subprocess
import sys
import tempfile
import time
from typing import Any

TOOLS_DIR = Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import gaslux_vm_boot_harness as boot_harness  # noqa: E402
from gaslux_vm_boot_harness import HarnessError  # noqa: E402
import gaslux_vm_guest_seed as guest_seed  # noqa: E402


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
    boot_from_cdrom: bool = False,
    snapshot: bool = False,
) -> list[str]:
    boot_harness.validate_overlay_path(overlay) if overlay.exists() else validate_regular_file_path(
        overlay, "overlay", must_exist=False
    )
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
        f"file:{serial_log}",
    ]
    if snapshot:
        cmd.append("-snapshot")

    if firmware == "uefi-gpt":
        if ovmf_code is None or ovmf_vars_copy is None:
            raise HarnessError("uefi-gpt firmware requires OVMF code and disposable OVMF vars copy.")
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
                "ide-hd,drive=osdisk,bus=ide.0",
            ]
        )
        if iso_path is not None:
            validate_regular_file_path(iso_path, "iso", must_exist=False)
            cmd.extend(
                [
                    "-drive",
                    f"if=none,id=installiso,file={iso_path},media=cdrom,readonly=on",
                    "-device",
                    "ide-cd,drive=installiso,bus=ide.1" + (",bootindex=1" if boot_from_cdrom else ""),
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
        cmd.extend(["-qmp", f"unix:{qmp_socket},server,nowait"])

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
                == "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"]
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


@contextmanager
def qmp_monitor(path: Path):
    """Subscribe before guest work so even a fast shutdown stays observable."""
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
        with sock.makefile("rb") as reader:
            greeting = json.loads(reader.readline())
            if not isinstance(greeting, dict) or "QMP" not in greeting:
                raise HarnessError("Invalid QMP greeting")
            monitor = QmpMonitor(sock, reader)
            monitor.execute("qmp_capabilities", "gaslux-capabilities", timeout=15)
            yield monitor


@dataclass
class QmpMonitor:
    sock: socket.socket
    reader: Any
    pending_events: list[dict[str, Any]]

    def __init__(self, sock: socket.socket, reader: Any):
        self.sock = sock
        self.reader = reader
        self.pending_events = []

    def read_message(self) -> dict[str, Any]:
        line = self.reader.readline()
        if not line:
            raise HarnessError("QMP disconnected")
        message = json.loads(line)
        if not isinstance(message, dict):
            raise HarnessError("Invalid QMP message")
        return message

    def execute(self, command: str, command_id: str, *, timeout: float) -> dict[str, Any]:
        self.sock.settimeout(timeout)
        payload = json.dumps({"execute": command, "id": command_id}) + "\n"
        self.sock.sendall(payload.encode("utf-8"))
        while True:
            message = self.read_message()
            if "event" in message:
                self.pending_events.append(message)
                continue
            if message.get("id") != command_id:
                raise HarnessError(f"Unexpected QMP command response: {message}")
            if "error" in message:
                raise HarnessError(f"QMP command {command!r} failed: {message['error']}")
            if not isinstance(message.get("return"), dict):
                raise HarnessError(f"Invalid QMP command response: {message}")
            return message["return"]

    def read_event(self, timeout: float) -> dict[str, Any]:
        if self.pending_events:
            return self.pending_events.pop(0)
        self.sock.settimeout(timeout)
        message = self.read_message()
        if not isinstance(message.get("event"), str):
            raise HarnessError(f"Unexpected QMP message while awaiting event: {message}")
        return message


def confirm_guest_shutdown(proc: subprocess.Popen[str], monitor: QmpMonitor) -> dict:
    """Observe a guest-originated QMP shutdown event and normal QEMU exit."""
    deadline = time.monotonic() + 90
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("No guest shutdown event within 90 seconds")
        event = monitor.read_event(remaining)
        if event.get("event") == "RESET":
            raise HarnessError("Guest restarted during collection")
        if event.get("event") in {"SUSPEND", "SUSPEND_DISK", "WAKEUP"}:
            raise HarnessError(f"Guest suspend/hibernate event prevents shutdown verification: {event}")
        if event.get("event") != "SHUTDOWN":
            continue
        data = event.get("data", {})
        if not isinstance(data, dict):
            raise HarnessError(f"Invalid QMP shutdown event data: {data}")
        if data.get("guest") is not True or data.get("reason") != "guest-shutdown":
            raise HarnessError(f"Unexpected QMP shutdown: {data}")
        if proc.wait(timeout=max(0, deadline - time.monotonic())) != 0:
            raise HarnessError("QEMU exited abnormally after guest shutdown")
        return event


def wait_for_serial_markers(
    serial_log: Path,
    required_markers: tuple[str, ...],
    *,
    timeout_seconds: float,
    proc: subprocess.Popen[str] | None = None,
    poll_interval: float = 1.0,
    require_windows_integrity: bool = False,
) -> tuple[bool, list[str], list[str]]:
    deadline = time.monotonic() + max(0.0, timeout_seconds)
    matched: list[str] = []
    missing = list(required_markers)
    while True:
        text = serial_log.read_text(encoding="utf-8", errors="replace") if serial_log.exists() else ""
        lines = set(text.splitlines())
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


def run_lifecycle(args: argparse.Namespace) -> dict[str, Any]:
    boot_harness.validate_compatibility(args.distro, args.firmware)
    overlay = Path(args.overlay)
    validate_regular_file_path(overlay, "overlay", must_exist=not args.dry_run)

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

    evidence_dir = Path(args.evidence_dir)
    evidence_dir.mkdir(parents=True, exist_ok=True)
    receipt_path = Path(args.receipt)
    receipt_path.parent.mkdir(parents=True, exist_ok=True)

    kvm_available = False if args.force_tcg else boot_harness.detect_kvm_available()
    persist_overlay = bool(args.persist_overlay)

    with tempfile.TemporaryDirectory(prefix="gaslux-lifecycle-") as tmp:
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
        prior_ok = True
        for phase in LIFECYCLE_PHASES:
            serial_log = evidence_dir / f"{phase.name}-serial.log"
            if not args.dry_run:
                serial_log.unlink(missing_ok=True)
            qmp_socket = tmp_dir / f"{phase.name}-qmp.sock"
            phase_iso = iso_path if phase.requires_iso else None
            cmd = build_phase_qemu_command(
                overlay=overlay,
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
                boot_from_cdrom=phase.boot_from_cdrom,
                snapshot=not persist_overlay,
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

            windows = phase.name in {"base_windows_boot", "windows_return_boot"}
            phase_started = time.monotonic()
            matched_all = False
            matched: list[str] = []
            missing = list(phase.default_markers)
            qmp_error: str | None = None
            with tempfile.TemporaryFile(dir=tmp_dir) as stderr:
                proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=stderr, text=True)
                shutdown_event = None
                exited_before_shutdown = False
                try:
                    with qmp_monitor(qmp_socket) as monitor:
                        matched_all, matched, missing = wait_for_serial_markers(
                            serial_log,
                            phase.default_markers,
                            timeout_seconds=args.phase_timeout_seconds,
                            proc=proc,
                            require_windows_integrity=windows,
                        )
                        exited_before_shutdown = proc.poll() is not None
                        if windows and matched_all:
                            shutdown_event = confirm_guest_shutdown(proc, monitor)
                            phase_id = "baseline" if phase.name == "base_windows_boot" else "return"
                            lines = serial_log.read_text(encoding="utf-8", errors="replace").splitlines()
                            request = f"GASLUX_SHUTDOWN_REQUEST={phase_id}"
                            if (lines.count(request) != 1
                                    or lines.index(request) <= lines.index(phase.default_markers[0])
                                    or any(line.startswith("GASLUX_COLLECTOR_ERROR=") for line in lines)):
                                raise HarnessError("Missing or failed guest shutdown request")
                        elif not windows and matched_all:
                            if exited_before_shutdown:
                                raise HarnessError("Guest exited before shutdown event verification")
                            monitor.execute(
                                "system_powerdown", "gaslux-system-powerdown", timeout=15.0
                            )
                            shutdown_event = confirm_guest_shutdown(proc, monitor)
                except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
                    qmp_error = f"{type(exc).__name__}: {exc}"
                    matched_all = False
                    missing.append(
                        "windows_guest_shutdown_event" if windows else "guest_shutdown_event"
                    )
                finally:
                    if proc.poll() is None:
                        if windows:
                            matched_all = False
                        proc.terminate()
                        try:
                            proc.wait(timeout=15)
                        except subprocess.TimeoutExpired:
                            proc.kill()
                            proc.wait(timeout=5)
                stderr_size = stderr.seek(0, os.SEEK_END)
                stderr.seek(max(0, stderr_size - 4000))
                stderr_tail = stderr.read().decode("utf-8", errors="replace")[-1000:]

            windows_shutdown_event_verified = windows and matched_all and shutdown_event is not None
            offline_error = None
            if windows_shutdown_event_verified:
                try:
                    if not persist_overlay:
                        raise HarnessError("Offline verification requires persistent overlay")
                    guest_hashes = guest_seed.parse_windows_integrity_markers(
                        serial_log.read_text(encoding="utf-8", errors="replace"))
                    if not all(key in guest_hashes for key in guest_seed.GUEST_FIELDS):
                        raise HarnessError("Incomplete final guest evidence")
                    offline[phase.name] = offline_bcd(overlay, guest_hashes["esp"])
                    if offline[phase.name] != offline["base_windows_boot"]:
                        raise HarnessError("Offline BCD changed after Windows return")
                except Exception as exc:
                    offline_error = f"{type(exc).__name__}: {exc}"
                    matched_all = False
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
            elif offline_error:
                diagnosis = "offline_bcd_failed"
            elif "windows_guest_shutdown_event" in missing:
                diagnosis = "windows_shutdown_event_missing"
            elif "guest_shutdown_event" in missing:
                diagnosis = "guest_shutdown_event_missing"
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
                    "guest_boot_verified": all(m in matched for m in phase.default_markers),
                    "guest_shutdown_event_verified": (
                        windows_shutdown_event_verified if windows else shutdown_event is not None
                    ),
                    "qmp_shutdown_event": shutdown_event,
                    **({
                        "offline_bcd_sha256": offline.get(phase.name),
                        "offline_error": offline_error,
                    } if windows else {}),
                    "exit_code": proc.returncode,
                    "elapsed_seconds": elapsed_seconds,
                    "required_markers": list(phase.default_markers),
                    "matched_markers": matched,
                    "missing_markers": missing,
                    "serial_log": str(serial_log),
                    "serial_log_bytes": serial_bytes,
                    "serial_log_sha256": serial_sha256,
                    "qmp_error": qmp_error,
                    "stderr_tail": stderr_tail,
                }
            )
            prior_ok = bool(matched_all)

        candidate_head = args.candidate_head.strip().lower() if args.candidate_head else None
        base_sha = args.base_sha.strip().lower() if args.base_sha else None
        if candidate_head is not None and not SHA40_RE.fullmatch(candidate_head):
            raise HarnessError(f"Invalid --candidate-head SHA: {args.candidate_head!r}")
        if base_sha is not None and not SHA40_RE.fullmatch(base_sha):
            raise HarnessError(f"Invalid --base-sha SHA: {args.base_sha!r}")

        if args.dry_run:
            integrity_flags = {field: False for field in guest_seed.INTEGRITY_FIELDS}
            baseline_hashes: dict[str, str] = {}
            return_hashes: dict[str, str] = {}
        else:
            integrity_flags, baseline_hashes, return_hashes = guest_seed.verify_windows_integrity_pair(
                evidence_dir / "base_windows_boot-serial.log",
                evidence_dir / "windows_return_boot-serial.log",
                baseline_bcd=offline.get("base_windows_boot"),
                return_bcd=offline.get("windows_return_boot"),
            )

        all_phases_ok = (not args.dry_run) and all(item["verified"] for item in phase_results)
        full_verified = all_phases_ok and all(integrity_flags.values())
        receipt = {
            "schema": "gaslux-vm-lifecycle-receipt-v1",
            "distro": args.distro,
            "firmware": args.firmware,
            "candidate_head": candidate_head,
            "base_sha": base_sha,
            "status": "dry_run_validated" if args.dry_run else (
                "full_lifecycle_verified" if full_verified else "incomplete_or_unverified"
            ),
            "qemu_accel": "kvm" if kvm_available else "tcg",
            "qemu_cpu_model": "host" if kvm_available else "max",
            "persist_overlay": persist_overlay,
            "iso_sha256_verified": iso_sha_verified,
            "windows_integrity_verified": integrity_flags,
            "windows_baseline_hashes": baseline_hashes,
            "windows_return_hashes": return_hashes,
            "physical_disk_touched": False,
            "full_lifecycle_verified": full_verified,
            "release_eligible": False,
            "phases": phase_results,
        }
        receipt_path.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        return receipt


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--overlay", required=True, help="Path to disposable QCOW2 overlay file.")
    parser.add_argument("--firmware", required=True, choices=boot_harness.SUPPORTED_FIRMWARES)
    parser.add_argument("--distro", required=True)
    parser.add_argument("--candidate-head", help="Optional 40-hex exact candidate HEAD SHA to bind.")
    parser.add_argument("--base-sha", help="Optional 40-hex exact base branch SHA to bind.")
    parser.add_argument("--iso", help="Optional read-only distro ISO for install handoff.")
    parser.add_argument("--iso-sha256", help="Required 64-hex SHA-256 when --iso is provided.")
    parser.add_argument("--seed-disk", help="Optional read-only raw seed disk.")
    parser.add_argument("--evidence-dir", required=True, help="Directory for per-phase serial logs.")
    parser.add_argument("--receipt", required=True, help="Output JSON receipt path.")
    parser.add_argument("--memory-mb", type=int, default=4096)
    parser.add_argument("--cpus", type=int, default=2)
    parser.add_argument("--phase-timeout-seconds", type=int, default=300)
    parser.add_argument("--ovmf-code")
    parser.add_argument("--ovmf-vars")
    parser.add_argument("--persist-overlay", action="store_true")
    parser.add_argument("--force-tcg", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    try:
        args = parse_args(argv)
        run_lifecycle(args)
        return 0
    except HarnessError as exc:
        print(f"GASLUX_LIFECYCLE_ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
