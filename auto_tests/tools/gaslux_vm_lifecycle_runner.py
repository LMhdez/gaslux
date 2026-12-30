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
import select
import shlex
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time
from typing import Any
import uuid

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
    interactive_markers: tuple[str, ...] | None = None


LIFECYCLE_PHASES: tuple[LifecyclePhase, ...] = (
    LifecyclePhase("base_windows_boot", ("GASLUX_WIN_READY",)),
    LifecyclePhase(
        "linux_install_handoff",
        ("GASLUX_INSTALL_OK",),
        requires_iso=True,
        boot_from_cdrom=True,
        interactive_markers=(),
    ),
    LifecyclePhase("installed_linux_boot", ("GASLUX_LINUX_BOOT_OK",)),
    LifecyclePhase("windows_return_boot", ("GASLUX_WINDOWS_RETURN_OK",)),
    LifecyclePhase("update_and_reboot", ("GASLUX_UPDATE_REBOOT_OK",)),
    LifecyclePhase("uninstall_and_rollback", (), interactive_markers=()),
)

VALID_PLATFORMS = ("windows10-bios-mbr", "windows10-uefi-gpt", "windows11-uefi-gpt")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
RECOVERY_ID_RE = re.compile(r"^[0-9a-f]{32}$")
RUN_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
SHELL_VARIABLE_RE = re.compile(r"^[A-Z_][A-Z0-9_]*$")
BOOT_NUM_RE = re.compile(r"^Boot([0-9A-Fa-f]{4})\*?\s+(.+)$")
SHELL_ECHO_RE = re.compile(r"^(?:[\w.@:-]+[~/$#]*\s*[#$>]\s+|(?:echo|printf)\s+)")
GPT_ESP_TYPE = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"


class SerialConsole:
    """Interactive QEMU serial console with full byte-preserving log capture.

    Reuses the proven pattern from origin/dev:auto_tests/tools/gaslux_nobara_vm_lifecycle.py.
    """

    def __init__(self, proc: subprocess.Popen[bytes], log_path: Path) -> None:
        self.proc = proc
        self.log_path = log_path
        self.log_fh = log_path.open("ab")
        self.buf = bytearray()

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
                self.log_fh.write(chunk)
                self.log_fh.flush()
                self.buf.extend(chunk)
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
            self.log_fh.write(chunk)
            self.log_fh.flush()
            self.buf.extend(chunk)

    def close(self) -> None:
        if not self.log_fh.closed:
            try:
                self.log_fh.flush()
            finally:
                self.log_fh.close()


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


def parse_transaction_ledger(
    ledger_text: str, *, expected_recovery_run_id: str | None = None
) -> dict[str, Any]:
    """Validate an installation-state.json ledger snapshot fail-closed."""
    try:
        data = json.loads(ledger_text)
    except (ValueError, TypeError) as exc:
        raise HarnessError(f"Invalid installation ledger JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise HarnessError("Installation ledger must be a JSON object")
    plan_id = data.get("planId")
    if not isinstance(plan_id, str) or not plan_id.strip():
        raise HarnessError("Installation ledger has no planId")
    status = str(data.get("status", "")).strip().lower()
    phase = str(data.get("phase", "")).strip().lower()
    completed = data.get("completedSteps")
    if status != "completed" or phase != "completed":
        raise HarnessError(f"Incomplete installation ledger: status={status!r} phase={phase!r}")
    if data.get("failure") is not None:
        raise HarnessError(f"Installation ledger records failure: {data.get('failure')!r}")
    if not isinstance(completed, list) or not completed:
        raise HarnessError("Installation ledger has no completedSteps")
    if expected_recovery_run_id is not None:
        recovery_run_id = data.get("recoveryRunId")
        if not isinstance(recovery_run_id, str) or not recovery_run_id.strip():
            raise HarnessError("Installation ledger has no recoveryRunId")
        if recovery_run_id != expected_recovery_run_id:
            raise HarnessError(
                "Ledger recoveryRunId mismatch: "
                f"{recovery_run_id!r} != {expected_recovery_run_id!r}"
            )
    return data


def parse_interactive_install_report(
    serial_text: str, *, expected_recovery_run_id: str
) -> dict[str, Any]:
    """Require the interactive driver's reported installer exit code and transaction ledger."""
    if not isinstance(expected_recovery_run_id, str) or not RECOVERY_ID_RE.fullmatch(
        expected_recovery_run_id
    ):
        raise HarnessError("Trusted expected recoveryRunId is unavailable or invalid")
    kv, _ = guest_seed.parse_kv_markers(serial_text)
    rc = kv.get("GASLUX_INSTALLER_RC", "")
    if rc != "0":
        raise HarnessError(f"Installer exited non-zero: {rc!r}")
    ledger_raw = kv.get("GASLUX_LEDGER_JSON")
    if not ledger_raw:
        raise HarnessError("Installer completed without reporting a transaction ledger")
    ledger = parse_transaction_ledger(
        ledger_raw, expected_recovery_run_id=expected_recovery_run_id
    )
    return {
        "installer_exit_code": rc,
        "ledger_status": ledger.get("status"),
        "plan_id": ledger.get("planId"),
        "ledger_recovery_run_id_binding": "verified",
    }


def validate_run_id(value: str) -> str:
    if not isinstance(value, str) or not RUN_ID_RE.fullmatch(value):
        raise HarnessError("--run-id must contain only letters, digits, '_' or '-' (1-128 chars)")
    return value


def validate_linux_username(value: str) -> str:
    if not isinstance(value, str) or not value or not value.isprintable():
        raise HarnessError("--linux-user must be non-empty printable text without control characters")
    return value


def shell_assignment(name: str, value: str) -> str:
    if not SHELL_VARIABLE_RE.fullmatch(name):
        raise HarnessError(f"Invalid shell variable name: {name!r}")
    if not isinstance(value, str):
        raise HarnessError("Shell assignment value must be text")
    return f"{name}={shlex.quote(value)}"


def resolve_trusted_recovery_run_id(_args: argparse.Namespace) -> str | None:
    """No validated-plan binding is currently available to the host runner."""
    return None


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
            cmd.extend(
                [
                    "-drive",
                    f"if=none,id=liveefi,file={live_efi_disk},format=raw,readonly=on",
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


@contextmanager
def windows_monitor(path: Path):
    """Subscribe before collection so even a fast shutdown stays observable."""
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
            monitor.execute("qmp_capabilities", "gaslux-capabilities", timeout=15.0)
            yield monitor


class QmpMonitor:
    """Correlate QMP responses while retaining interleaved events."""

    def __init__(self, sock: socket.socket, reader: Any):
        self.sock = sock
        self.reader = reader
        self.pending_events: list[dict[str, Any]] = []

    def read_message(self) -> dict[str, Any]:
        line = self.reader.readline()
        if not line:
            raise HarnessError("QMP disconnected")
        message = json.loads(line)
        if not isinstance(message, dict):
            raise HarnessError("Invalid QMP message")
        return message

    def execute(
        self,
        command: str,
        command_id: str,
        *,
        timeout: float,
        arguments: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        self.sock.settimeout(timeout)
        payload: dict[str, Any] = {"execute": command, "id": command_id}
        if arguments is not None:
            payload["arguments"] = arguments
        self.sock.sendall((json.dumps(payload) + "\n").encode("utf-8"))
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


def qmp_screendump(monitor, output_path: Path) -> bool:
    """Capture a best-effort QMP screendump on boot/timeout failure."""
    try:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        monitor.execute(
            "screendump",
            "gaslux-screendump",
            timeout=5.0,
            arguments={"filename": str(output_path)},
        )
    except (HarnessError, OSError, ValueError, TimeoutError):
        return False
    return output_path.is_file()


def confirm_guest_shutdown(
    proc: subprocess.Popen[Any],
    monitor,
    *,
    timeout_seconds: float = 90.0,
    expect_reset: bool = False,
) -> dict:
    """Confirm a QEMU-observed guest-requested shutdown (or expected RESET).

    Rejects forced terminations, host signals, QMP disconnects, unexpected resets,
    timeouts, and non-zero QEMU exits. Never sends system_powerdown + quit together.
    """
    deadline = time.monotonic() + timeout_seconds
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError(f"No guest shutdown within {int(timeout_seconds)} seconds")
        event = monitor.read_event(remaining)
        evt_name = event.get("event")
        if evt_name == "RESET":
            if expect_reset:
                return event
            raise HarnessError("Guest restarted unexpectedly (QMP RESET)")
        if evt_name in {"SUSPEND", "SUSPEND_DISK", "WAKEUP"}:
            raise HarnessError(
                f"Guest suspend/hibernate event prevents shutdown verification: {event}"
            )
        if evt_name != "SHUTDOWN":
            continue
        data = event.get("data", {})
        if not isinstance(data, dict):
            raise HarnessError(f"Invalid QMP shutdown event data: {data}")
        if data.get("guest") is not True or data.get("reason") != "guest-shutdown":
            raise HarnessError(f"Unexpected QMP shutdown: {data}")
        rc = proc.wait(timeout=max(0, deadline - time.monotonic()))
        if rc != 0:
            raise HarnessError(f"QEMU exited abnormally after guest shutdown (rc={rc})")
        return event


def confirm_windows_shutdown(proc: subprocess.Popen[Any], monitor) -> dict:
    """Require an observed guest-requested event and normal QEMU exit before offline access."""
    return confirm_guest_shutdown(proc, monitor, timeout_seconds=90.0, expect_reset=False)


def request_and_confirm_linux_shutdown(proc: subprocess.Popen[Any], monitor: QmpMonitor) -> dict:
    """Request ACPI shutdown from a non-interactive Linux guest, then verify its QMP event."""
    monitor.execute("system_powerdown", "gaslux-system-powerdown", timeout=15.0)
    return confirm_guest_shutdown(proc, monitor)


def phase_requires_interactive_driver(phase: LifecyclePhase, interactive_linux: bool) -> bool:
    return phase.name == "uninstall_and_rollback" and not interactive_linux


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


def collect_phase_marker_evidence(
    serial_log: Path,
    phase: LifecyclePhase,
    *,
    interactive_linux: bool,
    timeout_seconds: float,
    proc: subprocess.Popen[Any] | None = None,
    require_windows_integrity: bool = False,
) -> tuple[tuple[str, ...], bool, list[str], list[str]]:
    """Match only the phase's declared markers against actual serial-log lines."""
    markers = phase.default_markers
    if interactive_linux and phase.interactive_markers is not None:
        markers = phase.interactive_markers
    if interactive_linux and not serial_log.is_file():
        return markers, False, [], ["serial_log_missing"]
    matched_all, matched, missing = wait_for_serial_markers(
        serial_log,
        markers,
        timeout_seconds=timeout_seconds,
        proc=proc,
        require_windows_integrity=require_windows_integrity,
    )
    return markers, matched_all, matched, missing


def _package_update_command(distro: str) -> str:
    key = distro.strip().lower()
    if key == "nobara":
        return (
            "PKG_BEFORE=$(rpm -q nobara-release 2>/dev/null || echo ''); "
            "dnf -y upgrade --setopt=retries=2 --setopt=timeout=30 nobara-release; "
            "UPDATE_RC=$?; "
            "PKG_AFTER=$(rpm -q nobara-release 2>/dev/null || echo '')"
        )
    if key in ("mint", "zorin", "popos", "q4os"):
        return (
            "PKG_BEFORE=$(dpkg-query -W -f='${Version}' gaslux-update-fixture 2>/dev/null || "
            "dpkg-query -W -f='${Version}' base-files 2>/dev/null || echo ''); "
            "DEBIAN_FRONTEND=noninteractive apt-get update -qq && "
            "DEBIAN_FRONTEND=noninteractive apt-get -y --only-upgrade install "
            "$(dpkg-query -W -f='${Package}' gaslux-update-fixture 2>/dev/null || echo base-files); "
            "UPDATE_RC=$?; "
            "PKG_AFTER=$(dpkg-query -W -f='${Version}' gaslux-update-fixture 2>/dev/null || "
            "dpkg-query -W -f='${Version}' base-files 2>/dev/null || echo '')"
        )
    raise HarnessError(f"No package update command configured for distro: {distro!r}")


def _drive_linux_phase(
    *,
    phase_name: str,
    console: SerialConsole,
    distro: str,
    run_id: str,
    expected_recovery_run_id: str | None = None,
    linux_user: str,
    linux_password: str,
    timeout_s: float,
    previous_boot_id: str | None = None,
    expected_root_uuid: str | None = None,
    pkg_before: str | None = None,
    pkg_after: str | None = None,
) -> dict[str, Any]:
    """Actively drive an interactive Linux guest lifecycle phase over serial.

    Uses split printf format strings (e.g. ``printf 'GASLUX_%s=%s\\n' KEY val``)
    so serial TTY echo of the command itself can never satisfy ``read_until``.
    """
    if phase_name == "linux_install_handoff" and (
        not isinstance(expected_recovery_run_id, str)
        or not RECOVERY_ID_RE.fullmatch(expected_recovery_run_id)
    ):
        raise HarnessError(
            "Interactive install requires a trusted expected recoveryRunId"
        )
    if phase_name == "uninstall_and_rollback" and (
        not isinstance(expected_recovery_run_id, str)
        or not RECOVERY_ID_RE.fullmatch(expected_recovery_run_id)
    ):
        raise HarnessError(
            "Interactive rollback requires a trusted expected recoveryRunId"
        )
    run_id = validate_run_id(run_id)
    linux_user = validate_linux_username(linux_user)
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
            f"{shell_assignment('GASLUX_RUN_ID', run_id)} LIBERTIX_FIRMWARE_MODE=uefi "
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
        info.update(
            parse_interactive_install_report(
                text, expected_recovery_run_id=expected_recovery_run_id
            )
        )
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
            f"{shell_assignment('GASLUX_RUN_ID', run_id)} sh /mnt/seed/collect-linux-evidence.sh "
            f"first_boot {shlex.quote(os_release_id)}; "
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
        console.sendline(
            f"efibootmgr --bootnext {shlex.quote(win_boot_num)} && "
            "(systemctl poweroff || poweroff)"
        )
        return info

    if phase_name == "update_apply":
        update_cmd = _package_update_command(distro)
        console.sendline(
            f"{update_cmd}; "
            "printf 'GASLUX_%s=%s\\n' PKG_BEFORE \"$PKG_BEFORE\"; "
            "printf 'GASLUX_%s=%s\\n' PKG_AFTER \"$PKG_AFTER\"; "
            "printf 'GASLUX_%s=%s\\n' UPDATE_RC \"$UPDATE_RC\""
        )
        console.read_until([b"GASLUX_UPDATE_RC="], timeout_s=timeout_s)
        console.drain(0.5)
        text = console.log_path.read_text(encoding="utf-8", errors="replace")
        kv, _ = guest_seed.parse_kv_markers(text)
        info["update_exit_code"] = kv.get("GASLUX_UPDATE_RC", "")
        info["pkg_before"] = kv.get("GASLUX_PKG_BEFORE", "")
        info["pkg_after"] = kv.get("GASLUX_PKG_AFTER", "")
        if info["update_exit_code"] != "0":
            raise HarnessError(f"Package update exited non-zero: {info['update_exit_code']!r}")
        if not info["pkg_before"] or not info["pkg_after"] or info["pkg_before"] == info["pkg_after"]:
            raise HarnessError("Package update did not change installed version")
        console.sendline("systemctl poweroff || poweroff")
        return info

    if phase_name in ("update_verify", "update_and_reboot"):
        if not previous_boot_id or not expected_root_uuid:
            raise HarnessError(f"{phase_name} requires previous_boot_id and expected_root_uuid")
        if not pkg_before or not pkg_after or pkg_before == pkg_after:
            raise HarnessError(f"{phase_name} requires changed pkg_before/pkg_after versions")
        console.sendline(
            f"{shell_assignment('GASLUX_RUN_ID', run_id)} "
            f"{shell_assignment('GASLUX_PREV_BOOT_ID', previous_boot_id)} "
            f"{shell_assignment('GASLUX_PKG_BEFORE', pkg_before)} "
            f"{shell_assignment('GASLUX_PKG_AFTER', pkg_after)} "
            f"GASLUX_REQUIRE_PKG_UPDATE=1 sh /mnt/seed/collect-linux-evidence.sh "
            f"update_reboot {shlex.quote(os_release_id)}; "
            "printf 'GASLUX_%s=%s\\n' UPDATE_VERIFY_RC \"$?\""
        )
        console.read_until([b"GASLUX_UPDATE_VERIFY_RC="], timeout_s=min(timeout_s, 120.0))
        console.drain(0.5)
        console.sendline("systemctl poweroff || poweroff")
        return info

    if phase_name == "uninstall_and_rollback":
        recovery_run_id = expected_recovery_run_id
        if not isinstance(recovery_run_id, str) or not RECOVERY_ID_RE.fullmatch(recovery_run_id):
            raise HarnessError(
                "Interactive rollback requires a trusted expected recoveryRunId"
            )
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
            f"--recovery-run-id {shlex.quote(recovery_run_id)} "
            '--esp-num "$esp_num" --esp-guid "$esp_guid"; '
            "ROLLBACK_RC=$?; "
            "elif [ -f /usr/local/lib/libertix/libertix-uefi-adapter.sh ] && "
            "[ -f /usr/local/lib/libertix/libertix-rollback-common.sh ]; then "
            "bash -c 'set -euo pipefail; "
            "source /usr/local/lib/libertix/libertix-rollback-common.sh; "
            "source /usr/local/lib/libertix/libertix-uefi-adapter.sh; "
            f"{shell_assignment('RECOVERY_RUN_ID', recovery_run_id)}; "
            "INSTALLATION_PLAN_PATH=/etc/libertix/installation-plan.json; "
            "firmware_restore_boot_state_best_effort'; "
            "ROLLBACK_RC=$?; "
            "fi; "
            "printf 'GASLUX_%s=%s\\n' ROLLBACK_RC \"$ROLLBACK_RC\"; "
            "test ! -e /boot/efi/EFI/Libertix && printf 'GASLUX_%s=1\\n' EFI_REMOVED || printf 'GASLUX_%s=0\\n' EFI_REMOVED; "
            "efibootmgr -v | grep -Fq 'Windows Boot Manager' && printf 'GASLUX_%s=1\\n' WIN_ENTRY_OK || printf 'GASLUX_%s=0\\n' WIN_ENTRY_OK; "
            "printf 'GASLUX_%s\\n' ROLLBACK_DONE; "
            "systemctl poweroff || poweroff"
        )
        console.read_until([b"GASLUX_ROLLBACK_DONE"], timeout_s=timeout_s)
        console.drain(0.5)
        text = console.log_path.read_text(encoding="utf-8", errors="replace")
        kv, _ = guest_seed.parse_kv_markers(text)
        info["rollback_exit_code"] = kv.get("GASLUX_ROLLBACK_RC", "")
        info["efi_removed"] = kv.get("GASLUX_EFI_REMOVED") == "1"
        info["win_entry_ok"] = kv.get("GASLUX_WIN_ENTRY_OK") == "1"
        if info["rollback_exit_code"] != "0" or not (info["efi_removed"] and info["win_entry_ok"]):
            raise HarnessError(f"Rollback verification incomplete: {info}")
        return info

    raise HarnessError(f"Unsupported interactive Linux phase: {phase_name!r}")


def invalidate_rollback_phase_after_windows_failure(
    phase_result: dict[str, Any], post_uninstall_result: dict[str, Any]
) -> None:
    if post_uninstall_result.get("verified"):
        return
    phase_result["verified"] = False
    phase_result["failure_diagnosis"] = "post_uninstall_windows_verification_failed"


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
    raw_run_id = getattr(args, "run_id", None)
    run_id = validate_run_id(
        uuid.uuid4().hex if raw_run_id is None or raw_run_id == "" else raw_run_id
    )
    linux_user = validate_linux_username(getattr(args, "linux_user", None) or "gaslux")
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

    live_efi_disk = Path(args.live_efi_disk) if getattr(args, "live_efi_disk", None) else None
    if live_efi_disk is not None:
        validate_regular_file_path(live_efi_disk, "live_efi_disk", must_exist=not args.dry_run)

    expected_recovery_run_id = resolve_trusted_recovery_run_id(args)
    if expected_recovery_run_id is not None and (
        not isinstance(expected_recovery_run_id, str)
        or not RECOVERY_ID_RE.fullmatch(expected_recovery_run_id)
    ):
        raise HarnessError("Trusted expected recoveryRunId is invalid")
    interactive_linux = bool(getattr(args, "interactive_linux", False))
    linux_password = getattr(args, "linux_password", None) or ""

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
        installed_root_uuid: str | None = None
        first_boot_id: str | None = None
        post_update_boot_id: str | None = None
        update_evidence: dict[str, Any] = {"verified": False, "version_changed": False, "boot_id_changed": False}
        rollback_driver_evidence: dict[str, Any] = {
            "driver_checks_verified": False,
            "expected_recovery_run_id_supplied": False,
        }
        post_uninstall_result: dict[str, Any] | None = None
        prior_ok = True

        for phase in LIFECYCLE_PHASES:
            serial_log = evidence_dir / f"{phase.name}-serial.log"
            if not args.dry_run:
                serial_log.unlink(missing_ok=True)
            qmp_socket = tmp_dir / f"{phase.name}-qmp.sock"
            phase_iso = iso_path if phase.requires_iso else None
            phase_live_efi = live_efi_disk if phase.boot_from_cdrom else None
            windows = phase.name in {"base_windows_boot", "windows_return_boot"}
            use_stdio = interactive_linux and not windows and not args.dry_run
            phase_markers = (
                phase.interactive_markers
                if use_stdio and phase.interactive_markers is not None
                else phase.default_markers
            )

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
                live_efi_disk=phase_live_efi,
                boot_from_cdrom=phase.boot_from_cdrom,
                snapshot=not persist_overlay,
                serial_stdio=use_stdio,
            )

            if args.dry_run:
                phase_results.append(
                    {
                        "phase": phase.name,
                        "executed": False,
                        "verified": False,
                        "required_markers": list(phase_markers),
                        "matched_markers": [],
                        "missing_markers": list(phase_markers),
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
                        "required_markers": list(phase_markers),
                        "matched_markers": [],
                        "missing_markers": list(phase_markers),
                    }
                )
                prior_ok = False
                continue

            if (
                phase.name == "linux_install_handoff"
                and use_stdio
                and expected_recovery_run_id is None
            ):
                reason = "trusted_recovery_run_id_unavailable"
                phase_results.append(
                    {
                        "phase": phase.name,
                        "executed": False,
                        "verified": False,
                        "skip_reason": reason,
                        "required_markers": list(phase_markers),
                        "matched_markers": [],
                        "missing_markers": [reason],
                    }
                )
                prior_ok = False
                continue

            if phase_requires_interactive_driver(phase, interactive_linux=use_stdio):
                phase_results.append(
                    {
                        "phase": phase.name,
                        "executed": False,
                        "verified": False,
                        "skip_reason": "interactive_rollback_driver_required",
                        "required_markers": list(phase_markers),
                        "matched_markers": [],
                        "missing_markers": ["interactive_rollback_driver_required"],
                    }
                )
                prior_ok = False
                continue

            if phase.name == "uninstall_and_rollback" and (
                not isinstance(expected_recovery_run_id, str)
                or not RECOVERY_ID_RE.fullmatch(expected_recovery_run_id)
            ):
                reason = "trusted_recovery_run_id_unavailable"
                phase_results.append(
                    {
                        "phase": phase.name,
                        "executed": False,
                        "verified": False,
                        "skip_reason": reason,
                        "required_markers": list(phase_markers),
                        "matched_markers": [],
                        "missing_markers": [reason],
                    }
                )
                prior_ok = False
                continue

            phase_started = time.monotonic()
            matched_all = False
            matched: list[str] = []
            missing = list(phase_markers)
            qmp_error: str | None = None
            driver_info: dict[str, Any] = {}
            screendump_path: str | None = None

            if phase.name == "update_and_reboot" and use_stdio:
                # Two-boot sequence: (1) apply real package upgrade and power off cleanly,
                # (2) boot natively a second time to verify changed boot_id + version persistence.
                apply_log = evidence_dir / "update_apply-serial.log"
                apply_log.unlink(missing_ok=True)
                apply_sock = tmp_dir / "update_apply-qmp.sock"
                apply_cmd = build_phase_qemu_command(
                    overlay=overlay,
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
                    )
                    apply_console = SerialConsole(apply_proc, apply_log)
                    try:
                        with windows_monitor(apply_sock) as apply_monitor:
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
                                    "update_exit_code": apply_info.get("update_exit_code"),
                                    "version_changed": bool(pkg_b and pkg_a and pkg_b != pkg_a),
                                }
                            )
                            confirm_guest_shutdown(apply_proc, apply_monitor)
                            apply_ok = True
                    except (HarnessError, OSError, ValueError, TimeoutError, subprocess.TimeoutExpired) as exc:
                        qmp_error = f"{type(exc).__name__}: {exc}"
                        missing.append("linux_guest_shutdown_event")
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
                            "guest_shutdown_event_verified": False,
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
                }
                proc = subprocess.Popen(cmd, **popen_kwargs)
                console = SerialConsole(proc, serial_log) if use_stdio else None
                shutdown_event = None
                exited_before_shutdown = False
                try:
                    with windows_monitor(qmp_socket) as monitor:
                        if use_stdio and console is not None:
                            driver_phase = (
                                "update_verify" if phase.name == "update_and_reboot" else phase.name
                            )
                            driver_info = _drive_linux_phase(
                                phase_name=driver_phase,
                                console=console,
                                distro=args.distro,
                                run_id=run_id,
                                expected_recovery_run_id=expected_recovery_run_id,
                                linux_user=linux_user,
                                linux_password=linux_password,
                                timeout_s=args.phase_timeout_seconds,
                                previous_boot_id=first_boot_id,
                                expected_root_uuid=installed_root_uuid,
                                pkg_before=update_evidence.get("pkg_before"),
                                pkg_after=update_evidence.get("pkg_after"),
                            )
                            if phase.name == "installed_linux_boot":
                                installed_root_uuid = driver_info.get("root_uuid")
                                first_boot_id = driver_info.get("boot_id")
                            (
                                phase_markers,
                                matched_all,
                                matched,
                                missing,
                            ) = collect_phase_marker_evidence(
                                serial_log,
                                phase,
                                interactive_linux=True,
                                timeout_seconds=0,
                                proc=proc,
                            )
                            if not matched_all:
                                raise HarnessError(f"Interactive phase markers missing: {missing}")
                            shutdown_event = confirm_guest_shutdown(proc, monitor)
                        else:
                            (
                                phase_markers,
                                matched_all,
                                matched,
                                missing,
                            ) = collect_phase_marker_evidence(
                                serial_log,
                                phase,
                                interactive_linux=False,
                                timeout_seconds=args.phase_timeout_seconds,
                                proc=proc,
                                require_windows_integrity=windows,
                            )
                            exited_before_shutdown = proc.poll() is not None
                            if windows and matched_all:
                                shutdown_event = confirm_windows_shutdown(proc, monitor)
                                phase_id = "baseline" if phase.name == "base_windows_boot" else "return"
                                lines = serial_log.read_text(encoding="utf-8", errors="replace").splitlines()
                                request = f"GASLUX_SHUTDOWN_REQUEST={phase_id}"
                                if (lines.count(request) != 1
                                        or lines.index(request) <= lines.index(phase.default_markers[0])
                                        or any(line.startswith("GASLUX_COLLECTOR_ERROR=") for line in lines)):
                                    raise HarnessError("Missing or failed guest shutdown request")
                            elif not windows and matched_all:
                                if exited_before_shutdown:
                                    raise HarnessError(
                                        "Guest exited before shutdown event verification"
                                    )
                                shutdown_event = request_and_confirm_linux_shutdown(proc, monitor)
                        if not matched_all:
                            dump = evidence_dir / f"{phase.name}-failure.ppm"
                            if qmp_screendump(monitor, dump):
                                screendump_path = str(dump)
                except (HarnessError, OSError, ValueError, TimeoutError, subprocess.TimeoutExpired) as exc:
                    qmp_error = f"{type(exc).__name__}: {exc}"
                    matched_all = False
                    missing.append(
                        "windows_guest_shutdown_event" if windows else "linux_guest_shutdown_event"
                    )
                finally:
                    if console is not None:
                        console.close()
                    _terminate_process(proc)
                stderr_size = stderr.seek(0, os.SEEK_END)
                stderr.seek(max(0, stderr_size - 4000))
                stderr_tail = stderr.read().decode("utf-8", errors="replace")[-1000:]

            guest_ok = windows and matched_all and shutdown_event is not None
            offline_error = None
            if guest_ok:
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
                diagnosis = "windows_shutdown_failed"
            elif "linux_guest_shutdown_event" in missing:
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
                        "guest_boot_verified": all(m in matched for m in phase_markers),
                        "guest_shutdown_event_verified": guest_ok,
                        "qmp_shutdown_event": shutdown_event,
                        "offline_bcd_sha256": offline.get(phase.name),
                        "offline_error": offline_error,
                    } if windows else {}),
                    **({"guest_shutdown_event_verified": matched_all and shutdown_event is not None,
                        "qmp_shutdown_event": shutdown_event,
                        "driver_info": driver_info} if not windows else {}),
                    "exit_code": proc.returncode,
                    "elapsed_seconds": elapsed_seconds,
                    "required_markers": list(phase_markers),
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
                rollback_driver_evidence = {
                    "expected_recovery_run_id_supplied": expected_recovery_run_id is not None,
                    "efi_removed": driver_info.get("efi_removed", False),
                    "win_entry_ok": driver_info.get("win_entry_ok", False),
                    "rollback_exit_code": driver_info.get("rollback_exit_code"),
                    "driver_checks_verified": bool(
                        driver_info.get("efi_removed")
                        and driver_info.get("win_entry_ok")
                        and driver_info.get("rollback_exit_code") == "0"
                    ),
                }
                if rollback_driver_evidence["driver_checks_verified"] and interactive_linux:
                    # AC6: Independent post-uninstall Windows boot verification.
                    pu_log = evidence_dir / "post_uninstall_windows_boot-serial.log"
                    pu_sock = tmp_dir / "post_uninstall_windows_boot-qmp.sock"
                    pu_ok = False
                    pu_error: str | None = None
                    pu_bcd: str | None = None
                    pu_proc: subprocess.Popen[Any] | None = None
                    try:
                        pu_log.unlink(missing_ok=True)
                        pu_cmd = build_phase_qemu_command(
                            overlay=overlay,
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
                        )
                        with tempfile.TemporaryFile(dir=tmp_dir) as pu_stderr:
                            pu_proc = subprocess.Popen(
                                pu_cmd, stdout=subprocess.DEVNULL, stderr=pu_stderr, text=True
                            )
                            with windows_monitor(pu_sock) as pu_monitor:
                                matched_pu, _, pu_missing = wait_for_serial_markers(
                                    pu_log,
                                    ("GASLUX_WINDOWS_UNINSTALL_OK",),
                                    timeout_seconds=args.phase_timeout_seconds,
                                    proc=pu_proc,
                                    require_windows_integrity=True,
                                )
                                if not matched_pu:
                                    raise HarnessError(f"Post-uninstall Windows markers missing: {pu_missing}")
                                confirm_windows_shutdown(pu_proc, pu_monitor)
                                pu_hashes = guest_seed.parse_windows_integrity_markers(
                                    pu_log.read_text(encoding="utf-8", errors="replace")
                                )
                                pu_bcd = offline_bcd(overlay, pu_hashes["esp"])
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
                                pu_geom_ok, pu_geom_errs = guest_seed.verify_windows_geometry(base_text, pu_text)
                                if not all(pu_flags.values()) or not pu_geom_ok:
                                    raise HarnessError(
                                        f"Post-uninstall integrity/geometry mismatch: flags={pu_flags} geom={pu_geom_errs}"
                                    )
                                pu_ok = True
                    except Exception as exc:
                        pu_ok = False
                        pu_error = f"{type(exc).__name__}: {exc}"
                    finally:
                        if pu_proc is not None:
                            try:
                                    _terminate_process(pu_proc)
                            except Exception as exc:
                                    pu_ok = False
                                    if pu_error is None:
                                        pu_error = f"{type(exc).__name__}: {exc}"
                    post_uninstall_result = {
                        "verified": pu_ok,
                        "offline_bcd_sha256": pu_bcd,
                        "serial_log": str(pu_log),
                        "error": pu_error,
                    }
                    if not pu_ok:
                        invalidate_rollback_phase_after_windows_failure(
                            phase_results[-1], post_uninstall_result
                        )
                        prior_ok = False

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
            geometry_verified, _ = guest_seed.verify_windows_geometry(base_text, ret_text)

        post_uninstall_verified = bool(
            not args.dry_run
            and rollback_driver_evidence.get("driver_checks_verified")
            and post_uninstall_result is not None
            and post_uninstall_result.get("verified")
            and all(integrity_flags.values())
            and geometry_verified
        )
        all_phases_ok = (not args.dry_run) and all(item["verified"] for item in phase_results)
        full_verified = (
            all_phases_ok
            and all(integrity_flags.values())
            and geometry_verified
            and bool(update_evidence.get("verified"))
            and post_uninstall_verified
        )
        receipt = {
            "schema": "gaslux-vm-lifecycle-receipt-v1",
            "run_id": run_id,
            "distro": args.distro,
            "os_release_id": guest_seed.expected_os_release_id(args.distro),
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
            "installed_root_uuid": installed_root_uuid,
            "first_boot_id": first_boot_id,
            "post_update_boot_id": post_update_boot_id,
            "windows_integrity_verified": integrity_flags,
            "windows_geometry_verified": geometry_verified,
            "windows_baseline_hashes": baseline_hashes,
            "windows_return_hashes": return_hashes,
            "update_evidence": update_evidence,
            "rollback_driver_evidence": rollback_driver_evidence,
            "rollback_end_to_end_verified": post_uninstall_verified,
            "post_uninstall_windows_boot": post_uninstall_result,
            "post_uninstall_windows_verified": post_uninstall_verified,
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
    parser.add_argument("--linux-user", default="gaslux")
    parser.add_argument("--linux-password", default="")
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
