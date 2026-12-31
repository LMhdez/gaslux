#!/usr/bin/env python3
"""Disposable QEMU boot-probe harness for Gaslux VM matrix testing.

Safety invariants (per AGENTS.md):
- Refuses /dev/* paths and non-regular overlay files; never touches physical disks.
- Hard-rejects unsupported firmware/distro combinations (e.g. bazzite + bios-mbr).
- Runs QEMU with -snapshot and a disposable copy of OVMF_VARS so host/base files are never mutated.
- Emits an honest receipt: running a timed boot probe and capturing a screenshot is NOT proof of
  Windows desktop login, Linux dual-boot, update persistence, uninstall, or rollback.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time
from typing import Any

SUPPORTED_FIRMWARES = ("uefi-gpt", "bios-mbr")
DEFAULT_OVMF_CODE_CANDIDATES = (
    "/usr/share/OVMF/OVMF_CODE_4M.fd",
    "/usr/share/OVMF/OVMF_CODE.fd",
)
DEFAULT_OVMF_VARS_CANDIDATES = (
    "/usr/share/OVMF/OVMF_VARS_4M.fd",
    "/usr/share/OVMF/OVMF_VARS.fd",
)


class HarnessError(ValueError):
    """Raised when safety or configuration checks fail closed."""

    def __init__(self, message: str = "", *, code: str | None = None) -> None:
        super().__init__(message)
        self.code = code


def validate_compatibility(distro: str, firmware: str) -> None:
    if firmware not in SUPPORTED_FIRMWARES:
        raise HarnessError(f"Unsupported firmware adapter: {firmware!r}")
    if distro == "bazzite" and firmware == "bios-mbr":
        raise HarnessError(
            "REJECTED_UNSUPPORTED_COMBINATION: Bazzite is UEFI/GPT only; BIOS/CSM and MBR are rejected."
        )


def validate_overlay_path(overlay: Path) -> None:
    raw = str(overlay)
    if raw.startswith("/dev/"):
        raise HarnessError(f"Refusing block/device path as overlay: {raw}")
    if not overlay.exists():
        raise HarnessError(f"Overlay file does not exist: {raw}")
    mode = overlay.stat().st_mode
    if not stat.S_ISREG(mode):
        raise HarnessError(f"Overlay path is not a regular file: {raw}")


def probe_kvm_available() -> tuple[bool, str | None]:
    kvm = Path("/dev/kvm")
    if not kvm.exists():
        return False, "FileNotFoundError: /dev/kvm does not exist"
    try:
        fd = os.open(kvm, os.O_RDWR)
    except OSError as exc:
        return False, f"{type(exc).__name__}: {exc}"
    else:
        os.close(fd)
        return True, None


def detect_kvm_available() -> bool:
    return probe_kvm_available()[0]


def find_ovmf_file(explicit: str | None, candidates: tuple[str, ...], label: str) -> Path:
    if explicit:
        path = Path(explicit)
        if not path.is_file():
            raise HarnessError(f"{label} file not found: {path}")
        return path
    for candidate in candidates:
        path = Path(candidate)
        if path.is_file():
            return path
    raise HarnessError(f"Unable to locate {label} in {candidates}")


def verify_ovmf_pair(code: Path, vars_image: Path) -> None:
    """Refuse a CODE/VARS pair from different OVMF builds.

    OVMF maps the writable variable store at the end of the CODE image, so the
    code and the vars template must come from the same build (4 MiB with 4 MiB,
    Secure Boot with Secure Boot). A mixed pair gives the guest a variable store
    the code does not describe, and runtime writes then fail or fault.
    """
    for image, label in ((code, "OVMF code"), (vars_image, "OVMF vars")):
        if image.is_symlink() or not image.is_file():
            raise HarnessError(f"{label} must be a regular file: {image}")
        if image.stat().st_size % 4096:
            raise HarnessError(f"{label} is not a whole number of 4 KiB pages: {image}")

    def variant(path: Path) -> tuple[bool, bool]:
        name = path.name.lower()
        return ("4m" in name, "secboot" in name)

    if variant(code) != variant(vars_image):
        raise HarnessError(
            "OVMF code and vars images come from different builds: "
            f"{code.name} with {vars_image.name}"
        )


def build_qemu_command(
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
) -> list[str]:
    accel = "kvm" if kvm_available else "tcg,thread=multi"
    # Windows 11 24H2 (LTSC 2024) requires SSE4.2, POPCNT and CMPXCHG16B; bare qemu64 resets early.
    cpu_model = "host" if kvm_available else "max"

    cmd: list[str] = [
        "qemu-system-x86_64",
        "-name",
        f"gaslux-probe-{firmware}",
        "-accel",
        accel,
        "-cpu",
        cpu_model,
        "-smp",
        str(cpus),
        "-m",
        str(memory_mb),
        "-no-reboot",
        "-snapshot",
        "-display",
        "none",
        "-vga",
        "std",
        "-monitor",
        "none",
        "-serial",
        f"file:{serial_log}",
    ]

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
    else:
        cmd.extend(
            [
                "-machine",
                "pc",
                "-drive",
                f"if=ide,index=0,media=disk,format=qcow2,file={overlay}",
            ]
        )

    if qmp_socket is not None:
        cmd.extend(["-qmp", f"unix:{qmp_socket},server,nowait"])

    return cmd


def qmp_send(sock_path: Path, commands: list[dict[str, Any]], timeout: float = 10.0) -> list[dict[str, Any]]:
    responses: list[dict[str, Any]] = []
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        sock.connect(str(sock_path))
        reader = sock.makefile("r", encoding="utf-8", errors="replace")
        # Read QMP greeting
        _ = reader.readline()
        # Negotiate capabilities
        sock.sendall((json.dumps({"execute": "qmp_capabilities"}) + "\n").encode("utf-8"))
        responses.append(json.loads(reader.readline() or "{}"))
        for payload in commands:
            sock.sendall((json.dumps(payload) + "\n").encode("utf-8"))
            line = reader.readline()
            responses.append(json.loads(line) if line else {})
    return responses


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def run_harness(args: argparse.Namespace) -> dict[str, Any]:
    validate_compatibility(args.distro, args.firmware)
    overlay = Path(args.overlay)
    if not args.dry_run:
        validate_overlay_path(overlay)
    elif str(overlay).startswith("/dev/"):
        raise HarnessError(f"Refusing block/device path as overlay: {overlay}")

    if args.force_tcg:
        kvm_available, kvm_probe_error = False, "forced_tcg"
    else:
        kvm_available, kvm_probe_error = probe_kvm_available()
    serial_log = Path(args.serial_log)
    serial_log.parent.mkdir(parents=True, exist_ok=True)
    receipt_path = Path(args.receipt)
    receipt_path.parent.mkdir(parents=True, exist_ok=True)

    screenshot_path = Path(args.screendump) if args.screendump else None
    if screenshot_path:
        screenshot_path.parent.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="gaslux-qemu-") as tmp:
        tmp_dir = Path(tmp)
        ovmf_code: Path | None = None
        ovmf_vars_copy: Path | None = None
        qmp_socket = tmp_dir / "qmp.sock" if (screenshot_path or not args.dry_run) else None

        if args.firmware == "uefi-gpt":
            if args.dry_run:
                ovmf_code = Path(args.ovmf_code or DEFAULT_OVMF_CODE_CANDIDATES[0])
                ovmf_vars_copy = tmp_dir / "OVMF_VARS.fd"
            else:
                ovmf_code = find_ovmf_file(args.ovmf_code, DEFAULT_OVMF_CODE_CANDIDATES, "OVMF_CODE")
                src_vars = find_ovmf_file(args.ovmf_vars, DEFAULT_OVMF_VARS_CANDIDATES, "OVMF_VARS")
                verify_ovmf_pair(ovmf_code, src_vars)
                ovmf_vars_copy = tmp_dir / "OVMF_VARS.fd"
                shutil.copy2(src_vars, ovmf_vars_copy)

        cmd = build_qemu_command(
            overlay=overlay,
            firmware=args.firmware,
            kvm_available=kvm_available,
            memory_mb=args.memory_mb,
            cpus=args.cpus,
            serial_log=serial_log,
            ovmf_code=ovmf_code,
            ovmf_vars_copy=ovmf_vars_copy,
            qmp_socket=qmp_socket,
        )

        if args.dry_run:
            receipt: dict[str, Any] = {
                "schema": "gaslux-vm-boot-receipt-v1",
                "distro": args.distro,
                "firmware": args.firmware,
                "status": "dry_run_command_validated",
                "qemu_invoked": False,
                "qemu_accel": "kvm" if kvm_available else "tcg",
                "qemu_command": cmd,
                "snapshot_enforced": "-snapshot" in cmd,
                "physical_disk_touched": False,
                "boot_verified": False,
                "release_eligible": False,
            }
            receipt_path.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            return receipt

        start = time.monotonic()
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        timed_out = False
        screenshot_captured = False
        screenshot_bytes = 0
        screenshot_sha256: str | None = None
        qmp_error: str | None = None

        try:
            deadline = start + args.timeout_seconds
            next_shot = start + max(5, args.screenshot_interval)
            screenshots_taken = 0
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    break
                if screenshot_path and qmp_socket and qmp_socket.exists() and time.monotonic() >= next_shot:
                    try:
                        qmp_send(
                            qmp_socket,
                            [{"execute": "screendump", "arguments": {"filename": str(screenshot_path)}}],
                            timeout=10.0,
                        )
                        if screenshot_path.is_file() and screenshot_path.stat().st_size > 0:
                            screenshots_taken += 1
                    except Exception as exc:  # noqa: BLE001
                        qmp_error = f"{type(exc).__name__}: {exc}"
                    next_shot = time.monotonic() + max(5, args.screenshot_interval)
                time.sleep(1.0)
            else:
                timed_out = True

            if proc.poll() is None and qmp_socket and qmp_socket.exists():
                qmp_cmds: list[dict[str, Any]] = []
                if screenshot_path:
                    qmp_cmds.append({"execute": "screendump", "arguments": {"filename": str(screenshot_path)}})
                qmp_cmds.append({"execute": "quit"})
                try:
                    qmp_send(qmp_socket, qmp_cmds, timeout=15.0)
                    if screenshot_path and screenshot_path.is_file() and screenshot_path.stat().st_size > 0:
                        screenshots_taken += 1
                except Exception as exc:  # noqa: BLE001
                    qmp_error = f"{type(exc).__name__}: {exc}"

            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)
        finally:
            stderr_tail = ""
            if proc.stderr:
                try:
                    stderr_tail = proc.stderr.read()[-1000:]
                except Exception:  # noqa: BLE001
                    stderr_tail = ""

        elapsed = round(time.monotonic() - start, 2)
        serial_bytes = serial_log.stat().st_size if serial_log.exists() else 0
        if screenshot_path and screenshot_path.is_file():
            screenshot_bytes = screenshot_path.stat().st_size
            screenshot_captured = screenshot_bytes > 0
            if screenshot_captured:
                screenshot_sha256 = sha256_file(screenshot_path)

        if timed_out:
            status = "boot_probe_ran_unverified_desktop"
        elif proc.returncode == 0:
            status = "boot_probe_exited_early_reset"
        else:
            status = "boot_probe_qemu_exited_nonzero"
        receipt = {
            "schema": "gaslux-vm-boot-receipt-v1",
            "distro": args.distro,
            "firmware": args.firmware,
            "status": status,
            "qemu_invoked": True,
            "qemu_accel": "kvm" if kvm_available else "tcg",
            "qemu_cpu_model": "host" if kvm_available else "max",
            "kvm_probe_error": kvm_probe_error,
            "snapshot_enforced": True,
            "timeout_seconds": args.timeout_seconds,
            "timed_out_as_expected": timed_out,
            "exit_code": proc.returncode,
            "elapsed_seconds": elapsed,
            "serial_log_bytes": serial_bytes,
            "screenshot_captured": screenshot_captured,
            "screenshots_captured_count": screenshots_taken,
            "screenshot_bytes": screenshot_bytes,
            "screenshot_sha256": screenshot_sha256,
            "qmp_error": qmp_error,
            "stderr_tail": stderr_tail.strip(),
            "physical_disk_touched": False,
            "boot_verified": False,
            "release_eligible": False,
        }
        receipt_path.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        return receipt


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Disposable QEMU boot-probe harness for Gaslux.")
    parser.add_argument("--overlay", required=True, help="Path to disposable QCOW2 overlay file.")
    parser.add_argument("--firmware", required=True, choices=SUPPORTED_FIRMWARES)
    parser.add_argument("--distro", required=True)
    parser.add_argument("--ovmf-code", default=None)
    parser.add_argument("--ovmf-vars", default=None)
    parser.add_argument("--serial-log", required=True)
    parser.add_argument("--screendump", default=None)
    parser.add_argument("--receipt", required=True)
    parser.add_argument("--timeout-seconds", type=int, default=120)
    parser.add_argument("--screenshot-interval", type=int, default=20)
    parser.add_argument("--memory-mb", type=int, default=4096)
    parser.add_argument("--cpus", type=int, default=2)
    parser.add_argument("--force-tcg", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    try:
        args = parse_args(argv)
        receipt = run_harness(args)
        print(json.dumps(receipt, sort_keys=True))
        return 0
    except HarnessError as exc:
        print(json.dumps({"error": str(exc)}, sort_keys=True), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
