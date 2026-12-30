#!/usr/bin/env python3
"""Secret-free host probe for the QEMU controller and the pre-Linux cut.

The probe drives one disposable live Linux guest twice under QEMU TCG:

1. Source guest: a disposable GPT EFI bootstrap disk built from the verified
   live ISO boots the ISO kernel and initrd with console=ttyS0 (timeout 0, no
   menu, noprompt) over a plain QCOW2 overlay. The probe proves that QMP, VNC and the SSH
   hostfwd belong to the launched QEMU process, waits for the kernel and the
   login prompt on the serial console, logs in on that serial console and types
   a real systemctl poweroff (the VNC text console and ACPI are only the
   alternatives), and requires QEMU exit 0.
2. Offline cut: overlay, backing chain and OVMF_VARS are copied into a private
   checkpoint directory and a canonical manifest is verified.
3. Child guest: the child overlay of the checkpoint copy boots with the live
   ISO and bootstrap disk attached only because the checkpoint verified first.

No secret, no product code, no Windows media and no physical disk is used. The
probe reports only what it proved; a guest login and product installation are
out of scope and reported as unverified.
"""
from __future__ import annotations

import contextlib
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import threading
import time
from typing import Any

TOOLS_DIR = Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import gaslux_qemu_checkpoint_controller as controller  # noqa: E402
from gaslux_vm_boot_harness import HarnessError  # noqa: E402
import gaslux_vm_lifecycle_runner as lifecycle  # noqa: E402

PROBE_SCHEMA = "gaslux-qemu-controller-probe-v1"
# A casper live guest waits for ENTER ("remove the installation medium") on
# shutdown; noprompt lets the verified shutdown finish without a key press.
LIVE_BOOT_EXTRA_ARGS = "noprompt"
KERNEL_MARKER = "Linux version"
LOGIN_MARKER = "linux login:"
BOOT_GRACE_SECONDS = 10.0
BOOT_TIMEOUT_SECONDS = 120.0
LOGIN_TIMEOUT_SECONDS = 300.0
OVMF_CODE_CANDIDATES = (
    "/usr/share/OVMF/OVMF_CODE_4M.fd",
    "/usr/share/OVMF/OVMF_CODE.fd",
    "/usr/share/edk2/ovmf/OVMF_CODE.fd",
)
OVMF_VARS_CANDIDATES = (
    "/usr/share/OVMF/OVMF_VARS_4M.fd",
    "/usr/share/OVMF/OVMF_VARS.fd",
    "/usr/share/edk2/ovmf/OVMF_VARS.fd",
)


def _find_ovmf(candidates: tuple[str, ...], label: str) -> Path:
    for candidate in candidates:
        path = Path(candidate)
        if path.is_file():
            return path
    raise controller.CheckpointError("ovmf_missing", label)


def _run(argv: list[str]) -> None:
    subprocess.run(argv, check=True, stdout=subprocess.DEVNULL)


@contextlib.contextmanager
def _quiet_fd_stdout():
    """Send child-process stdout to /dev/null; the probe JSON owns stdout.

    sgdisk and mkfs print to file descriptor 1 directly, so redirect_stdout
    cannot stop them. The workflow tees stdout into evidence-probe.json, which
    must hold only the probe receipt.
    """
    sys.stdout.flush()
    saved = os.dup(1)
    devnull = os.open(os.devnull, os.O_WRONLY)
    try:
        os.dup2(devnull, 1)
        yield
    finally:
        os.dup2(saved, 1)
        os.close(devnull)
        os.close(saved)


def _boot_argv(*, overlay: Path, iso: Path, live_efi: Path, serial_socket: Path,
               ovmf_code: Path, ovmf_vars: Path, qmp, vnc, ssh,
               accel: str = "tcg") -> list[str]:
    return [
        "qemu-system-x86_64",
        "-name", "gaslux-controller-probe",
        "-accel", "kvm" if accel == "kvm" else "tcg,thread=multi",
        "-cpu", "host" if accel == "kvm" else "max",
        "-smp", "2",
        "-m", "4096",
        "-machine", "q35",
        "-vga", "std",
        "-monitor", "none",
        "-drive", f"if=pflash,format=raw,readonly=on,file={ovmf_code}",
        "-drive", f"if=pflash,format=raw,file={ovmf_vars}",
        "-drive", f"if=none,id=osdisk,file={overlay},format=qcow2",
        "-device", "ide-hd,drive=osdisk,bus=ide.0,bootindex=3",
        # The disposable bootstrap disk carries GRUB and a grub.cfg that boots
        # the verified ISO kernel with console=ttyS0 and timeout 0. Its writes
        # are discarded; the OS overlay above is the only persisted disk.
        "-drive", f"if=none,id=liveefi,file={live_efi},format=raw,snapshot=on",
        "-device", "ide-hd,drive=liveefi,bus=ide.3,bootindex=1",
        "-drive", f"if=none,id=installiso,file={iso},media=cdrom,readonly=on",
        "-device", "ide-cd,drive=installiso,bus=ide.1,bootindex=2",
        # The serial port is the guest console (console=ttyS0). It is a socket
        # that the probe tees to the evidence log and writes the console login
        # and the poweroff command into after the login prompt appears.
        "-chardev", f"socket,id=serial0,path={serial_socket},server=on,wait=off",
        "-serial", "chardev:serial0",
        *qmp.qemu_args(),
        *vnc.qemu_args(),
        *ssh.qemu_args(),
    ]


def _serial_tail(path: Path, limit: int = 1500) -> str:
    try:
        data = Path(path).read_bytes()
    except OSError:
        return "(no serial log)"
    return data[-limit:].decode("utf-8", errors="replace")


def _serial_text(path: Path) -> str:
    try:
        return Path(path).read_bytes().decode("utf-8", errors="replace")
    except OSError:
        return ""


def _serial_connect(socket_path: Path, *, timeout: float = 30.0) -> socket.socket:
    """Connect to the guest serial chardev socket the launched QEMU owns."""
    deadline = time.monotonic() + timeout
    while True:
        client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            client.connect(str(socket_path))
            return client
        except (FileNotFoundError, ConnectionRefusedError) as exc:
            client.close()
            if time.monotonic() >= deadline:
                raise controller.CheckpointError(
                    "serial_socket_unavailable", str(socket_path)) from exc
            time.sleep(0.2)


def _tee_serial(client: socket.socket, log_path: Path, stop: threading.Event) -> None:
    """Copy every serial byte to the evidence log; the log decides nothing."""
    client.settimeout(0.5)
    with open(log_path, "ab", buffering=0) as log:
        while not stop.is_set():
            try:
                data = client.recv(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            if not data:
                break
            log.write(data)


def _wait_for_kernel(serial: Path, *, timeout: float = BOOT_TIMEOUT_SECONDS,
                     grace_seconds: float = BOOT_GRACE_SECONDS,
                     poll_seconds: float = 5.0, on_poll=None,
                     clock=time.monotonic, sleep=time.sleep) -> dict[str, Any]:
    """Wait for the kernel on the serial console. No key is sent.

    The bootstrap grub.cfg boots the ISO kernel with timeout 0 and
    console=ttyS0, so no input reaches the guest during the wait. No kernel
    inside timeout_seconds fails closed as guest_boot_timeout, which means no
    shutdown and no cut.
    """
    deadline = clock() + timeout
    polls = 0
    if grace_seconds > 0:
        sleep(grace_seconds)
    while True:
        if KERNEL_MARKER in _serial_text(serial):
            return {"kernel_seen": True, "enter_attempts": 0}
        if clock() >= deadline:
            raise controller.CheckpointError(
                "guest_boot_timeout",
                f"no {KERNEL_MARKER!r} on the serial console in {int(timeout)}s")
        polls += 1
        if on_poll is not None:
            on_poll(polls)
        sleep(poll_seconds)


def _wait_for_login(serial: Path, *, timeout: float = LOGIN_TIMEOUT_SECONDS,
                    poll_seconds: float = 5.0,
                    clock=time.monotonic, sleep=time.sleep,
                    login_marker: str = LOGIN_MARKER) -> dict[str, Any]:
    """Wait for the guest login prompt on the serial console.

    The poweroff keys are typed only after this prompt. A guest without it is
    reported as not proven and only gets the ACPI alternative.
    """
    deadline = clock() + timeout
    while True:
        if login_marker in _serial_text(serial):
            return {"login_prompt_seen": True}
        if clock() >= deadline:
            return {"login_prompt_seen": False}
        sleep(poll_seconds)


def _screen_dump(monitor, path: Path) -> bool:
    """Save one host-side screen image as evidence; it decides nothing."""
    try:
        controller.qmp_send(monitor[0], monitor[1], "screendump",
                            {"filename": str(path)})
    except (controller.CheckpointError, OSError):
        return False
    return path.is_file()


def _prove_and_shut_down(*, argv: list[str], qmp, vnc, ssh,
                         serial: Path, serial_socket: Path,
                         frames_dir: Path, frame_prefix: str,
                         ready_for_acpi: str | None = None, accel: str = "tcg",
                         checkpoint_id: str | None = None, resume: bool = False) -> dict[str, Any]:
    """Launch one QEMU, prove all three endpoints, then require a clean poweroff.

    No key is sent during the RFB handshake. The probe waits for the kernel and
    the login prompt on the serial console without typing. Only after the login
    prompt does it log in on ttyS0 and send the normal poweroff command. A guest
    without a usable serial login prompt falls back to the VNC text console,
    and ACPI stays the last alternative. A guest that never stops fails closed
    as guest_clean_shutdown_unverified with no cut.
    """
    progress = lifecycle.LifecycleProgress(stream=sys.stderr)
    progress.accel = accel
    progress.phase = f"{frame_prefix}_qmp"
    progress.serial = serial
    progress.checkpoint = checkpoint_id
    reporter = threading.Thread(target=progress.heartbeat, daemon=True)
    stderr = subprocess.PIPE
    proc = subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=stderr)
    stages: dict[str, Any] = {}
    stop_serial = threading.Event()
    serial_client = None
    serial_reader = None
    reporter.start()
    try:
        identity = controller.read_process_identity(proc.pid)
        with controller.qmp_connect(qmp, identity, timeout=120) as monitor:
            enabled = controller.qmp_send(*monitor, "query-kvm")["return"]["enabled"]
            if enabled is not (accel == "kvm"):
                raise controller.CheckpointError("probe_acceleration_mismatch")
            progress.accel_confirmed = True
            vnc_info = controller.verify_vnc_peer(vnc, identity, timeout=30)
            ssh_inode = controller.verify_ssh_forward_owner(ssh, identity)
            if vnc.kind != "unix":
                raise controller.CheckpointError("vnc_kind_invalid", vnc.kind)
            serial_client = _serial_connect(serial_socket)
            serial_reader = threading.Thread(
                target=_tee_serial, args=(serial_client, serial, stop_serial),
                name="probe-serial-tee", daemon=True)
            serial_reader.start()
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
                client.connect(vnc.address)
                handshake = controller.vnc_console_client(client, timeout=30)

                poll_seconds = 1.0 if resume else 5.0

                def dump_poll(count: int) -> None:
                    if count % int(60 / poll_seconds) == 0:
                        _screen_dump(
                            monitor,
                            frames_dir / f"{frame_prefix}-boot-{count:03d}.ppm")

                progress.advance(f"{frame_prefix}_kernel", "qmp_vnc_ssh_peers_verified")
                stages["kernel"] = _wait_for_kernel(
                    serial, on_poll=dump_poll, poll_seconds=poll_seconds,
                    grace_seconds=0.0 if resume else BOOT_GRACE_SECONDS,
                )
                progress.advance(f"{frame_prefix}_guest_ready", "kernel_confirmed")
                stages["login"] = _wait_for_login(
                    serial, login_marker=ready_for_acpi or LOGIN_MARKER, poll_seconds=poll_seconds,
                )
                if ready_for_acpi and not stages["login"]["login_prompt_seen"]:
                    raise controller.CheckpointError("live_guest_not_ready_for_acpi")
                stages["booted_frame"] = _screen_dump(
                    monitor, frames_dir / f"{frame_prefix}-booted.ppm")
                console_requested = False
                if stages["login"]["login_prompt_seen"] and ready_for_acpi is None:
                    stages["serial_console"] = controller.serial_console_poweroff(
                        serial_client.sendall, lambda: _serial_text(serial))
                    console_requested = bool(
                        stages["serial_console"]["poweroff_command_sent"])
                    if not console_requested:
                        stages["console"] = controller.request_console_poweroff(
                            client, settle_seconds=10)
                        console_requested = True
                if proc.poll() is not None:
                    raise controller.CheckpointError(
                        "guest_clean_shutdown_unverified",
                        "qemu exited before the shutdown event")
                progress.advance(
                    f"{frame_prefix}_shutdown",
                    "live_guest_ready" if stages["login"]["login_prompt_seen"]
                    else "kernel_confirmed_no_login_marker",
                )
                shutdown = controller.request_clean_shutdown(
                    proc, monitor, identity,
                    timeout_seconds=240,
                    clean_shutdown_requested=console_requested,
                    acpi_fallback_after_seconds=90 if console_requested else None,
                )
                stages["acpi_fallback_used"] = bool(shutdown.get("acpi_fallback_used"))
                _screen_dump(monitor, frames_dir / f"{frame_prefix}-final.ppm")
        rc = proc.wait(timeout=60)
        if rc != 0:
            raise controller.CheckpointError("shutdown_exit_nonzero", str(rc))
        progress.emit("finished", result="guest_shutdown_verified")
        return {
            "identity": identity,
            "vnc": vnc_info,
            "ssh_inode": ssh_inode,
            "handshake": handshake,
            "stages": stages,
        }
    except controller.CheckpointError as exc:
        progress.emit("failed", reason=exc.reason)
        print(f"GASLUX_PROBE_GUEST_FAILURE: {exc} stages={json.dumps(stages, sort_keys=True)}",
              file=sys.stderr)
        print("GASLUX_PROBE_SERIAL_TAIL:\n" + _serial_tail(serial), file=sys.stderr)
        raise
    finally:
        progress.stop.set()
        reporter.join()
        stop_serial.set()
        if serial_client is not None:
            serial_client.close()
        if serial_reader is not None:
            serial_reader.join(timeout=5)
        if proc.poll() is None:
            proc.kill()
        proc.wait(timeout=30)
        if proc.stderr is not None:
            proc.stderr.close()


def run_probe(work: Path, iso: Path, iso_sha256: str, *, distro: str = "mint",
              benchmark_started: float | None = None, benchmark_accel: str = "tcg") -> dict[str, Any]:
    """Run the full secret-free probe and return its receipt."""
    started = time.monotonic()
    if benchmark_accel not in {"tcg", "kvm"} or (benchmark_started is None and benchmark_accel != "tcg"):
        raise controller.CheckpointError("probe_invalid_benchmark_acceleration")
    if benchmark_accel == "kvm" and not lifecycle.boot_harness.detect_kvm_available():
        raise controller.CheckpointError("probe_benchmark_kvm_unavailable")
    login_marker = "zorin login:" if distro == "zorin" else LOGIN_MARKER
    # In the matched KVM benchmark both cold and warm runs use exactly the
    # same guest readiness and clean-shutdown protocol.
    cold_ready = login_marker if benchmark_accel == "kvm" else None
    work = Path(work).resolve()
    controller._owned_private_dir(work, create=False)
    iso = Path(iso)
    if not iso.is_file() or iso.is_symlink():
        raise controller.CheckpointError("probe_iso_missing", str(iso))
    if controller.sha256_file(iso) != iso_sha256:
        raise controller.CheckpointError("probe_iso_sha256_mismatch", str(iso))

    run_id = f"probe-{os.environ.get('GITHUB_RUN_ID', 'local')}-{os.getpid()}"
    candidate_head = os.environ.get("GITHUB_SHA", "0" * 40).strip().lower()
    if not controller.SHA40_RE.fullmatch(candidate_head):
        raise controller.CheckpointError("probe_candidate_invalid", candidate_head)

    base = work / "base.qcow2"
    overlay = work / "overlay.qcow2"
    _run(["qemu-img", "create", "-f", "qcow2", str(base), "8G"])
    _run(["qemu-img", "create", "-f", "qcow2", "-b", str(base), "-F", "qcow2", str(overlay)])

    # Copy the firmware code into the owned workspace: the system file is
    # root-owned, and the checkpoint records a hash of an owned regular file.
    ovmf_code = work / "OVMF_CODE.fd"
    ovmf_code.write_bytes(_find_ovmf(OVMF_CODE_CANDIDATES, "OVMF_CODE").read_bytes())
    os.chmod(ovmf_code, 0o444)
    ovmf_vars = work / "OVMF_VARS.fd"
    ovmf_vars.write_bytes(_find_ovmf(OVMF_VARS_CANDIDATES, "OVMF_VARS").read_bytes())
    os.chmod(ovmf_vars, 0o600)

    keys = work / "keys"
    os.mkdir(keys, 0o700)
    host_key, host_public = controller.generate_run_host_key(keys)
    fingerprint = controller.host_key_fingerprint(host_public)
    port = controller.allocate_loopback_port()
    known_hosts = keys / "known_hosts"
    controller.write_pinned_known_hosts(known_hosts, port=port,
                                        public_key=host_public, fingerprint=fingerprint)
    ssh = controller.SshEndpoint(port=port, host_key=host_key,
                                 known_hosts=known_hosts, client_key=host_key)

    qmp = controller.QmpEndpoint(socket_path=work / "qmp.sock", workspace=work)
    vnc = controller.unix_vnc_endpoint(work, "vnc.sock")
    if (work / "qmp.sock").exists() or (work / "vnc.sock").exists():
        raise controller.CheckpointError("probe_socket_exists")

    for tool in ("grub-mkstandalone", "sgdisk", "mkfs.vfat", "mmd", "mcopy",
                 "truncate", "dd"):
        if shutil.which(tool) is None:
            raise controller.CheckpointError("live_bootstrap_tool_missing", tool)
    bootstrap_dir = work / "live-bootstrap"
    os.mkdir(bootstrap_dir, 0o700)
    with _quiet_fd_stdout():
        live_efi = lifecycle.build_live_boot_efi_disk(
            distro, iso, bootstrap_dir, extra_boot_args=LIVE_BOOT_EXTRA_ARGS)

    source_started = time.monotonic()
    first = _prove_and_shut_down(
        argv=_boot_argv(overlay=overlay, iso=iso, live_efi=live_efi,
                        serial_socket=work / "source-serial.sock",
                        ovmf_code=ovmf_code, ovmf_vars=ovmf_vars, qmp=qmp, vnc=vnc, ssh=ssh,
                        accel=benchmark_accel),
        qmp=qmp, vnc=vnc, ssh=ssh,
        serial=work / "source-serial.log",
        serial_socket=work / "source-serial.sock",
        frames_dir=work, frame_prefix="source", ready_for_acpi=cold_ready, accel=benchmark_accel,
    )
    source_seconds = time.monotonic() - source_started
    identity = first["identity"]

    checkpoint = controller.capture_pre_linux_checkpoint(
        overlay=overlay,
        checkpoint_dir=work / "pre-linux-checkpoint",
        run_id=run_id,
        candidate_head=candidate_head,
        platform="linux-live-uefi-gpt",
        distro=distro,
        iso_sha256=iso_sha256,
        ovmf_vars=ovmf_vars,
        ovmf_code=ovmf_code,
        process=identity,
        transport={
            "qmp": {
                "socket": str(qmp.socket_path),
                "peer_pid": identity.pid,
                "peer_uid": identity.uid,
                "start_time_ticks": identity.start_time_ticks,
            },
            "vnc": {**first["vnc"], "used": True},
            "ssh": {"used": True, "verified": True, "inode": first["ssh_inode"]},
        },
        source_sha256=controller.sha256_file(base),
        # The source guest shut down cleanly, so its QEMU process has exited.
        allow_exited_process=True,
    )
    def boot_child(prefix: str, *, ready_for_acpi: str | None = None,
                   resume: bool = False) -> tuple[dict, float]:
        loaded = controller.load_verified_checkpoint(checkpoint.directory)
        controller.verify_pre_linux_checkpoint(
            loaded, run_id=run_id, candidate_head=candidate_head,
            platform="linux-live-uefi-gpt", distro=distro, iso_sha256=iso_sha256,
        )
        child = controller.create_linux_child_overlay(loaded, work / f"{prefix}.qcow2")
        controller.verify_linux_child_overlay(child, loaded)
        child_qmp = controller.QmpEndpoint(socket_path=work / f"{prefix}-qmp.sock", workspace=work)
        child_vnc = controller.unix_vnc_endpoint(work, f"{prefix}-vnc.sock")
        child_vars = work / f"{prefix}-vars.fd"
        controller._copy_owned(
            loaded.directory / controller.CHECKPOINT_OVMF_VARS_NAME,
            child_vars, loaded.ovmf["vars"]["sha256"],
        )
        serial_socket = work / f"{prefix}-serial.sock"
        child_argv = _boot_argv(
            overlay=child.path, iso=iso, live_efi=live_efi, serial_socket=serial_socket,
            ovmf_code=ovmf_code, ovmf_vars=child_vars, qmp=child_qmp, vnc=child_vnc, ssh=ssh,
            accel=benchmark_accel,
        )
        controller.assert_guest_media_gated(child_argv, [iso, live_efi], checkpoint_verified=True)
        child_started = time.monotonic()
        result = _prove_and_shut_down(
            argv=child_argv, qmp=child_qmp, vnc=child_vnc, ssh=ssh,
            serial=work / f"{prefix}-serial.log", serial_socket=serial_socket,
            frames_dir=work, frame_prefix=prefix, ready_for_acpi=ready_for_acpi, accel=benchmark_accel,
            checkpoint_id=loaded.checkpoint_id, resume=resume,
        )
        elapsed = time.monotonic() - child_started
        controller.verify_linux_child_overlay(child, loaded, after_guest_writes=True)
        controller.revalidate_checkpoint_sources(loaded)
        return result, elapsed

    second, child_seconds = boot_child("child", ready_for_acpi=cold_ready)
    cold_end = time.monotonic()
    benchmark = None
    if benchmark_started is not None:
        warm_started = time.monotonic()
        if controller.sha256_file(iso) != iso_sha256:
            raise controller.CheckpointError("probe_iso_sha256_mismatch")
        third, warm_boot_seconds = boot_child(
            "warm", ready_for_acpi=login_marker, resume=True,
        )
        benchmark = {
            "cold_end_to_end_seconds": round(cold_end - benchmark_started, 3),
            "cold_preparation_transfer_seconds": round(started - benchmark_started, 3),
            "cold_target_boot_seconds": round(child_seconds, 3),
            "warm_end_to_end_seconds": round(time.monotonic() - warm_started, 3),
            "warm_transfer_seconds": 0,
            "warm_target_boot_seconds": round(warm_boot_seconds, 3),
            "warm_target": third["stages"],
            "matched_shutdown_protocol": cold_ready is not None,
            "release_eligible": False,
        }
    return {
        "distro": distro,
        "accel": benchmark_accel,
        "source_boot_shutdown_seconds": round(source_seconds, 2),
        "child_boot_shutdown_seconds": round(child_seconds, 2),
        "total_seconds": round(cold_end - started, 2),
        "benchmark": benchmark,
        "schema": PROBE_SCHEMA,
        "qmp_peer_verified": True,
        "vnc_peer_verified": True,
        "vnc_framebuffer_trusted": False,
        "guest_shutdown_stages": {
            "source": first["stages"],
            "child": second["stages"],
        },
        "guest_shutdown_acpi_used": bool(first["stages"].get("acpi_fallback_used")
                                         or second["stages"].get("acpi_fallback_used")),
        "ssh_forward_owner_verified": True,
        "ssh_host_key_fingerprint_pinned": True,
        "ssh_password_authentication_used": False,
        "source_guest_clean_shutdown": True,
        "child_guest_clean_shutdown": True,
        "qemu_exit_zero": True,
        "checkpoint_id": checkpoint.checkpoint_id,
        "checkpoint_layers": len(checkpoint.layers),
        "checkpoint_verified": True,
        "child_overlay_verified": True,
        "child_received_iso_after_cut": True,
        "source_digest_scope": "local_base_image_digest_not_pinned_upstream_source",
        "guest_login_verified": False,
        "product_installed": False,
        "physical_disk_touched": False,
        "release_eligible": False,
    }


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workspace", required=True)
    parser.add_argument("--iso", required=True)
    parser.add_argument("--iso-sha256", required=True)
    args = parser.parse_args(argv)
    try:
        result = run_probe(Path(args.workspace), Path(args.iso), args.iso_sha256)
    except HarnessError as exc:
        print(f"GASLUX_CONTROLLER_PROBE_ERROR: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
