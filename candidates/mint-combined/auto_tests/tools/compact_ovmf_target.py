#!/usr/bin/env python3
"""Provision a private disposable 60-GiB QEMU/OVMF target for the compact lab.

REAL sparse qcow2 allocation and qemu-img identity verification. This is NOT
Windows boot, Windows installation, Mint install, dual boot or rollback proof.
No guest may receive write access to this image until separate Windows media,
ownership, snapshot/restore and actual workspace quota gates are established.
Never accepts /dev paths, a caller-controlled image path or existing outputs.
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
from pathlib import Path

GIB = 1024 ** 3
VIRTUAL_GIB = 60
MEDIA_GIB = 4
SNAPSHOT_GIB = 8
RESERVE_GIB = 8
MAX_PHYSICAL_BUDGET_GIB = 85
MAX_BYTES = (1 << 63) - 1
MAX_FIRMWARE_BYTES = 8 * 1024**2


def _require_descriptor_confinement() -> None:
    if (os.name != "posix" or not hasattr(os, "getuid")
            or not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "O_DIRECTORY")
            or os.open not in os.supports_dir_fd or os.stat not in os.supports_dir_fd
            or os.stat not in os.supports_follow_symlinks):
        raise RuntimeError("POSIX directory-relative no-follow operations are required")


def _directory_flags() -> int:
    return os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)


def _check_owned_directory(fd: int) -> None:
    metadata = os.fstat(fd)
    if (not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != os.getuid()
            or metadata.st_mode & 0o022):
        raise ValueError("directory must be owned and not group/world writable")


def _check_open_file(dir_fd: int, name: str, fd: int) -> None:
    opened = os.fstat(fd)
    current = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
    if (not stat.S_ISREG(opened.st_mode) or opened.st_uid != os.getuid()
            or opened.st_nlink != 1 or not stat.S_ISREG(current.st_mode)
            or (opened.st_dev, opened.st_ino) != (current.st_dev, current.st_ino)):
        raise ValueError("file is unowned, aliased or has changed identity")


def _create_owned_file(dir_fd: int, name: str) -> int:
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", name):
        raise ValueError("invalid private file name")
    flags = os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(name, flags, 0o600, dir_fd=dir_fd)
    try:
        _check_open_file(dir_fd, name, fd)
    except BaseException:
        os.close(fd)
        raise
    return fd


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        count = os.write(fd, view)
        if count <= 0:
            raise OSError("short private file write")
        view = view[count:]


@contextlib.contextmanager
def _exclusive_report(report: Path):
    if (report.is_absolute() or len(report.parts) != 2 or report.parts[0] != "evidence"
            or not report.name.endswith(".json")):
        raise ValueError("report must be a new JSON file directly in ./evidence")
    _require_descriptor_confinement()
    with contextlib.ExitStack() as stack:
        cwd_fd = os.open(".", _directory_flags())
        stack.callback(os.close, cwd_fd)
        report_dir_fd = os.open("evidence", _directory_flags(), dir_fd=cwd_fd)
        stack.callback(os.close, report_dir_fd)
        _check_owned_directory(report_dir_fd)
        report_fd = _create_owned_file(report_dir_fd, report.name)
        stack.callback(os.close, report_fd)
        yield report_dir_fd, report_fd


def _hash_fd(fd: int) -> str:
    before = os.fstat(fd)
    if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= MAX_FIRMWARE_BYTES:
        raise ValueError("untrusted firmware file")
    digest = hashlib.sha256()
    os.lseek(fd, 0, os.SEEK_SET)
    remaining = before.st_size
    while remaining:
        chunk = os.read(fd, min(1024 * 1024, remaining))
        if not chunk:
            raise ValueError("firmware file was truncated")
        digest.update(chunk)
        remaining -= len(chunk)
    after = os.fstat(fd)
    if (os.read(fd, 1)
            or (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns,
                before.st_ctime_ns) !=
               (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns,
                after.st_ctime_ns)):
        raise ValueError("firmware file changed during hashing")
    return digest.hexdigest()


def _copy_firmware_contents(source_fd: int, target_fd: int) -> None:
    before = os.fstat(source_fd)
    if not stat.S_ISREG(before.st_mode) or not 64 * 1024 <= before.st_size <= MAX_FIRMWARE_BYTES:
        raise ValueError("untrusted OVMF_VARS source")
    if os.fstat(target_fd).st_size not in (0, before.st_size):
        raise ValueError("unexpected firmware destination size")
    os.lseek(source_fd, 0, os.SEEK_SET)
    os.lseek(target_fd, 0, os.SEEK_SET)
    remaining = before.st_size
    while remaining:
        chunk = os.read(source_fd, min(1024 * 1024, remaining))
        if not chunk:
            raise ValueError("firmware source was truncated")
        _write_all(target_fd, chunk)
        remaining -= len(chunk)
    after = os.fstat(source_fd)
    if (os.read(source_fd, 1)
            or (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns,
                before.st_ctime_ns) !=
               (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns,
                after.st_ctime_ns)):
        raise ValueError("firmware source changed during copy")
    os.fsync(target_fd)


def _copy_firmware_to_new_file(source_fd: int, dir_fd: int, name: str) -> int:
    target_fd = _create_owned_file(dir_fd, name)
    try:
        _check_open_file(dir_fd, name, target_fd)
        _copy_firmware_contents(source_fd, target_fd)
        _check_open_file(dir_fd, name, target_fd)
        return target_fd
    except BaseException:
        os.close(target_fd)
        raise


def _restore_firmware(source_fd: int, dir_fd: int, name: str, working_fd: int) -> None:
    _check_open_file(dir_fd, name, working_fd)
    _copy_firmware_contents(source_fd, working_fd)
    _check_open_file(dir_fd, name, working_fd)


def trusted_parent(path: Path) -> Path:
    if not path.is_absolute():
        raise ValueError("RUNNER_TEMP path must be absolute")
    if any(component.is_symlink() for component in (path, *path.parents)):
        raise ValueError("RUNNER_TEMP or ancestor is a symlink")
    try:
        metadata = path.stat()
    except OSError as exc:
        raise ValueError("RUNNER_TEMP is missing or inaccessible") from exc
    if not stat.S_ISDIR(metadata.st_mode):
        raise ValueError("RUNNER_TEMP is not a directory")
    path = path.resolve(strict=True)
    if str(path) == "/" or str(path).startswith("/dev/") or str(path) == "/dev":
        raise ValueError("Cannot create a lab below root or host device directory")
    return path


def plan(*, available_bytes: int, disk_gib: int = VIRTUAL_GIB,
         media_gib: int = MEDIA_GIB, snapshot_gib: int = SNAPSHOT_GIB,
         reserve_gib: int = RESERVE_GIB) -> dict:
    values = (disk_gib, media_gib, snapshot_gib, reserve_gib)
    if any(type(x) is not int or x < 0 or x > MAX_PHYSICAL_BUDGET_GIB
           for x in values) or not disk_gib or not reserve_gib:
        raise ValueError("Budget components must be bounded integer GiB")
    if type(available_bytes) is not int or not 0 <= available_bytes <= MAX_BYTES:
        raise ValueError("Measured free bytes invalid")
    total = sum(values)
    if total > MAX_PHYSICAL_BUDGET_GIB:
        raise ValueError("Compact lab exceeds 85-GiB planning ceiling")
    required = total * GIB
    can_allocate = available_bytes >= required
    return {
        "phase": "SPARSE_TARGET_ONLY",
        "status": "CAPACITY_ONLY_OK" if can_allocate else "BLOCKED_STORAGE",
        "virtual_disk_bytes": disk_gib * GIB,
        "disk_virtual_gib": disk_gib,
        "media_budget_gib": media_gib,
        "snapshot_budget_gib": snapshot_gib,
        "reserve_gib": reserve_gib,
        "max_physical_budget_gib": MAX_PHYSICAL_BUDGET_GIB,
        "planned_peak_bytes": required,
        "measured_available_bytes": available_bytes,
        "deficit_bytes": max(0, required - available_bytes),
        "lab_writer_admitted": False,
        "windows_guest_booted": False,
        "mint_guest_installed": False,
        "dual_boot_verified": False,
        "snapshot_restore_verified": False,
        "windows_recovery_verified": False,
        "reason": (
            "A sparse qcow2 and estimated budget do not enforce a physical "
            "write quota or prove provenance, Windows identity, installation, "
            "guest boot, snapshot restore, or rollback."
        ),
    }


def inspect_qcow2(path: Path, *, qemu_img: str = "qemu-img") -> dict:
    if path.is_symlink() or not path.is_file():
        raise ValueError("Candidate must be a regular, non-symlink file")
    info = subprocess.run(
        [qemu_img, "info", "--output=json", str(path)],
        check=True, text=True, capture_output=True, timeout=30,
    )
    metadata = json.loads(info.stdout)
    if metadata.get("format") != "qcow2" or metadata.get("virtual-size") != VIRTUAL_GIB * GIB:
        raise ValueError("Wrong sparse qcow2 type or virtual size")
    if metadata.get("backing-filename") or metadata.get("full-backing-filename"):
        raise ValueError("Backing chain is forbidden")
    if metadata.get("encrypted") is True:
        raise ValueError("Encrypted qcow2 is not a supported lab medium")
    if metadata.get("actual-size", 0) > 128 * 1024**2:
        raise ValueError("Fresh qcow2 unexpectedly preallocated")
    return {
        "format": "qcow2",
        "virtual_size_bytes": metadata["virtual-size"],
        "initial_actual_size_bytes": metadata.get("actual-size"),
        "backing_file_present": False,
    }


def provision(parent: Path, *, qemu_img: str = "qemu-img") -> dict:
    parent = trusted_parent(parent)
    space = shutil.disk_usage(parent)
    admission = plan(available_bytes=space.free)
    if admission["status"] != "CAPACITY_ONLY_OK":
        return admission
    # A freshly exclusive private directory makes the disk path unguessable.
    # qemu-img is never directed to a caller-controlled existing file.
    work = Path(tempfile.mkdtemp(prefix="gaslux-compact-ovmf-", dir=parent))
    os.chmod(work, 0o700)
    disk = work / "target.qcow2"
    try:
        subprocess.run(
            [qemu_img, "create", "-f", "qcow2", "-o", "preallocation=off",
             str(disk), f"{VIRTUAL_GIB}G"],
            check=True, text=True, capture_output=True, timeout=35,
        )
        metadata = inspect_qcow2(disk, qemu_img=qemu_img)
        admission["disk_created"] = True
        admission["disk_path"] = str(disk)
        admission["qemu_img"] = metadata
        admission["exclusive_lab_directory"] = str(work)
        admission["writer_enabled"] = False
        return admission
    except BaseException:
        shutil.rmtree(work)
        raise


def _hash_private_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _owned_regular(path: Path, parent: Path) -> None:
    metadata = path.lstat()
    if (path.parent != parent or not stat.S_ISREG(metadata.st_mode)
            or metadata.st_uid != os.getuid() or metadata.st_nlink != 1):
        raise ValueError("unowned, aliased, or non-regular fixture image")


def _run_qemu(args: list[str]) -> str:
    result = subprocess.run(
        args, check=True, capture_output=True, text=True, timeout=45
    )
    return result.stdout


def _assert_overlay_backing(
    overlay: Path, baseline: Path, *, qemu_img: str = "qemu-img"
) -> None:
    metadata = json.loads(_run_qemu([
        qemu_img, "info", "--output=json", "--backing-chain", str(overlay)
    ]))
    if (not isinstance(metadata, list) or len(metadata) != 2
            or metadata[0].get("format") != "qcow2"
            or metadata[1].get("format") != "qcow2"
            or metadata[0].get("full-backing-filename") != str(baseline)
            or Path(metadata[1].get("filename", "")).resolve() != baseline
            or metadata[0].get("virtual-size") != 16 * 1024**2
            or metadata[1].get("virtual-size") != 16 * 1024**2):
        raise ValueError("overlay backing identity/geometry differs from pinned baseline")


def _require_corrupt_image_rejected(path: Path, *, qemu_img: str) -> None:
    """An invalid QCOW2 auto-detected as RAW is also a rejected QCOW2.

    qemu-img info may exit successfully when random bytes are detected as RAW.
    Exit code zero is never a substitute for verifying the expected format.
    """
    result = subprocess.run(
        [qemu_img, "info", "--output=json", str(path)],
        capture_output=True, timeout=30, check=False
    )
    if result.returncode != 0:
        return
    metadata = json.loads(result.stdout)
    if not isinstance(metadata, dict) or metadata.get("format") == "qcow2":
        raise ValueError("corrupt fixture was accepted as QCOW2")


def prove_restore_fixture(
    parent: Path, ovmf_vars: Path, *,
    qemu_img: str = "qemu-img", qemu_io: str = "qemu-io"
) -> dict:
    """Prove disposable QCOW2 and firmware-vars reset, NOT Windows recovery.

    No QEMU guest, host block device, production writer, or network endpoint is used.
    Firmware destinations are created exclusively relative to a pinned directory.
    Other fixture paths are not protected against a hostile same-UID process.
    """
    parent = trusted_parent(parent)
    source_vars = ovmf_vars.resolve(strict=True)
    if (not source_vars.is_file() or not 64 * 1024 <= source_vars.stat().st_size
            <= 8 * 1024**2 or str(source_vars).startswith("/dev/")):
        raise ValueError("untrusted OVMF_VARS source")
    _require_descriptor_confinement()
    source_fd = os.open(source_vars, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0))
    stack = contextlib.ExitStack()
    stack.callback(os.close, source_fd)
    try:
        work = Path(tempfile.mkdtemp(prefix="gaslux-compact-restore-", dir=parent))
    except BaseException:
        stack.close()
        raise
    baseline = work / "baseline.qcow2"
    overlay = work / "write-overlay.qcow2"
    def run_io(path: Path, command: str, *, readonly: bool = False) -> None:
        _run_qemu([qemu_io, "-f", "qcow2", *(["-r"] if readonly else []),
                   "-c", command, str(path)])
    def create_overlay(backing: Path, output: Path) -> None:
        _run_qemu([qemu_img, "create", "-f", "qcow2", "-F", "qcow2",
                   "-b", str(backing), str(output)])
        _owned_regular(output, work)
    try:
        work_metadata = work.lstat()
        work_fd = os.open(work, _directory_flags())
        stack.callback(os.close, work_fd)
        _check_owned_directory(work_fd)
        opened_work = os.fstat(work_fd)
        if ((work_metadata.st_dev, work_metadata.st_ino)
                != (opened_work.st_dev, opened_work.st_ino)):
            raise ValueError("fixture directory identity changed")
        source_hash = _hash_fd(source_fd)
        _run_qemu([qemu_img, "create", "-f", "qcow2", str(baseline), "16M"])
        _owned_regular(baseline, work)
        run_io(baseline, "write -P 0xa5 0 4096")
        expected_baseline = _hash_private_file(baseline)
        os.chmod(baseline, 0o400)
        create_overlay(baseline, overlay)
        _assert_overlay_backing(overlay, baseline, qemu_img=qemu_img)
        run_io(overlay, "read -P 0xa5 0 4096", readonly=True)
        run_io(overlay, "write -P 0x5a 0 4096")
        run_io(overlay, "read -P 0x5a 0 4096", readonly=True)
        run_io(baseline, "read -P 0xa5 0 4096", readonly=True)
        if _hash_private_file(baseline) != expected_baseline:
            raise ValueError("overlay write modified immutable baseline")
        _owned_regular(overlay, work)
        overlay.unlink()
        create_overlay(baseline, overlay)
        _assert_overlay_backing(overlay, baseline, qemu_img=qemu_img)
        run_io(overlay, "read -P 0xa5 0 4096", readonly=True)
        if _hash_private_file(baseline) != expected_baseline:
            raise ValueError("baseline changed during overlay reset")

        base_fd = _copy_firmware_to_new_file(source_fd, work_fd, "ovmf-vars-baseline.fd")
        stack.callback(os.close, base_fd)
        expected_vars = _hash_fd(base_fd)
        if expected_vars != source_hash:
            raise ValueError("firmware source changed before copying")
        os.fchmod(base_fd, 0o400)
        working_name = "ovmf-vars-working.fd"
        working_fd = _copy_firmware_to_new_file(base_fd, work_fd, working_name)
        stack.callback(os.close, working_fd)
        _check_open_file(work_fd, working_name, working_fd)
        os.lseek(working_fd, 0, os.SEEK_SET)
        first = os.read(working_fd, 1)
        if len(first) != 1:
            raise ValueError("empty firmware variables image")
        os.lseek(working_fd, 0, os.SEEK_SET)
        _write_all(working_fd, bytes([first[0] ^ 0xff]))
        os.fsync(working_fd)
        _check_open_file(work_fd, working_name, working_fd)
        if (_hash_fd(working_fd) == expected_vars
                or _hash_fd(base_fd) != expected_vars):
            raise ValueError("firmware modification was not isolated")
        _restore_firmware(base_fd, work_fd, working_name, working_fd)
        if (_hash_fd(working_fd) != expected_vars
                or _hash_fd(base_fd) != expected_vars
                or _hash_fd(source_fd) != expected_vars):
            raise ValueError("firmware variables restoration failed")

        # Real QEMU rejection of a deliberately corrupt private overlay.
        _owned_regular(overlay, work)
        overlay.unlink()
        overlay.write_bytes(b"not-a-qcow2")
        _require_corrupt_image_rejected(overlay, qemu_img=qemu_img)
        _owned_regular(overlay, work)
        overlay.unlink()

        # Foreign backing and symlink swaps cannot satisfy exact identity.
        foreign = work / "foreign.qcow2"
        wrong = work / "foreign-overlay.qcow2"
        _run_qemu([qemu_img, "create", "-f", "qcow2", str(foreign), "16M"])
        create_overlay(foreign, wrong)
        try:
            _assert_overlay_backing(wrong, baseline, qemu_img=qemu_img)
        except ValueError:
            foreign_backing_rejected = True
        else:
            raise ValueError("foreign backing was accepted")
        swapped = work / "swapped.qcow2"
        swapped.symlink_to(baseline)
        try:
            _owned_regular(swapped, work)
        except ValueError:
            symlink_rejected = True
        else:
            raise ValueError("symlink swap was accepted")
        incomplete = work / "interrupted.qcow2"
        incomplete.write_bytes(b"QFI\xfb" + bytes(32))
        _require_corrupt_image_rejected(incomplete, qemu_img=qemu_img)
        if plan(available_bytes=0)["status"] != "BLOCKED_STORAGE":
            raise ValueError("insufficient capacity incorrectly accepted")
        return {
            "schema": "gaslux-compact-restore-fixture-v1",
            "source_commit": os.environ.get("GITHUB_SHA"),
            "github_run_id": os.environ.get("GITHUB_RUN_ID"),
            "runner_name": os.environ.get("RUNNER_NAME"),
            "fixture_virtual_bytes": 16 * 1024**2,
            "baseline_sha256_before": expected_baseline,
            "baseline_sha256_after": _hash_private_file(baseline),
            "ovmf_vars_sha256_before": expected_vars,
            "ovmf_vars_sha256_after": _hash_fd(working_fd),
            "ovmf_vars_source_sha256": _hash_fd(source_fd),
            "ovmf_vars_bytes": os.fstat(source_fd).st_size,
            "backing_chain_verified": True,
            "overlay_changed_without_baseline_mutation": True,
            "overlay_reset_restored_initial_bytes": True,
            "ovmf_vars_reset_verified": True,
            "corrupt_overlay_rejected": True,
            "foreign_backing_rejected": foreign_backing_rejected,
            "symlink_swap_rejected": symlink_rejected,
            "interrupted_overlay_rejected": True,
            "insufficient_capacity_rejected": True,
            "quota_verified": False,
            "lab_writer_admitted": False,
            "windows_guest_booted": False,
            "mint_guest_installed": False,
            "windows_recovery_verified": False,
            "evidence_level": "SYNTHETIC_DISK_RESTORE_ONLY",
        }
    finally:
        stack.close()
        if work.parent != parent or not work.name.startswith("gaslux-compact-restore-"):
            raise ValueError("refusing unexpected fixture cleanup target")
        shutil.rmtree(work)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--workspace", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--verify-restoration", action="store_true",
                        help="prove private baseline/overlay and OVMF reset only")
    parser.add_argument("--ovmf-vars", type=Path,
                        help="installed OVMF_VARS firmware template for fixture")
    parser.add_argument("--create", action="store_true",
                        help="create a private sparse qcow2; does NOT start QEMU")
    args = parser.parse_args()
    parent = trusted_parent(args.workspace)
    if args.create and args.verify_restoration:
        parser.error("--create and --verify-restoration are mutually exclusive")
    if args.verify_restoration and args.ovmf_vars is None:
        parser.error("--verify-restoration requires --ovmf-vars")
    with _exclusive_report(args.report) as (report_dir_fd, report_fd):
        if args.verify_restoration:
            result = prove_restore_fixture(parent, args.ovmf_vars)
        elif args.create:
            result = provision(parent)
        else:
            result = plan(available_bytes=shutil.disk_usage(parent).free)
        payload = (json.dumps(result, indent=2, sort_keys=True) + "\n").encode("utf-8")
        if len(payload) > 1024 * 1024:
            raise ValueError("report exceeds maximum size")
        _check_open_file(report_dir_fd, args.report.name, report_fd)
        _write_all(report_fd, payload)
        os.fsync(report_fd)
        _check_open_file(report_dir_fd, args.report.name, report_fd)
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0  # Blocked storage is evidence, not a failing runner.


if __name__ == "__main__":
    raise SystemExit(main())
