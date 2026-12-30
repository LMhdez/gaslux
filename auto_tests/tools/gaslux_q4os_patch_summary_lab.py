#!/usr/bin/env python3
"""Inject a fail-closed, auditable no-write Summary hook into pinned VM lab COPY.

The upstream script and production installer are never committed/changed.
The exact original anchored line must be present ONCE, or patch is refused.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import sys
from pathlib import Path

UMASK_OLD = "set -Eeuo pipefail"
UMASK_NEW = "set -Eeuo pipefail\numask 077"
WORKSPACE_OLD = 'work="$(mktemp -d -t gaslux-q4os-graphics-XXXXXX)"'
WORKSPACE_NEW = 'work="$(mktemp -d --tmpdir="${RUNNER_TEMP:?}" gaslux-q4os-graphics-XXXXXX)"'
IMAGE_SETUP_OLD = """# Create an actual GPT disk image containing one 128-MiB EFI System Partition.
# Raw FAT "superfloppy" media are not reliably boot-enumerated by QEMU/OVMF.
truncate -s 32G "$work/efi-disk.img"
sgdisk --zap-all --new=1:2048:+512M --typecode=1:EF00 \\
  --change-name=1:GASLUX-LAB-ESP "$work/efi-disk.img" >/dev/null
truncate -s 512M "$work/efi-part.img"
mkfs.vfat -F 32 -n GASLUXLAB "$work/efi-part.img" >/dev/null
mmd -i "$work/efi-part.img" ::/EFI
mmd -i "$work/efi-part.img" ::/EFI/BOOT
mcopy -i "$work/efi-part.img" "$work/BOOTX64.EFI" ::/EFI/BOOT/BOOTX64.EFI
dd if="$work/efi-part.img" of="$work/efi-disk.img" bs=512 seek=2048 conv=notrunc status=none"""
IMAGE_SETUP_NEW = """# Private sparse images; validate ownership before each writer.
# Keep image descriptors open across every writer invocation.
prewrite_guard="$(dirname "$0")/gaslux_q4os_summary_prewrite_guard.py"
[[ -f "$prewrite_guard" && ! -L "$prewrite_guard" ]] ||
  die 'Missing Q4OS pre-write image guard'
python3 "$prewrite_guard" prepare-images "$work" BOOTX64.EFI"""
PREPARE_OLD = """  python3 "$guard_script" prepare "$work" "$calamares_plan_dir" \\
    "$calamares_snapshot_dir" "$GASLUX_CANDIDATE_BOOT_EVIDENCE_DIR" ||
    die 'Signed source, self-contained snapshot or owned COW preflight failed'"""
PREPARE_NEW = (
    """  python3 "$guard_script" prepare "$work" "$calamares_plan_dir" \\
    "$calamares_snapshot_dir" "$GASLUX_CANDIDATE_BOOT_EVIDENCE_DIR" ||
    die 'Signed source and self-contained snapshot preflight failed'"""
)
QEMU_DRIVE_OLD = '  -drive "if=none,id=labefi,format=$vm_drive_format,file=$vm_drive_file" \\'
QEMU_DRIVE_NEW = '  "@GASLUX_Q4OS_FD_BLOCK_GRAPH@" \\'
QEMU_LAUNCH_OLD = "timeout --kill-after=5s 720s qemu-system-x86_64 " + "\\"
QEMU_LAUNCH_NEW = (
    """[[ "${GASLUX_Q4OS_FD_GRAPH_ENABLE:-}" == \\
       "reviewed-linux-adversarial-and-independent-review" ]] ||
  die 'Q4OS guest blocked pending Linux adversarial tests and independent review'
python3 "$prewrite_guard" run-qemu "$work" "$guard_script" "$calamares_plan_dir" \\
  "$calamares_snapshot_dir" "$GASLUX_CANDIDATE_BOOT_EVIDENCE_DIR" -- qemu-system-x86_64 \\"""
)
VERIFY_OLD = """    python3 "$guard_script" verify "$work" "$calamares_plan_dir" \\
      "$calamares_snapshot_dir" "$GASLUX_CANDIDATE_BOOT_EVIDENCE_DIR" ||
      die 'Synthetic Calamares GUI preview mutated disk or recovery evidence'"""
VERIFY_NEW = """    [[ "$rc" -eq 0 ]] ||
      die 'Descriptor-bound QEMU lifecycle or same-inode postflight failed'"""
GUARD_NAME = "gaslux_q4os_summary_prewrite_guard.py"
NATIVE_GUARD_NAME = "gaslux_q4os_native_cow_view_guard.py"
NATIVE_PROCESS_OLD = """def process(argv: list[str]) -> str:
    r = subprocess.run(argv, capture_output=True, text=True, timeout=180, check=False)
    require(r.returncode == 0, argv[0] + " failed: " + (r.stderr + r.stdout)[-900:])
    return r.stdout"""
NATIVE_PROCESS_NEW = """def process(argv: list[str]) -> str:
    raw_fds = os.environ.get("GASLUX_Q4OS_FD_GRAPH_FDS", "")
    try:
        inherited_fds = tuple(int(value) for value in raw_fds.split(",") if value)
    except ValueError as exc:
        raise CalamaresCowViewRefusal("Invalid inherited descriptor list") from exc
    r = subprocess.run(
        argv,
        capture_output=True,
        text=True,
        timeout=180,
        check=False,
        pass_fds=inherited_fds,
    )
    require(r.returncode == 0, argv[0] + " failed: " + (r.stderr + r.stdout)[-900:])
    return r.stdout"""
NATIVE_IMPORT_OLD = "from gaslux_q4os_snapshot_manifest import verify_signed_manifest  # noqa: E402"
NATIVE_IMPORT_NEW = """from gaslux_q4os_snapshot_manifest import verify_signed_manifest  # noqa: E402
from gaslux_q4os_summary_prewrite_guard import _sha256_fd, sparse_content_sha256_fd  # noqa: E402"""
NATIVE_PREPARE_COW_OLD = """    overlay = workspace / OVERLAY
    process(
        [
            "qemu-img",
            "create",
            "-f",
            "qcow2",
            "-F",
            "raw",
            "-b",
            str(base),
            str(overlay),
        ]
    )
    info = _qemu_img_info(overlay)
    require(
        info.get("format") == "qcow2"
        and info.get("backing-filename") == str(base)
        and info.get("backing-filename-format") == "raw"
        and info.get("virtual-size") == DISK_BYTES,
        "Unknown QEMU Calamares preview overlay backing chain",
    )
    _fsync_file(overlay)
    _fsync_directory(workspace)
    base_after = sparse_content_sha256(base)
    require(before == base_after, "Backing changed while preparing recoverable COW")"""
NATIVE_PREPARE_COW_NEW = """    overlay = workspace / OVERLAY
    require(
        not overlay.exists() and not overlay.is_symlink(),
        "Overlay must be created only by the descriptor-bound QEMU lifecycle",
    )
    base_after = sparse_content_sha256(base)
    require(before == base_after, "Backing changed while preparing signed snapshot")"""
NATIVE_VERIFY_START_OLD = """    base = workspace / "efi-disk.img"
    overlay = workspace / OVERLAY
    require(overlay.is_file() and not overlay.is_symlink(), "Missing owned COW file")"""
NATIVE_VERIFY_START_NEW = """    base_fd, base = _inherited_fd_path("GASLUX_Q4OS_BASE_FD")
    overlay_fd, overlay = _inherited_fd_path("GASLUX_Q4OS_OVERLAY_FD")
    snapshot_fd, snapshot = _inherited_fd_path("GASLUX_Q4OS_SNAPSHOT_FD")
    phase = os.environ.get("GASLUX_Q4OS_FD_GRAPH_PHASE", "")
    require(phase in ("preflight", "postflight"), "Invalid FD graph verification phase")
    overlay_sha256_before = os.environ.get("GASLUX_Q4OS_OVERLAY_SHA256_BEFORE", "")
    require(
        len(overlay_sha256_before) == 64
        and all(character in "0123456789abcdef" for character in overlay_sha256_before),
        "Missing descriptor-bound overlay baseline hash",
    )"""
NATIVE_VERIFY_BASE_HASH_OLD = """    require(
        sparse_content_sha256(base) == report["baseSparseSha256"],
        "Guest changed backing image instead of exclusively owned overlay",
    )"""
NATIVE_VERIFY_BASE_HASH_NEW = """    require(
        sparse_content_sha256_fd(base_fd) == report["baseSparseSha256"],
        "Base changed in-place; inherited FDs do not prevent same-UID writes",
    )"""
NATIVE_VERIFY_OVERLAY_OLD = """    process(["qemu-img", "check", str(overlay)])
    process(
        [
            "qemu-img",
            "compare",
            "-f",
            "qcow2",
            "-F",
            "raw",
            str(overlay),
            str(base),
        ]
    )"""
NATIVE_VERIFY_OVERLAY_NEW = """    process(["qemu-img", "check", str(overlay)])
    overlay_sha256_after = _sha256_fd(overlay_fd)
    require(
        overlay_sha256_after == overlay_sha256_before,
        "Overlay changed in-place; inherited FDs do not prevent same-UID writes",
    )"""
NATIVE_VERIFY_FD_HELPER = """def _inherited_fd_path(environment_name: str) -> tuple[int, Path]:
    raw_fd = os.environ.get(environment_name, "")
    require(raw_fd.isdecimal(), "Missing inherited image descriptor")
    file_fd = int(raw_fd)
    try:
        opened = os.fstat(file_fd)
        path = Path(f"/proc/self/fd/{file_fd}")
        linked = path.stat()
    except OSError as exc:
        raise CalamaresCowViewRefusal("Cannot inspect inherited image descriptor") from exc
    require(
        stat.S_ISREG(opened.st_mode)
        and opened.st_uid == os.getuid()
        and opened.st_nlink == 1
        and (opened.st_dev, opened.st_ino) == (linked.st_dev, linked.st_ino),
        "Inherited image descriptor is not a private regular inode",
    )
    return file_fd, path


def verify(workspace: Path, plan_dir: Path, snapshot_dir: Path, evidence: Path) -> dict:"""
NATIVE_VERIFY_SNAPSHOT_OLD = """    snapshot = snapshot_dir / "q4os-recovery-snapshot.qcow2"
    require(snapshot.is_file() and not snapshot.is_symlink(), "Missing self-contained recovery")"""
NATIVE_VERIFY_SNAPSHOT_NEW = """    require(
        os.fstat(snapshot_fd).st_size == snapshot.stat().st_size,
        "Signed snapshot descriptor changed identity",
    )"""
NATIVE_VERIFY_DELETE_OLD = """    overlay.unlink()
    _fsync_directory(workspace)
    require(
        not overlay.exists() and sparse_content_sha256(base) == report["baseSparseSha256"],
        "Guest overlay discard failed to preserve original GPT",
    )"""
NATIVE_VERIFY_DELETE_NEW = """    require(
        sparse_content_sha256_fd(base_fd) == report["baseSparseSha256"],
        "Base changed in-place; inherited FDs do not prevent same-UID writes",
    )
    if phase == "preflight":
        report["fdGraphPreflightVerified"] = True
        report["sameUidConcurrentWriterIsolationProven"] = False
        _write_json_durable(evidence / AUDIT, report)
        return report"""
NATIVE_OVERLAY_REPORT_OLD = '            "overlayDiscarded": True,'
NATIVE_OVERLAY_REPORT_NEW = """            "overlayDiscarded": False,
            "overlayHeldByFdLifecycleUntilWorkspaceCleanup": True,
            "sameUidConcurrentWriterIsolationProven": False,
            "persistentInPlaceWritesDetectedAtVerificationBoundary": True,"""
OLD = (
    "            echo 'NOT PERFORMED: user creation, password entry, "
    "Summary, Install or any exec job.'"
)
NEW = """            if [[ "${GASLUX_Q4OS_SUMMARY_READONLY:-}" == 1 ]]; then
              [[ -f "${GASLUX_Q4OS_SUMMARY_READONLY_HOOK:-}" ]] ||
                die "Missing fail-closed Q4OS Summary experiment hook"
              . "$GASLUX_Q4OS_SUMMARY_READONLY_HOOK"
            else
              echo 'NOT PERFORMED: user creation, password entry, Summary, Install or any exec job.'
            fi"""


def patch_source(original: str) -> str:
    anchors = (
        UMASK_OLD,
        WORKSPACE_OLD,
        IMAGE_SETUP_OLD,
        PREPARE_OLD,
        QEMU_DRIVE_OLD,
        QEMU_LAUNCH_OLD,
        VERIFY_OLD,
        "\n" + OLD + "\n",
        "calamares_users_view_verified=1",
    )
    if any(original.count(anchor) != 1 for anchor in anchors):
        raise SystemExit("Pinned Q4OS source anchors changed; refused to patch")
    replacement = original.replace(UMASK_OLD, UMASK_NEW, 1)
    replacement = replacement.replace(WORKSPACE_OLD, WORKSPACE_NEW, 1)
    replacement = replacement.replace(IMAGE_SETUP_OLD, IMAGE_SETUP_NEW, 1)
    replacement = replacement.replace(PREPARE_OLD, PREPARE_NEW, 1)
    replacement = replacement.replace(QEMU_DRIVE_OLD, QEMU_DRIVE_NEW, 1)
    replacement = replacement.replace(QEMU_LAUNCH_OLD, QEMU_LAUNCH_NEW, 1)
    replacement = replacement.replace(VERIFY_OLD, VERIFY_NEW, 1)
    replacement = replacement.replace("\n" + OLD + "\n", "\n" + NEW + "\n", 1)
    if (
        replacement.count(NEW) != 1
        or replacement.count(QEMU_GRAPH_TOKEN) != 1
        or "file=$vm_drive_file" in replacement
        or "qemu-system-x86_64 \\\n" not in replacement
    ):
        raise SystemExit("Patched Q4OS Summary safety controls are not unique")
    return replacement


def patch_native_guard(original: str) -> str:
    anchors = (
        NATIVE_PROCESS_OLD,
        NATIVE_IMPORT_OLD,
        NATIVE_PREPARE_COW_OLD,
        NATIVE_VERIFY_START_OLD,
        NATIVE_VERIFY_BASE_HASH_OLD,
        NATIVE_VERIFY_OVERLAY_OLD,
        NATIVE_VERIFY_SNAPSHOT_OLD,
        NATIVE_VERIFY_DELETE_OLD,
        "def verify(workspace: Path, plan_dir: Path, snapshot_dir: Path, evidence: Path) -> dict:",
        NATIVE_OVERLAY_REPORT_OLD,
    )
    if any(original.count(anchor) != 1 for anchor in anchors):
        raise SystemExit("Pinned native Q4OS guard anchors changed; refused to patch")
    replacement = original.replace(NATIVE_PROCESS_OLD, NATIVE_PROCESS_NEW, 1)
    replacement = replacement.replace(NATIVE_IMPORT_OLD, NATIVE_IMPORT_NEW, 1)
    replacement = replacement.replace(NATIVE_PREPARE_COW_OLD, NATIVE_PREPARE_COW_NEW, 1)
    replacement = replacement.replace(
        "def verify(workspace: Path, plan_dir: Path, snapshot_dir: Path, evidence: Path) -> dict:",
        NATIVE_VERIFY_FD_HELPER,
        1,
    )
    replacement = replacement.replace(NATIVE_VERIFY_START_OLD, NATIVE_VERIFY_START_NEW, 1)
    replacement = replacement.replace(
        NATIVE_VERIFY_BASE_HASH_OLD, NATIVE_VERIFY_BASE_HASH_NEW, 1
    )
    replacement = replacement.replace(NATIVE_VERIFY_OVERLAY_OLD, NATIVE_VERIFY_OVERLAY_NEW, 1)
    replacement = replacement.replace(NATIVE_VERIFY_SNAPSHOT_OLD, NATIVE_VERIFY_SNAPSHOT_NEW, 1)
    replacement = replacement.replace(NATIVE_VERIFY_DELETE_OLD, NATIVE_VERIFY_DELETE_NEW, 1)
    replacement = replacement.replace(NATIVE_OVERLAY_REPORT_OLD, NATIVE_OVERLAY_REPORT_NEW, 1)
    if (
        replacement.count(NATIVE_VERIFY_FD_HELPER) != 1
        or "qemu-img\", \"compare\",\n            \"-f\",\n            \"qcow2\",\n            \"-F\",\n            \"raw\",\n            str(overlay)" in replacement
        or "overlay.unlink()" in replacement
    ):
        raise SystemExit("Patched native Q4OS verifier is not descriptor-bound")
    return replacement


def install_prewrite_guard(target: Path) -> None:
    source = Path(__file__).with_name(GUARD_NAME)
    if source.is_symlink() or not source.is_file():
        raise SystemExit("Cannot locate trusted Q4OS pre-write guard")
    if target.exists() or target.is_symlink():
        raise SystemExit("Refuse preexisting Q4OS pre-write guard in pinned checkout")
    try:
        shutil.copyfile(source, target)
        os.chmod(target, 0o600)
    except OSError as exc:
        raise SystemExit("Cannot install Q4OS pre-write guard into pinned checkout") from exc
    print(
        "GASLUX_Q4OS_SUMMARY_PREWRITE_GUARD_SHA256="
        + hashlib.sha256(source.read_bytes()).hexdigest()
    )


def main() -> None:
    if len(sys.argv) != 2:
        raise SystemExit("Expected exact pinned Q4OS lab script path")
    path = Path(sys.argv[1])
    if not path.is_absolute() or path.is_symlink() or not path.is_file():
        raise SystemExit("Cannot patch non-regular or non-absolute VM lab script")
    native_guard_path = path.parent / NATIVE_GUARD_NAME
    if native_guard_path.is_symlink() or not native_guard_path.is_file():
        raise SystemExit("Cannot patch absent or unsafe pinned native COW verifier")
    original = path.read_text(encoding="utf-8")
    replacement = patch_source(original)
    native_original = native_guard_path.read_text(encoding="utf-8")
    native_replacement = patch_native_guard(native_original)
    install_prewrite_guard(path.parent / GUARD_NAME)
    path.write_text(replacement, encoding="utf-8")
    native_guard_path.write_text(native_replacement, encoding="utf-8")
    print(
        "GASLUX_Q4OS_SUMMARY_EXPERIMENT_PATCH_BASE_SHA256="
        + hashlib.sha256(original.encode("utf-8")).hexdigest()
    )
    print(
        "GASLUX_Q4OS_SUMMARY_EXPERIMENT_PATCHED_SHA256="
        + hashlib.sha256(replacement.encode("utf-8")).hexdigest()
    )
    print(
        "GASLUX_Q4OS_NATIVE_COW_GUARD_BASE_SHA256="
        + hashlib.sha256(native_original.encode("utf-8")).hexdigest()
    )
    print(
        "GASLUX_Q4OS_NATIVE_COW_GUARD_PATCHED_SHA256="
        + hashlib.sha256(native_replacement.encode("utf-8")).hexdigest()
    )
    print("GASLUX_Q4OS_PRODUCTION_INSTALLER_UNCHANGED=true")


if __name__ == "__main__":
    main()
