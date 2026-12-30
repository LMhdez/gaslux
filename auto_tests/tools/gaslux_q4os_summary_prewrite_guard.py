#!/usr/bin/env python3
"""Create and validate private Q4OS Summary lab images before any writer runs."""

from __future__ import annotations

import contextlib
import errno
import hashlib
import importlib.util
import json
import os
import signal
import stat
import struct
import subprocess
import sys
import time
from pathlib import Path

IMAGE_SIZES = {
    "efi-disk.img": 32 * 1024**3,
    "efi-part.img": 512 * 1024**2,
}
OVERLAY_NAME = "q4os-native-calamares-view-only.qcow2"
QEMU_GRAPH_TOKEN = "@GASLUX_Q4OS_FD_BLOCK_GRAPH@"
QCOW2_MAGIC = b"QFI\xfb"
QCOW2_HEADER_SIZE_V3 = 104
MAX_OVERLAY_BYTES = 128 * 1024**2
SNAPSHOT_NAME = "q4os-recovery-snapshot.qcow2"
FD_GRAPH_LAUNCH_ENABLE = "reviewed-linux-adversarial-and-independent-review"
QCOW2_NODE_NAMES = {
    "base_file": "gaslux-q4os-base-file",
    "base": "gaslux-q4os-base",
    "overlay_file": "gaslux-q4os-overlay-file",
    "overlay": "labefi",
}


class PrewriteRefusal(RuntimeError):
    pass


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise PrewriteRefusal(message)


def _lab_workspace(workspace: Path) -> int:
    _require(os.name == "posix", "Q4OS pre-write guard requires POSIX file ownership")
    _require(
        os.environ.get("GITHUB_ACTIONS") == "true"
        and os.environ.get("GASLUX_Q4OS_GRAPHICS_LAB_ONLY") == "1"
        and os.environ.get("GASLUX_Q4OS_NATIVE_COW_VIEW_ONLY") == "yes"
        and os.environ.get("GITHUB_RUN_ID", "").isdigit(),
        "Q4OS image creation requires the exact disposable Actions lab opt-in",
    )
    runner_temp_value = os.environ.get("RUNNER_TEMP", "")
    _require(bool(runner_temp_value), "Missing Actions runner temporary workspace")
    runner_temp = Path(runner_temp_value)
    _require(runner_temp.is_absolute(), "Runner temporary path must be absolute")
    try:
        runner_temp_real = runner_temp.resolve(strict=True)
        runner_temp_stat = runner_temp.lstat()
        workspace_real = workspace.resolve(strict=True)
        workspace_stat = workspace.lstat()
    except OSError as exc:
        raise PrewriteRefusal("Runner or image workspace is unavailable") from exc
    _require(
        runner_temp_real == runner_temp
        and workspace_real == workspace
        and workspace.parent == runner_temp,
        "Image workspace must be a direct, non-symlink child of RUNNER_TEMP",
    )
    _require(
        stat.S_ISDIR(runner_temp_stat.st_mode) and runner_temp_stat.st_uid == os.getuid(),
        "RUNNER_TEMP must be a real directory owned by the runner",
    )
    _require(
        workspace.name.startswith("gaslux-q4os-graphics-") and "," not in str(workspace),
        "Unexpected or QEMU-unsafe image workspace",
    )
    _require(
        stat.S_ISDIR(workspace_stat.st_mode)
        and workspace_stat.st_uid == os.getuid()
        and workspace_stat.st_mode & 0o077 == 0,
        "Image workspace must be runner-owned and private",
    )
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        directory_fd = os.open(workspace, flags)
    except OSError as exc:
        raise PrewriteRefusal("Cannot safely open image workspace") from exc
    try:
        opened = os.fstat(directory_fd)
        _require(
            (opened.st_dev, opened.st_ino) == (workspace_stat.st_dev, workspace_stat.st_ino)
            and opened.st_uid == os.getuid()
            and opened.st_mode & 0o077 == 0,
            "Image workspace changed during validation",
        )
    except Exception:
        os.close(directory_fd)
        raise
    return directory_fd


def _check_file_stat(data: os.stat_result, name: str, expected_size: int | None) -> None:
    _require(stat.S_ISREG(data.st_mode), f"{name} must be a regular file")
    _require(data.st_uid == os.getuid(), f"{name} owner mismatch")
    _require(data.st_mode & 0o077 == 0, f"{name} must be private")
    _require(data.st_nlink == 1, f"{name} must have exactly one link")
    if expected_size is not None:
        _require(data.st_size == expected_size, f"{name} size mismatch")
    else:
        _require(data.st_size > 0, f"{name} is empty")


def _assert_named_fd(
    directory_fd: int, name: str, file_fd: int, expected_size: int | None
) -> os.stat_result:
    try:
        path_stat = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
    except OSError as exc:
        raise PrewriteRefusal(f"Cannot safely inspect {name}") from exc
    opened = os.fstat(file_fd)
    _check_file_stat(opened, name, expected_size)
    _require(
        (path_stat.st_dev, path_stat.st_ino) == (opened.st_dev, opened.st_ino),
        f"{name} path no longer names the validated open file",
    )
    return opened


def _open_named_file(
    directory_fd: int,
    name: str,
    expected_size: int | None,
    access: int = os.O_RDWR,
) -> int:
    _require(
        name in (*IMAGE_SIZES, OVERLAY_NAME, "BOOTX64.EFI"),
        f"Unexpected lab file: {name}",
    )
    try:
        path_stat = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
        file_fd = os.open(
            name,
            access | os.O_NOFOLLOW | os.O_CLOEXEC,
            dir_fd=directory_fd,
        )
    except OSError as exc:
        raise PrewriteRefusal(f"Cannot safely open {name}") from exc
    try:
        opened = os.fstat(file_fd)
        _check_file_stat(opened, name, expected_size)
        _require(
            (path_stat.st_dev, path_stat.st_ino) == (opened.st_dev, opened.st_ino),
            f"{name} changed during open",
        )
        return file_fd
    except Exception:
        os.close(file_fd)
        raise


def _proc_fd_path(file_fd: int) -> str:
    path = f"/proc/self/fd/{file_fd}"
    try:
        proc_stat = os.stat(path)
        opened = os.fstat(file_fd)
        _require(
            (proc_stat.st_dev, proc_stat.st_ino) == (opened.st_dev, opened.st_ino),
            "procfs fd mismatch",
        )
    except OSError as exc:
        raise PrewriteRefusal("Descriptor-bound writers require Linux /proc/self/fd") from exc
    return path


def _validate_qcow2_overlay_fd(file_fd: int) -> None:
    data = os.pread(file_fd, QCOW2_HEADER_SIZE_V3, 0)
    _require(len(data) == QCOW2_HEADER_SIZE_V3, "Truncated QCOW2 v3 header")
    magic, version = struct.unpack_from(">II", data, 0)
    backing_offset = struct.unpack_from(">Q", data, 8)[0]
    backing_size = struct.unpack_from(">I", data, 16)[0]
    cluster_bits = struct.unpack_from(">I", data, 20)[0]
    virtual_size = struct.unpack_from(">Q", data, 24)[0]
    header_length = struct.unpack_from(">I", data, 100)[0]
    _require(magic == QCOW2_MAGIC and version == 3, "Overlay must be QCOW2 v3")
    _require(
        backing_offset == 0 and backing_size == 0,
        "Reject QCOW2 header backing path; backing must be an explicit validated node",
    )
    _require(9 <= cluster_bits <= 21, "Unexpected QCOW2 cluster size")
    _require(
        virtual_size == IMAGE_SIZES["efi-disk.img"],
        "QCOW2 overlay virtual size mismatch",
    )
    cluster_size = 1 << cluster_bits
    _require(
        QCOW2_HEADER_SIZE_V3 <= header_length <= cluster_size
        and cluster_size * 2 <= os.fstat(file_fd).st_size <= MAX_OVERLAY_BYTES,
        "Invalid QCOW2 header length or metadata size",
    )


def sparse_content_sha256_fd(file_fd: int) -> str:
    info = os.fstat(file_fd)
    _require(stat.S_ISREG(info.st_mode), "Checkpoint image descriptor is not regular")
    digest = hashlib.sha256()
    digest.update(b"GASLUX-SPARSE-FILE-V1\n")
    digest.update(struct.pack(">Q", info.st_size))
    position = 0
    use_sparse = hasattr(os, "SEEK_DATA") and hasattr(os, "SEEK_HOLE")
    while use_sparse and position < info.st_size:
        try:
            data_start = os.lseek(file_fd, position, os.SEEK_DATA)
        except OSError as exc:
            if exc.errno == errno.ENXIO:
                break
            if exc.errno in (errno.EINVAL, errno.ENOTSUP, errno.ENOSYS):
                use_sparse = False
                break
            raise
        try:
            hole_start = os.lseek(file_fd, data_start, os.SEEK_HOLE)
        except OSError as exc:
            if exc.errno in (errno.EINVAL, errno.ENOTSUP, errno.ENOSYS):
                use_sparse = False
                break
            raise
        _require(hole_start > data_start, "Invalid sparse-file extent")
        digest.update(struct.pack(">QQ", data_start, hole_start - data_start))
        cursor = data_start
        while cursor < hole_start:
            chunk = os.pread(file_fd, min(8 * 1024 * 1024, hole_start - cursor), cursor)
            _require(bool(chunk), "Checkpoint image was truncated while hashing")
            digest.update(chunk)
            cursor += len(chunk)
        position = hole_start
    if not use_sparse:
        digest = hashlib.sha256()
        digest.update(b"GASLUX-SPARSE-FILE-V1\n")
        digest.update(struct.pack(">Q", info.st_size))
        position = 0
        while position < info.st_size:
            chunk = os.pread(file_fd, min(8 * 1024 * 1024, info.st_size - position), position)
            _require(bool(chunk), "Checkpoint image was truncated while hashing")
            digest.update(chunk)
            position += len(chunk)
    return digest.hexdigest()


def _sha256_fd(file_fd: int) -> str:
    info = os.fstat(file_fd)
    _require(
        stat.S_ISREG(info.st_mode) and info.st_size <= MAX_OVERLAY_BYTES,
        "Overlay descriptor is invalid or oversized",
    )
    digest = hashlib.sha256()
    position = 0
    while position < info.st_size:
        chunk = os.pread(file_fd, min(1024 * 1024, info.st_size - position), position)
        _require(bool(chunk), "Overlay changed size while hashing")
        digest.update(chunk)
        position += len(chunk)
    _require(os.fstat(file_fd).st_size == info.st_size, "Overlay size changed while hashing")
    return digest.hexdigest()


def _qemu_fd_graph_arguments(base_fd: int, overlay_fd: int) -> list[str]:
    base_file = _proc_fd_path(base_fd)
    overlay_file = _proc_fd_path(overlay_fd)
    nodes = (
        {
            "driver": "file",
            "filename": base_file,
            "node-name": QCOW2_NODE_NAMES["base_file"],
            "read-only": True,
        },
        {
            "driver": "raw",
            "file": QCOW2_NODE_NAMES["base_file"],
            "node-name": QCOW2_NODE_NAMES["base"],
            "read-only": True,
        },
        {
            "driver": "file",
            "filename": overlay_file,
            "node-name": QCOW2_NODE_NAMES["overlay_file"],
            "read-only": True,
        },
        {
            "driver": "qcow2",
            "file": QCOW2_NODE_NAMES["overlay_file"],
            "backing": QCOW2_NODE_NAMES["base"],
            "node-name": QCOW2_NODE_NAMES["overlay"],
            "read-only": True,
        },
    )
    return [
        argument
        for node in nodes
        for argument in (
            "-blockdev",
            json.dumps(node, separators=(",", ":"), sort_keys=True),
        )
    ]


def _create_qcow2_overlay_fd(directory_fd: int) -> int:
    try:
        writer_fd = os.open(
            OVERLAY_NAME,
            os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC,
            0o600,
            dir_fd=directory_fd,
        )
    except OSError as exc:
        raise PrewriteRefusal("Cannot exclusively create the QEMU overlay") from exc
    try:
        opened = os.fstat(writer_fd)
        _require(
            stat.S_ISREG(opened.st_mode)
            and opened.st_uid == os.getuid()
            and opened.st_mode & 0o077 == 0
            and opened.st_nlink == 1
            and opened.st_size == 0,
            "New QEMU overlay is not a private, empty regular file",
        )
        writer_path = _proc_fd_path(writer_fd)
        try:
            subprocess.run(
                [
                    "qemu-img",
                    "create",
                    "-f",
                    "qcow2",
                    "-o",
                    "compat=1.1,cluster_size=65536",
                    writer_path,
                    str(IMAGE_SIZES["efi-disk.img"]),
                ],
                check=True,
                capture_output=True,
                pass_fds=(writer_fd,),
            )
        except (OSError, subprocess.CalledProcessError) as exc:
            raise PrewriteRefusal("Descriptor-bound QEMU overlay creation failed") from exc
        _assert_named_fd(directory_fd, OVERLAY_NAME, writer_fd, None)
        overlay_fd = os.open(writer_path, os.O_RDONLY | os.O_CLOEXEC)
        try:
            written = os.fstat(writer_fd)
            readonly = os.fstat(overlay_fd)
            _require(
                (written.st_dev, written.st_ino) == (readonly.st_dev, readonly.st_ino),
                "QCOW2 overlay changed identity while switching to read-only FD",
            )
            _assert_named_fd(directory_fd, OVERLAY_NAME, overlay_fd, None)
            _validate_qcow2_overlay_fd(overlay_fd)
        except Exception:
            os.close(overlay_fd)
            raise
        os.close(writer_fd)
        return overlay_fd
    except Exception:
        with contextlib.suppress(OSError):
            os.close(writer_fd)
        raise


def _open_private_regular(path: Path) -> int:
    _require(path.is_absolute() and not path.is_symlink(), "Unsafe Q4OS snapshot path")
    try:
        before = path.lstat()
        _check_file_stat(before, path.name, None)
        file_fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as exc:
        raise PrewriteRefusal("Cannot safely open signed Q4OS snapshot") from exc
    try:
        opened = os.fstat(file_fd)
        _check_file_stat(opened, path.name, None)
        _require(
            (before.st_dev, before.st_ino) == (opened.st_dev, opened.st_ino),
            "Q4OS snapshot changed identity while opening",
        )
        return file_fd
    except Exception:
        os.close(file_fd)
        raise


def _assert_path_fd(path: Path, file_fd: int) -> None:
    try:
        named = path.lstat()
    except OSError as exc:
        raise PrewriteRefusal("Cannot revalidate descriptor-bound evidence path") from exc
    opened = os.fstat(file_fd)
    _check_file_stat(opened, path.name, None)
    _require(
        (named.st_dev, named.st_ino) == (opened.st_dev, opened.st_ino),
        "Evidence path no longer names its validated open descriptor",
    )


def _load_native_guard(path: Path):
    _require(path.is_absolute() and path.is_file() and not path.is_symlink(), "Unsafe native guard")
    spec = importlib.util.spec_from_file_location("gaslux_q4os_native_cow_view_guard", path)
    _require(spec is not None and spec.loader is not None, "Cannot load native Q4OS guard")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def run_qemu_fd_graph(
    workspace: Path,
    guard_script: Path,
    plan_dir: Path,
    snapshot_dir: Path,
    evidence: Path,
    command: list[str],
) -> int:
    """Run QEMU, then revalidate plan/snapshot and in-place image hashes on held FDs."""
    _require(
        os.environ.get("GASLUX_Q4OS_FD_GRAPH_ENABLE") == FD_GRAPH_LAUNCH_ENABLE,
        "Q4OS guest remains blocked pending Linux adversarial tests and independent review",
    )
    _require(os.name == "posix", "Descriptor-bound QEMU graph requires POSIX")
    _require(command and command.count(QEMU_GRAPH_TOKEN) == 1, "Missing unique QEMU graph token")
    native = _load_native_guard(guard_script)
    directory_fd = _lab_workspace(workspace)
    file_fds: list[int] = []
    child: subprocess.Popen | None = None
    stop_requested = False
    timed_out = False
    old_handlers: dict[int, object] = {}
    original_env = {
        key: os.environ.get(key)
        for key in (
            "GASLUX_Q4OS_BASE_FD",
            "GASLUX_Q4OS_OVERLAY_FD",
            "GASLUX_Q4OS_SNAPSHOT_FD",
            "GASLUX_Q4OS_FD_GRAPH_FDS",
            "GASLUX_Q4OS_OVERLAY_SHA256_BEFORE",
            "GASLUX_Q4OS_BASE_SPARSE_SHA256_BEFORE",
            "GASLUX_Q4OS_FD_GRAPH_PHASE",
        )
    }
    launch_env = os.environ.copy()
    try:
        base_fd = _open_named_file(
            directory_fd,
            "efi-disk.img",
            IMAGE_SIZES["efi-disk.img"],
            os.O_RDONLY,
        )
        file_fds.append(base_fd)
        snapshot_fd = _open_private_regular(snapshot_dir / SNAPSHOT_NAME)
        file_fds.append(snapshot_fd)
        _assert_path_fd(snapshot_dir / SNAPSHOT_NAME, snapshot_fd)
        overlay_fd = _create_qcow2_overlay_fd(directory_fd)
        file_fds.append(overlay_fd)
        _validate_qcow2_overlay_fd(overlay_fd)
        _assert_named_fd(directory_fd, "efi-disk.img", base_fd, IMAGE_SIZES["efi-disk.img"])
        _assert_named_fd(directory_fd, OVERLAY_NAME, overlay_fd, None)
        _assert_path_fd(snapshot_dir / SNAPSHOT_NAME, snapshot_fd)

        graph = _qemu_fd_graph_arguments(base_fd, overlay_fd)
        expanded = [piece for argument in command for piece in (graph if argument == QEMU_GRAPH_TOKEN else [argument])]
        _require(
            not any(
                path in argument
                for path in (str(workspace / "efi-disk.img"), str(workspace / OVERLAY_NAME))
                for argument in expanded
            ),
            "Refuse path-based QEMU image argument",
        )

        overlay_hash_before = _sha256_fd(overlay_fd)
        base_hash_before = sparse_content_sha256_fd(base_fd)
        fd_env = os.environ.copy()
        fd_env.update(
            {
                "GASLUX_Q4OS_BASE_FD": str(base_fd),
                "GASLUX_Q4OS_OVERLAY_FD": str(overlay_fd),
                "GASLUX_Q4OS_SNAPSHOT_FD": str(snapshot_fd),
                "GASLUX_Q4OS_FD_GRAPH_FDS": ",".join(
                    str(item) for item in (base_fd, overlay_fd, snapshot_fd)
                ),
                "GASLUX_Q4OS_OVERLAY_SHA256_BEFORE": overlay_hash_before,
                "GASLUX_Q4OS_BASE_SPARSE_SHA256_BEFORE": base_hash_before,
            }
        )

        def verify_phase(phase: str) -> None:
            os.environ.update(fd_env)
            os.environ["GASLUX_Q4OS_FD_GRAPH_PHASE"] = phase
            native.verify(workspace, plan_dir, snapshot_dir, evidence)

        verify_phase("preflight")
        _assert_named_fd(directory_fd, "efi-disk.img", base_fd, IMAGE_SIZES["efi-disk.img"])
        _assert_named_fd(directory_fd, OVERLAY_NAME, overlay_fd, None)
        _assert_path_fd(snapshot_dir / SNAPSHOT_NAME, snapshot_fd)
        _require(
            sparse_content_sha256_fd(base_fd) == base_hash_before
            and _sha256_fd(overlay_fd) == overlay_hash_before,
            "Image bytes changed in-place between preflight and QEMU launch",
        )

        def forward_signal(signum, _frame):
            nonlocal stop_requested
            stop_requested = True
            if child is not None and child.poll() is None:
                child.send_signal(signum)

        for signum in (signal.SIGTERM, signal.SIGINT):
            old_handlers[signum] = signal.signal(signum, forward_signal)
        try:
                child = subprocess.Popen(expanded, pass_fds=tuple(file_fds), env=launch_env)
        except (OSError, subprocess.SubprocessError) as exc:
            raise PrewriteRefusal("Descriptor-bound QEMU launch failed") from exc

        deadline = time.monotonic() + 720
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                child.terminate()
                try:
                    child.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()
                break
            try:
                qemu_returncode = child.wait(timeout=min(1, remaining))
                break
            except subprocess.TimeoutExpired:
                continue

        _assert_named_fd(directory_fd, "efi-disk.img", base_fd, IMAGE_SIZES["efi-disk.img"])
        _assert_named_fd(directory_fd, OVERLAY_NAME, overlay_fd, None)
        _assert_path_fd(snapshot_dir / SNAPSHOT_NAME, snapshot_fd)
        verify_phase("postflight")
        _require(not timed_out, "Descriptor-bound QEMU exceeded the 720-second deadline")
        _require(
            qemu_returncode == 0 or stop_requested,
            "QEMU failed before the guarded Summary session completed",
        )
        _require(
            sparse_content_sha256_fd(base_fd) == base_hash_before,
            "Base changed in-place during QEMU use",
        )
        _require(
            _sha256_fd(overlay_fd) == overlay_hash_before,
            "Overlay changed in-place during QEMU use",
        )
        return 0
    finally:
        if child is not None and child.poll() is None:
            child.terminate()
            with contextlib.suppress(subprocess.TimeoutExpired):
                child.wait(timeout=5)
            if child.poll() is None:
                child.kill()
                child.wait()
        for signum, handler in old_handlers.items():
            signal.signal(signum, handler)
        for file_fd in file_fds:
            with contextlib.suppress(OSError):
                os.close(file_fd)
        for key, value in original_env.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        os.close(directory_fd)


def _run_fd_command(
    directory_fd: int,
    file_fds: dict[str, int],
    expected_sizes: dict[str, int | None],
    command: list[str],
) -> subprocess.CompletedProcess[str]:
    _require(bool(command), "Refuse empty image-writer command")
    _require(
        set(file_fds) == set(expected_sizes),
        "Image-writer descriptor set is inconsistent",
    )
    for name, file_fd in file_fds.items():
        _assert_named_fd(directory_fd, name, file_fd, expected_sizes[name])

    fd_paths = {name: _proc_fd_path(file_fd) for name, file_fd in file_fds.items()}
    bound_command: list[str] = []
    for argument in command:
        replaced = argument
        for name, path in fd_paths.items():
            replaced = replaced.replace(f"@FD:{name}@", path)
        _require("@FD:" not in replaced, "Unbound image path in writer command")
        bound_command.append(replaced)

    try:
        result = subprocess.run(
            bound_command,
            check=True,
            pass_fds=tuple(file_fds.values()),
            text=True,
            capture_output=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise PrewriteRefusal("Descriptor-bound image writer failed") from exc

    for name, file_fd in file_fds.items():
        _assert_named_fd(directory_fd, name, file_fd, expected_sizes[name])
    return result


def _create_sparse_image_fd(directory_fd: int, name: str) -> int:
    _require(name in IMAGE_SIZES, "Unknown Q4OS lab image name")
    try:
        file_fd = os.open(
            name,
            os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC,
            0o600,
            dir_fd=directory_fd,
        )
    except OSError as exc:
        raise PrewriteRefusal(f"Refuse preexisting or unsafe image: {name}") from exc
    try:
        initial = os.fstat(file_fd)
        _check_file_stat(initial, name, 0)
        _assert_named_fd(directory_fd, name, file_fd, 0)
        os.ftruncate(file_fd, IMAGE_SIZES[name])
        os.fsync(file_fd)
        _assert_named_fd(directory_fd, name, file_fd, IMAGE_SIZES[name])
        return file_fd
    except Exception:
        try:
            current = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
            opened = os.fstat(file_fd)
            if (current.st_dev, current.st_ino) == (opened.st_dev, opened.st_ino):
                os.unlink(name, dir_fd=directory_fd)
        except OSError:
            pass
        os.close(file_fd)
        raise


def create_image(workspace: Path, name: str) -> None:
    directory_fd = _lab_workspace(workspace)
    try:
        file_fd = _create_sparse_image_fd(directory_fd, name)
        try:
            _assert_named_fd(directory_fd, name, file_fd, IMAGE_SIZES[name])
        finally:
            os.close(file_fd)
    finally:
        os.close(directory_fd)


def verify_image(workspace: Path, name: str) -> None:
    _require(name in IMAGE_SIZES, "Unknown Q4OS lab image name")
    directory_fd = _lab_workspace(workspace)
    file_fd = -1
    try:
        file_fd = _open_named_file(directory_fd, name, IMAGE_SIZES[name], os.O_RDONLY)
        _assert_named_fd(directory_fd, name, file_fd, IMAGE_SIZES[name])
    finally:
        if file_fd >= 0:
            os.close(file_fd)
        os.close(directory_fd)


def run_bound_image_command(workspace: Path, name: str, command: list[str]) -> None:
    """Run a testable image command with its target held open through exec."""
    _require(name in IMAGE_SIZES, "Unknown Q4OS lab image name")
    directory_fd = _lab_workspace(workspace)
    file_fd = -1
    try:
        file_fd = _open_named_file(directory_fd, name, IMAGE_SIZES[name])
        _run_fd_command(
            directory_fd,
            {name: file_fd},
            {name: IMAGE_SIZES[name]},
            command,
        )
    finally:
        if file_fd >= 0:
            os.close(file_fd)
        os.close(directory_fd)


def prepare_images(workspace: Path, boot_name: str) -> None:
    _require(boot_name == "BOOTX64.EFI", "Unexpected EFI boot image name")
    directory_fd = _lab_workspace(workspace)
    file_fds: dict[str, int] = {}
    expected_sizes: dict[str, int | None] = {}
    succeeded = False
    try:
        file_fds["efi-disk.img"] = _create_sparse_image_fd(directory_fd, "efi-disk.img")
        expected_sizes["efi-disk.img"] = IMAGE_SIZES["efi-disk.img"]
        _run_fd_command(
            directory_fd,
            file_fds,
            expected_sizes,
            [
                "sgdisk",
                "--zap-all",
                "--new=1:2048:+512M",
                "--typecode=1:EF00",
                "--change-name=1:GASLUX-LAB-ESP",
                "@FD:efi-disk.img@",
            ],
        )

        file_fds["efi-part.img"] = _create_sparse_image_fd(directory_fd, "efi-part.img")
        expected_sizes["efi-part.img"] = IMAGE_SIZES["efi-part.img"]
        _run_fd_command(
            directory_fd,
            file_fds,
            expected_sizes,
            [
                "mkfs.vfat",
                "-F",
                "32",
                "-n",
                "GASLUXLAB",
                "@FD:efi-part.img@",
            ],
        )
        _run_fd_command(
            directory_fd,
            file_fds,
            expected_sizes,
            ["mmd", "-i", "@FD:efi-part.img@", "::/EFI"],
        )
        _run_fd_command(
            directory_fd,
            file_fds,
            expected_sizes,
            ["mmd", "-i", "@FD:efi-part.img@", "::/EFI/BOOT"],
        )

        file_fds[boot_name] = _open_named_file(
            directory_fd,
            boot_name,
            None,
            os.O_RDONLY,
        )
        expected_sizes[boot_name] = None
        _run_fd_command(
            directory_fd,
            file_fds,
            expected_sizes,
            [
                "mcopy",
                "-i",
                "@FD:efi-part.img@",
                "@FD:BOOTX64.EFI@",
                "::/EFI/BOOT/BOOTX64.EFI",
            ],
        )

        _run_fd_command(
            directory_fd,
            file_fds,
            expected_sizes,
            [
                "dd",
                "if=@FD:efi-part.img@",
                "of=@FD:efi-disk.img@",
                "bs=512",
                "seek=2048",
                "conv=notrunc",
                "status=none",
            ],
        )
        succeeded = True
    finally:
        for name, file_fd in file_fds.items():
            if not succeeded and name in IMAGE_SIZES:
                try:
                    current = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
                    opened = os.fstat(file_fd)
                    if (current.st_dev, current.st_ino) == (opened.st_dev, opened.st_ino):
                        os.unlink(name, dir_fd=directory_fd)
                except OSError:
                    pass
            os.close(file_fd)
        os.close(directory_fd)


def verify_overlay(workspace: Path) -> None:
    directory_fd = _lab_workspace(workspace)
    opened: list[int] = []
    try:
        opened.append(
            _open_named_file(
                directory_fd,
                "efi-disk.img",
                IMAGE_SIZES["efi-disk.img"],
                os.O_RDONLY,
            )
        )
        opened.append(_open_named_file(directory_fd, OVERLAY_NAME, None, os.O_RDONLY))
        _assert_named_fd(
            directory_fd,
            "efi-disk.img",
            opened[0],
            IMAGE_SIZES["efi-disk.img"],
        )
        _assert_named_fd(directory_fd, OVERLAY_NAME, opened[1], None)
        raise PrewriteRefusal(
            "QEMU Summary blocked: descriptor-bound graph prototype is not connected "
            "to overlay creation and post-guest verification"
        )
    finally:
        for file_fd in opened:
            os.close(file_fd)
        os.close(directory_fd)


def main(argv: list[str]) -> int:
    try:
        if len(argv) == 4 and argv[1] == "create-image":
            create_image(Path(argv[2]), argv[3])
        elif len(argv) == 4 and argv[1] == "verify-image":
            verify_image(Path(argv[2]), argv[3])
        elif len(argv) == 4 and argv[1] == "prepare-images":
            prepare_images(Path(argv[2]), argv[3])
        elif len(argv) == 3 and argv[1] == "verify-overlay":
            verify_overlay(Path(argv[2]))
        elif len(argv) >= 9 and argv[1] == "run-qemu" and argv[7] == "--":
            return run_qemu_fd_graph(
                Path(argv[2]),
                Path(argv[3]),
                Path(argv[4]),
                Path(argv[5]),
                Path(argv[6]),
                argv[8:],
            )
        else:
            raise PrewriteRefusal(
                "Usage: guard create-image|verify-image|prepare-images WORKSPACE IMAGE; "
                "verify-overlay WORKSPACE; or run-qemu WORKSPACE GUARD PLAN SNAPSHOT EVIDENCE -- QEMU..."
            )
    except (PrewriteRefusal, OSError, ValueError) as exc:
        print("GASLUX_Q4OS_PREWRITE_REFUSED=" + str(exc), file=sys.stderr)
        return 1
    print("GASLUX_Q4OS_PREWRITE_GUARD=PASS", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
