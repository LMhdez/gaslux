from pathlib import Path, PurePosixPath

import pytest
from tools.ntfs3g_loopback_integration import verify_ntfs3g_execve


def write_trace(tmp_path: Path, line: str) -> Path:
    trace = tmp_path / "execve.trace"
    trace.write_text(line, encoding="utf-8")
    return trace


def test_mount_frontend_execve_does_not_prove_helper_received_options(tmp_path):
    device = "/dev/loop7"
    mountpoint = PurePosixPath("/tmp/gaslux-ntfs-test/mount")
    trace = write_trace(
        tmp_path,
        (
            '100 execve("/usr/bin/mount", ["/usr/bin/mount", "-t", "ntfs-3g", '
            f'"-o", "ro,norecover", "{device}", "{mountpoint}"], 0x1 /* env */) = 0\n'
        ),
    )

    with pytest.raises(RuntimeError, match="NTFS-3G helper"):
        verify_ntfs3g_execve(trace, device, mountpoint)


def test_successful_helper_execve_proves_exact_device_target_and_options(tmp_path):
    device = "/dev/loop7"
    mountpoint = PurePosixPath("/tmp/gaslux-ntfs-test/mount")
    helper = (
        '101 execve("/sbin/mount.ntfs-3g", ["/sbin/mount.ntfs-3g", '
        f'"{device}", "{mountpoint}", "-o", "ro,norecover"], 0x1 /* env */) = 0'
    )
    trace = write_trace(tmp_path, helper + "\n")

    assert verify_ntfs3g_execve(trace, device, mountpoint) == helper


def test_failed_helper_execve_does_not_prove_options_reached_helper(tmp_path):
    device = "/dev/loop7"
    mountpoint = PurePosixPath("/tmp/gaslux-ntfs-test/mount")
    trace = write_trace(
        tmp_path,
        (
            '101 execve("/sbin/mount.ntfs-3g", ["/sbin/mount.ntfs-3g", '
            f'"{device}", "{mountpoint}", "-o", "ro,norecover"], 0x1 /* env */) '
            "= -1 EACCES (Permission denied)\n"
        ),
    )

    with pytest.raises(RuntimeError, match="NTFS-3G helper"):
        verify_ntfs3g_execve(trace, device, mountpoint)


def test_helper_execve_must_include_both_readonly_and_norecover_options(tmp_path):
    device = "/dev/loop7"
    mountpoint = PurePosixPath("/tmp/gaslux-ntfs-test/mount")
    trace = write_trace(
        tmp_path,
        (
            '101 execve("/sbin/mount.ntfs-3g", ["/sbin/mount.ntfs-3g", '
            f'"{device}", "{mountpoint}", "-o", "ro"], 0x1 /* env */) = 0\n'
        ),
    )

    with pytest.raises(RuntimeError, match="NTFS-3G helper"):
        verify_ntfs3g_execve(trace, device, mountpoint)
