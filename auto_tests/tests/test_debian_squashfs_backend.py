from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
HELPER = ROOT / "assets/live/libertix-distribution-common.sh"

UNSQUASHFS_STUB = """#!/usr/bin/env bash
set -euo pipefail
case "$1" in
  -ll)
    path="$3"
    case " ${MOCK_MISSING_PATHS:-} " in
      *" $path "*) exit 0 ;;
    esac
    printf -- '-rw-r--r-- root/root 16 2026-01-01 00:00 squashfs-root/%s\n' "$path"
    ;;
  -cat)
    [ "$3" = "etc/os-release" ]
    cat "$MOCK_OS_RELEASE"
    ;;
  *)
    echo "unexpected unsquashfs arguments: $*" >&2
    exit 2
    ;;
esac
"""


def _run_identity_check(
    tmp_path: Path,
    *,
    expected_id: str,
    os_release: str,
    missing_paths: tuple[str, ...] = (),
    rootfs_exists: bool = True,
) -> subprocess.CompletedProcess[str]:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    stub = bin_dir / "unsquashfs"
    stub.write_text(UNSQUASHFS_STUB, encoding="utf-8")
    stub.chmod(0o755)

    rootfs = tmp_path / "filesystem.squashfs"
    if rootfs_exists:
        rootfs.write_bytes(b"synthetic fixture; never mounted or written as a disk")

    release_file = tmp_path / "os-release"
    release_file.write_text(os_release, encoding="utf-8")

    env = os.environ.copy()
    env.update(
        PATH=f"{bin_dir}{os.pathsep}{env.get('PATH', '')}",
        MOCK_OS_RELEASE=str(release_file),
        MOCK_MISSING_PATHS=" ".join(missing_paths),
    )
    return subprocess.run(
        [
            "bash",
            "-e",
            "-c",
            'source "$1"; assert_distribution_rootfs_compatible_or_die "$2" "$3"',
            "bash",
            str(HELPER),
            str(rootfs),
            expected_id,
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


@pytest.mark.parametrize(
    ("expected_id", "os_release"),
    [
        ("linuxmint", "ID=linuxmint\nID_LIKE=ubuntu debian\n"),
        ("zorin", 'ID=zorin\nID_LIKE="ubuntu debian"\n'),
    ],
)
def test_official_legacy_distributions_pass_exact_identity_and_family_gate(
    tmp_path: Path, expected_id: str, os_release: str
) -> None:
    result = _run_identity_check(tmp_path, expected_id=expected_id, os_release=os_release)
    assert result.returncode == 0, result.stderr
    assert f"ID={expected_id}" in result.stdout


def test_mint_payload_cannot_claim_zorin_identity(tmp_path: Path) -> None:
    result = _run_identity_check(
        tmp_path,
        expected_id="zorin",
        os_release="ID=linuxmint\nID_LIKE=ubuntu debian\n",
    )
    assert result.returncode != 0
    assert "Distribution identity mismatch" in result.stderr


def test_debian_family_payload_missing_required_initramfs_tool_is_rejected(
    tmp_path: Path,
) -> None:
    result = _run_identity_check(
        tmp_path,
        expected_id="linuxmint",
        os_release="ID=linuxmint\nID_LIKE=ubuntu debian\n",
        missing_paths=("usr/bin/lsinitramfs",),
    )
    assert result.returncode != 0
    assert "missing required capability: usr/bin/lsinitramfs" in result.stderr


def test_exact_identity_outside_debian_ubuntu_family_is_rejected(
    tmp_path: Path,
) -> None:
    result = _run_identity_check(
        tmp_path,
        expected_id="alpine",
        os_release="ID=alpine\nID_LIKE=alpine\n",
    )
    assert result.returncode != 0
    assert "not in the Debian/Ubuntu family" in result.stderr


def test_missing_squashfs_payload_is_rejected_before_inspection(tmp_path: Path) -> None:
    result = _run_identity_check(
        tmp_path,
        expected_id="linuxmint",
        os_release="ID=linuxmint\nID_LIKE=ubuntu debian\n",
        rootfs_exists=False,
    )
    assert result.returncode != 0
    assert "Distribution root filesystem is missing" in result.stderr


@pytest.mark.parametrize(
    "missing_path",
    [
        "etc/os-release",
        "var/lib/dpkg/status",
        "usr/sbin/update-grub",
        "usr/sbin/update-initramfs",
        "usr/bin/lsinitramfs",
    ],
)
def test_each_required_debian_install_capability_is_enforced(
    tmp_path: Path, missing_path: str
) -> None:
    result = _run_identity_check(
        tmp_path,
        expected_id="linuxmint",
        os_release="ID=linuxmint\nID_LIKE=ubuntu debian\n",
        missing_paths=(missing_path,),
    )
    assert result.returncode != 0
    assert f"missing required capability: {missing_path}" in result.stderr


@pytest.mark.parametrize(
    "os_release",
    [
        "ID=\nID_LIKE=ubuntu debian\n",
        "ID=LinuxMint\nID_LIKE=ubuntu debian\n",
        "ID=linuxmint invalid\nID_LIKE=ubuntu debian\n",
    ],
)
def test_missing_or_malformed_distribution_id_is_rejected(tmp_path: Path, os_release: str) -> None:
    result = _run_identity_check(
        tmp_path,
        expected_id="linuxmint",
        os_release=os_release,
    )
    assert result.returncode != 0
    assert (
        "invalid or missing os-release ID" in result.stderr
        or "Distribution identity mismatch" in result.stderr
    )


Q4OS_UNSQUASHFS_STUB = """#!/usr/bin/env bash
set -euo pipefail
case "$1" in
  -ll)
    path="$3"
    case " ${MOCK_MISSING_PATHS:-} " in
      *" $path "*) exit 0 ;;
    esac
    printf -- '-rw-r--r-- root/root 16 2026-01-01 00:00 squashfs-root/%s\\n' "$path"
    ;;
  -cat)
    case "$3" in
      etc/os-release) cat "$MOCK_OS_RELEASE" ;;
      etc/q4os_version) printf '%s\\n' "${MOCK_Q4OS_VERSION:-}" ;;
      *) exit 2 ;;
    esac
    ;;
  *)
    exit 2
    ;;
esac
"""


def _run_q4os_check(
    tmp_path: Path,
    *,
    os_release: str,
    q4os_version: str,
    missing_paths: tuple[str, ...] = (),
) -> subprocess.CompletedProcess[str]:
    bin_dir = tmp_path / "q4os-bin"
    bin_dir.mkdir(exist_ok=True)
    stub = bin_dir / "unsquashfs"
    stub.write_text(Q4OS_UNSQUASHFS_STUB, encoding="utf-8")
    stub.chmod(0o755)
    rootfs = tmp_path / "filesystem.squashfs"
    rootfs.write_bytes(b"synthetic q4os squashfs")
    release_file = tmp_path / "os-release"
    release_file.write_text(os_release, encoding="utf-8")
    env = os.environ.copy()
    env.update(
        PATH=f"{bin_dir}{os.pathsep}{env.get('PATH', '')}",
        MOCK_OS_RELEASE=str(release_file),
        MOCK_Q4OS_VERSION=q4os_version,
        MOCK_MISSING_PATHS=" ".join(missing_paths),
    )
    return subprocess.run(
        [
            "bash",
            "-e",
            "-c",
            'source "$1"; assert_q4os_rootfs_compatible_or_die "$2"',
            "bash",
            str(HELPER),
            str(rootfs),
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def test_q4os_native_debian13_payload_passes_and_rejects_drift(tmp_path: Path) -> None:
    ok = _run_q4os_check(
        tmp_path,
        os_release='ID=debian\nVERSION_ID="13"\n',
        q4os_version="6.11-deb13u1",
    )
    assert ok.returncode == 0, ok.stderr
    assert "Q4OS=6.11-deb13u1" in ok.stdout

    wrong_base = _run_q4os_check(
        tmp_path,
        os_release='ID=debian\nVERSION_ID="12"\n',
        q4os_version="6.11-deb13u1",
    )
    assert wrong_base.returncode != 0
    assert "Q4OS base mismatch" in wrong_base.stderr

    wrong_marker = _run_q4os_check(
        tmp_path,
        os_release='ID=debian\nVERSION_ID="13"\n',
        q4os_version="7.0",
    )
    assert wrong_marker.returncode != 0
    assert "Q4OS release marker invalid" in wrong_marker.stderr

    missing_grub = _run_q4os_check(
        tmp_path,
        os_release='ID=debian\nVERSION_ID="13"\n',
        q4os_version="6.11",
        missing_paths=("usr/sbin/update-grub",),
    )
    assert missing_grub.returncode != 0
    assert "missing required capability: usr/sbin/update-grub" in missing_grub.stderr
