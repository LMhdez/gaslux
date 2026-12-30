"""Synthetic #342 metadata regressions; no files, VM, or devices are opened."""

import os
import stat
from pathlib import Path
from types import SimpleNamespace

import pytest
from auto_tests.tools import scale_metadata_diagnostic as probe


@pytest.fixture
def observation(monkeypatch):
    workspace = Path.cwd()
    overlay = workspace / "owned-overlay"
    backing = workspace / "owned-backing"

    def metadata(inode, size, mode, blocks):
        return SimpleNamespace(
            st_dev=1,
            st_ino=inode,
            st_size=size,
            st_mode=mode,
            st_nlink=1,
            st_uid=5,
            st_mtime_ns=1,
            st_ctime_ns=1,
            st_blocks=blocks,
        )

    directory = metadata(1, 0, stat.S_IFDIR | 0o700, 0)
    qcow = metadata(2, 1024, stat.S_IFREG | 0o600, 1)
    raw = metadata(3, probe.MAX_SCALE_VIRTUAL_BYTES, stat.S_IFREG | 0o600, 0)
    entries = {workspace: directory, overlay: qcow, backing: raw}
    lstat, is_symlink, resolve = Path.lstat, Path.is_symlink, Path.resolve
    monkeypatch.setattr(
        Path, "lstat", lambda path: entries[path] if path in entries else lstat(path)
    )
    monkeypatch.setattr(
        Path, "is_symlink", lambda path: False if path in entries else is_symlink(path)
    )
    monkeypatch.setattr(
        Path, "resolve", lambda path, **kwargs: path if path in entries else resolve(path, **kwargs)
    )
    header = b"QFI\xfb" + (3).to_bytes(4, "big") + bytes(16) + raw.st_size.to_bytes(8, "big")
    fake_os = SimpleNamespace(
        getuid=lambda: 5,
        fstat=lambda fd: {10: qcow, 11: raw}[fd],
        O_ACCMODE=3,
        O_RDONLY=os.O_RDONLY,
        statvfs=lambda path: SimpleNamespace(f_frsize=4096, f_bavail=2**29),
        pread=lambda *args: header,
    )
    fake_fcntl = SimpleNamespace(F_GETFL=3, fcntl=lambda *args: os.O_RDONLY)
    monkeypatch.setattr(probe, "os", fake_os)
    monkeypatch.setattr(probe, "fcntl", fake_fcntl)
    return (
        {
            "qcow2_fd": 10,
            "qcow2_path": overlay,
            "backing_fd": 11,
            "backing_path": backing,
            "workspace": workspace,
        },
        fake_os,
        fake_fcntl,
    )


def test_metadata_only_observation_never_grants_authority(observation):
    inputs, _, _ = observation
    result = probe.probe_destination_scale_metadata(**inputs)
    assert result["status"] == "READONLY_SCALE_METADATA_ONLY"
    assert result["qcow2HeaderBytesRead"] == 32
    assert result["authorization"] == "DENY_NO_WRITER"
    assert result["checkpointCapacityEstimateSufficient"] is True
    for key in (
        "checkpointReserveProven",
        "fullSha256Performed",
        "qcow2BackingChainAuthenticated",
        "productionStorageWritesAuthorized",
        "guestCommandChannelAuthorized",
        "rollbackProven",
        "sameDiskDualBootVerified",
        "stable",
    ):
        assert result[key] is False


def test_invalid_or_short_header_and_writable_fd_refused(observation, monkeypatch):
    inputs, fake_os, fake_fcntl = observation
    monkeypatch.setattr(fake_os, "pread", lambda *args: b"QFI")
    with pytest.raises(probe.DestinationRefused, match="SCALE_HEADER_SHORT_READ"):
        probe.probe_destination_scale_metadata(**inputs)
    monkeypatch.setattr(fake_fcntl, "fcntl", lambda *args: 1)
    with pytest.raises(probe.DestinationRefused, match="FD_ALIAS_OR_WRITABLE_FILE"):
        probe.probe_destination_scale_metadata(**inputs)


def test_space_estimate_is_not_a_reservation(observation, monkeypatch):
    inputs, fake_os, _ = observation
    monkeypatch.setattr(
        fake_os, "statvfs", lambda path: SimpleNamespace(f_frsize=4096, f_bavail=0)
    )
    result = probe.probe_destination_scale_metadata(**inputs)
    assert result["status"] == "READONLY_SCALE_CAPACITY_INSUFFICIENT"
    assert result["checkpointCapacityEstimateSufficient"] is False
    assert result["checkpointReserveProven"] is False


def test_geometry_and_final_allocation_changes_are_refused(observation, monkeypatch):
    inputs, fake_os, _ = observation
    header = b"QFI\xfb" + (3).to_bytes(4, "big") + bytes(16) + (4096).to_bytes(8, "big")
    original_read = fake_os.pread
    monkeypatch.setattr(fake_os, "pread", lambda *args: header)
    with pytest.raises(probe.DestinationRefused, match="SCALE_VIRTUAL_BACKING_MISMATCH"):
        probe.probe_destination_scale_metadata(**inputs)
    monkeypatch.setattr(fake_os, "pread", original_read)
    initial_fstat = fake_os.fstat
    counts = {10: 0, 11: 0}

    def changed_allocation(fd):
        counts[fd] += 1
        current = initial_fstat(fd)
        if fd == 10 and counts[fd] > 1:
            return SimpleNamespace(**{**vars(current), "st_blocks": current.st_blocks + 1})
        return current

    monkeypatch.setattr(fake_os, "fstat", changed_allocation)
    with pytest.raises(probe.DestinationRefused, match="SCALE_SOURCE_CHANGED"):
        probe.probe_destination_scale_metadata(**inputs)
