"""CachyOS independent preflight tests (synthetic, no pacstrap or disk writes)."""

import hashlib
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "assets/live"))
from gaslux_cachyos_preflight import probe_cachyos  # noqa: E402
from gaslux_lab_media_probe import ProbeRefusal  # noqa: E402


@pytest.fixture
def media(tmp_path):
    contents = bytearray(40 * 2048)
    contents[32768:32775] = b"\x01CD001\x01"
    contents[34816:34823] = b"\xffCD001\x01"
    iso = tmp_path / "cachyos.iso"
    iso.write_bytes(contents)
    os_release = tmp_path / "os-release"
    os_release.write_text('ID=cachyos\nPRETTY_NAME="CachyOS Linux"\n', encoding="utf-8")
    return {
        "iso_path": str(iso),
        "iso_size": iso.stat().st_size,
        "iso_sha256": hashlib.sha256(contents).hexdigest(),
        "os_release_path": str(os_release),
        "firmware": "uefi",
        "partition_style": "gpt",
        "secure_boot_enabled": False,
        "bootloader": "grub",
        "ram_mib": 4096,
        "target_disk_gib": 30,
    }


@pytest.mark.parametrize(
    ("firmware", "table", "loader"),
    [("uefi", "gpt", "grub"), ("bios", "mbr", "grub")],
)
def test_supported_candidate_modes_are_only_diagnostics(media, firmware, table, loader):
    media.update(firmware=firmware, partition_style=table, bootloader=loader)
    outcome = probe_cachyos(**media)
    assert outcome["installationAuthorized"] is False
    assert outcome["isoToLiveIdentityBindingProven"] is False
    assert outcome["archisoHandoffVerified"] is False
    assert outcome["pacstrapVerified"] is False
    assert outcome["backend"] == "archiso-cachyos"


@pytest.mark.parametrize(
    "change",
    [
        {"secure_boot_enabled": True},
        {"firmware": "uefi", "partition_style": "mbr"},
        {"firmware": "bios", "partition_style": "gpt"},
        {"bootloader": "systemd-boot"},
        {"ram_mib": 1024},
        {"target_disk_gib": 10},
        {"iso_sha256": "0" * 64},
    ],
)
def test_unsafe_cachyos_candidates_rejected(media, change):
    media.update(change)
    with pytest.raises(ProbeRefusal):
        probe_cachyos(**media)


def test_untrusted_linux_identity_fails(media):
    Path(media["os_release_path"]).write_text("ID=arch\n")
    with pytest.raises(ProbeRefusal, match="identity"):
        probe_cachyos(**media)


def test_archiso_metadata_passthrough_and_rejection(media):
    valid_meta = {
        "label": "CACHYOS_2611",
        "basedir": "arch",
        "rootImage": "arch/x86_64/airootfs.sfs",
    }
    outcome = probe_cachyos(**media, archiso_metadata=valid_meta)
    assert outcome["archisoRootImagePath"] == "arch/x86_64/airootfs.sfs"
    assert outcome["installationAuthorized"] is False
    bad_meta = {
        "label": "CACHYOS_2611",
        "basedir": "arch",
        "rootImage": "../escape.sfs",
    }
    with pytest.raises(ValueError):
        probe_cachyos(**media, archiso_metadata=bad_meta)
