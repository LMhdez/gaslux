"""Contract tests for backend provisioning profiles (no disk writes)."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "assets/live"))
from gaslux_backend_provisioning import (  # noqa: E402
    ProvisioningContractError,
    plan_target_provisioning,
    resolve_backend_profile,
)

ROOT_UUID = "12345678-1234-1234-1234-123456789abc"
ESP_UUID = "ABCD-1234"


@pytest.mark.parametrize(
    ("distro", "layout", "os_id", "admin_group", "pkg", "loader", "fs"),
    [
        ("mint", "bios/mbr", "linuxmint", "sudo", "dpkg", "grub", "ext4"),
        ("mint", "uefi/gpt", "linuxmint", "sudo", "dpkg", "grub", "ext4"),
        ("zorin", "bios/mbr", "zorin", "sudo", "dpkg", "grub", "ext4"),
        ("zorin", "uefi/gpt", "zorin", "sudo", "dpkg", "grub", "ext4"),
        ("q4os", "bios/mbr", "debian", "sudo", "dpkg", "grub", "ext4"),
        ("q4os", "uefi/gpt", "debian", "sudo", "dpkg", "grub", "ext4"),
        ("cachyos", "bios/mbr", "cachyos", "wheel", "pacman", "grub", "ext4"),
        ("cachyos", "uefi/gpt", "cachyos", "wheel", "pacman", "grub", "ext4"),
        ("popos", "bios/mbr", "pop", "sudo", "dpkg", "grub", "ext4"),
        ("popos", "uefi/gpt", "pop", "sudo", "dpkg", "systemd-boot", "ext4"),
        ("bazzite", "uefi/gpt", "fedora", "wheel", "bootc", "grub", "btrfs"),
        ("nobara", "uefi/gpt", "nobara", "wheel", "rpm", "grub", "ext4"),
    ],
)
def test_backends_resolve_and_never_grant_write_authority(
    distro, layout, os_id, admin_group, pkg, loader, fs
):
    profile = resolve_backend_profile(distro, layout)
    assert profile["adminGroup"] == admin_group
    assert profile["packageManager"] == pkg
    assert profile["bootloader"] == loader
    assert profile["rootFilesystem"] == fs
    assert profile["writeAuthorized"] is False

    plan = plan_target_provisioning(
        distribution_id=distro,
        firmware_layout=layout,
        os_release_id=os_id,
        secure_boot_enabled=False,
        ram_mib=8192,
        disk_gib=64,
        root_uuid=ROOT_UUID,
        esp_uuid=ESP_UUID if layout == "uefi/gpt" else "none",
    )
    assert plan["writeAuthorized"] is False
    assert f"UUID={ROOT_UUID} / {fs} defaults 0 1" in plan["fstabEntries"]
    if layout == "uefi/gpt":
        assert f"UUID={ESP_UUID} /boot/efi vfat umask=0077 0 2" in plan["fstabEntries"]
        assert plan["windowsLoaderRelpath"] == "EFI/Microsoft/Boot/bootmgfw.efi"
    else:
        assert len(plan["fstabEntries"]) == 1
        assert plan["windowsLoaderRelpath"] is None
    if distro == "nobara":
        assert plan["fstabEntries"] == (
            f"UUID={ROOT_UUID} / ext4 defaults 0 1",
            f"UUID={ESP_UUID} /boot/efi vfat umask=0077 0 2",
        )
        assert plan["initramfsCmd"] == ("dracut", "-f")
        assert plan["bootloaderRebuildCmd"] == ("grub2-mkconfig", "-o", "/boot/grub2/grub.cfg")
        assert plan["releaseChannelEligible"] is False


@pytest.mark.parametrize(
    ("distro", "overrides"),
    [
        ("bazzite", {"firmware_layout": "bios/mbr", "esp_uuid": "none"}),
        ("bazzite", {"disk_gib": 32}),
        ("bazzite", {"ram_mib": 4096}),
        ("cachyos", {"secure_boot_enabled": True}),
        ("popos", {"secure_boot_enabled": True}),
        ("q4os", {"secure_boot_enabled": True}),
        ("cachyos", {"os_release_id": "arch"}),
        ("mint", {"root_uuid": "not-a-uuid"}),
        ("zorin", {"firmware_layout": "uefi/gpt", "esp_uuid": "none"}),
        ("q4os", {"firmware_layout": "bios/mbr", "esp_uuid": ESP_UUID}),
        ("nobara", {"firmware_layout": "bios/mbr", "esp_uuid": "none"}),
        ("nobara", {"firmware_layout": "uefi/mbr"}),
        ("nobara", {"secure_boot_enabled": True}),
        ("nobara", {"os_release_id": "fedora"}),
        ("nobara", {"disk_gib": 31}),
    ],
)
def test_unsafe_provisioning_inputs_fail_closed(distro, overrides):
    params = {
        "distribution_id": distro,
        "firmware_layout": "uefi/gpt",
        "os_release_id": {
            "mint": "linuxmint",
            "zorin": "zorin",
            "q4os": "debian",
            "cachyos": "cachyos",
            "popos": "pop",
            "bazzite": "fedora",
            "nobara": "nobara",
        }[distro],
        "secure_boot_enabled": False,
        "ram_mib": 8192,
        "disk_gib": 64,
        "root_uuid": ROOT_UUID,
        "esp_uuid": ESP_UUID,
    }
    params.update(overrides)
    with pytest.raises(ProvisioningContractError):
        plan_target_provisioning(**params)
