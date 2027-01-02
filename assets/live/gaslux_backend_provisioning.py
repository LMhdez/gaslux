#!/usr/bin/env python3
"""Fail-closed target provisioning contracts for Gaslux backends.

Defines deterministic, side-effect-free target provisioning metadata (groups,
package managers, initramfs/bootloader commands, firmware/filesystem rules)
without authorizing writes or bypassing per-backend VM/Safety gates.
"""

from __future__ import annotations

from gaslux_contract_utils import FAT_UUID_RE as _FAT_UUID
from gaslux_contract_utils import UUID_RE as _UUID


class ProvisioningContractError(ValueError):
    """Raised when a provisioning profile or target layout fails closed."""


_BACKEND_PROFILES = {
    "mint": {
        "backend": "debian-squashfs",
        "os_release_ids": ("linuxmint",),
        "family": "debian-ubuntu",
        "admin_group": "sudo",
        "package_manager": "dpkg",
        "initramfs_cmd": ("update-initramfs", "-u"),
        "bootloader_by_layout": {
            "bios/mbr": ("grub", ("update-grub",)),
            "uefi/gpt": ("grub", ("update-grub",)),
        },
        "root_fs": "ext4",
        "requires_secure_boot_disabled": False,
        "min_ram_mib": 2048,
        "min_disk_gib": 20,
        "esp_mountpoint": "/boot/efi",
        "release_channel_eligible": True,
    },
    "zorin": {
        "backend": "debian-squashfs",
        "os_release_ids": ("zorin",),
        "family": "debian-ubuntu",
        "admin_group": "sudo",
        "package_manager": "dpkg",
        "initramfs_cmd": ("update-initramfs", "-u"),
        "bootloader_by_layout": {
            "bios/mbr": ("grub", ("update-grub",)),
            "uefi/gpt": ("grub", ("update-grub",)),
        },
        "root_fs": "ext4",
        "requires_secure_boot_disabled": False,
        "min_ram_mib": 2048,
        "min_disk_gib": 20,
        "esp_mountpoint": "/boot/efi",
        "release_channel_eligible": True,
    },
    "q4os": {
        "backend": "q4os-native",
        "os_release_ids": ("debian", "q4os"),
        "family": "debian-native",
        "admin_group": "sudo",
        "package_manager": "dpkg",
        "initramfs_cmd": ("update-initramfs", "-u"),
        "bootloader_by_layout": {
            "bios/mbr": ("grub", ("update-grub",)),
            "uefi/gpt": ("grub", ("update-grub",)),
        },
        "root_fs": "ext4",
        "requires_secure_boot_disabled": True,
        "supports_active_secure_boot_contract": True,
        "secure_boot_mechanism": "debian-signed-shim",
        "min_ram_mib": 1024,
        "min_disk_gib": 20,
        "esp_mountpoint": "/boot/efi",
        "release_channel_eligible": False,
    },
    "cachyos": {
        "backend": "archiso-cachyos",
        "os_release_ids": ("cachyos",),
        "family": "arch",
        "admin_group": "wheel",
        "package_manager": "pacman",
        "initramfs_cmd": ("mkinitcpio", "-P"),
        "bootloader_by_layout": {
            "bios/mbr": ("grub", ("grub-mkconfig", "-o", "/boot/grub/grub.cfg")),
            "uefi/gpt": ("grub", ("grub-mkconfig", "-o", "/boot/grub/grub.cfg")),
        },
        "root_fs": "ext4",
        "requires_secure_boot_disabled": True,
        "supports_active_secure_boot_contract": True,
        "secure_boot_mechanism": "sbctl-custom-keys",
        "min_ram_mib": 2048,
        "min_disk_gib": 20,
        "esp_mountpoint": "/boot/efi",
        "release_channel_eligible": False,
    },
    "popos": {
        "backend": "system76",
        "os_release_ids": ("pop",),
        "family": "debian-ubuntu",
        "admin_group": "sudo",
        "package_manager": "dpkg",
        "initramfs_cmd": ("update-initramfs", "-u"),
        "bootloader_by_layout": {
            "bios/mbr": ("grub", ("update-grub",)),
            "uefi/gpt": ("systemd-boot", ("kernelstub", "-v")),
        },
        "root_fs": "ext4",
        "requires_secure_boot_disabled": True,
        "min_ram_mib": 4096,
        "min_disk_gib": 20,
        "esp_mountpoint": "/boot/efi",
        "release_channel_eligible": False,
    },
    "bazzite": {
        "backend": "fedora-atomic",
        "os_release_ids": ("fedora", "bazzite"),
        "family": "fedora-atomic",
        "admin_group": "wheel",
        "package_manager": "bootc",
        "initramfs_cmd": ("rpm-ostree", "initramfs"),
        "bootloader_by_layout": {
            "uefi/gpt": ("grub", ("grub2-mkconfig", "-o", "/boot/grub2/grub.cfg")),
        },
        "root_fs": "btrfs",
        "requires_secure_boot_disabled": True,
        "supports_active_secure_boot_contract": True,
        "secure_boot_mechanism": "ublue-mok-enrollment",
        "min_ram_mib": 8192,
        "min_disk_gib": 50,
        "esp_mountpoint": "/boot/efi",
        "release_channel_eligible": False,
    },
    "nobara": {
        "backend": "nobara-calamares",
        "os_release_ids": ("nobara",),
        "family": "fedora",
        "admin_group": "wheel",
        "package_manager": "rpm",
        "initramfs_cmd": ("dracut", "-f"),
        "bootloader_by_layout": {
            "bios/mbr": ("grub", ("grub2-mkconfig", "-o", "/boot/grub2/grub.cfg")),
            "uefi/gpt": ("grub", ("grub2-mkconfig", "-o", "/boot/grub2/grub.cfg")),
        },
        "root_fs": "ext4",
        "requires_secure_boot_disabled": True,
        "supports_active_secure_boot_contract": True,
        "secure_boot_mechanism": "nobara-ms-shim-mok",
        "min_ram_mib": 1024,
        "min_disk_gib": 32,
        "esp_mountpoint": "/boot/efi",
        "release_channel_eligible": False,
    },
}


def resolve_backend_profile(distribution_id: str, firmware_layout: str) -> dict:
    """Return an immutable-copy provisioning profile or fail closed."""
    profile = _BACKEND_PROFILES.get(distribution_id)
    if profile is None or type(firmware_layout) is not str:
        raise ProvisioningContractError("Unknown distribution or firmware layout")
    boot_entry = profile["bootloader_by_layout"].get(firmware_layout)
    if boot_entry is None:
        raise ProvisioningContractError(
            f"Unsupported firmware layout {firmware_layout!r} for {distribution_id}"
        )
    bootloader, bootloader_cmd = boot_entry
    is_uefi = firmware_layout == "uefi/gpt"
    return {
        "distributionId": distribution_id,
        "backend": profile["backend"],
        "family": profile["family"],
        "osReleaseIds": profile["os_release_ids"],
        "firmwareLayout": firmware_layout,
        "adminGroup": profile["admin_group"],
        "packageManager": profile["package_manager"],
        "initramfsCmd": profile["initramfs_cmd"],
        "bootloader": bootloader,
        "bootloaderRebuildCmd": bootloader_cmd,
        "rootFilesystem": profile["root_fs"],
        "requiresSecureBootDisabled": profile["requires_secure_boot_disabled"],
        "supportsActiveSecureBootContract": profile.get(
            "supports_active_secure_boot_contract",
            distribution_id in {"mint", "zorin"},
        ),
        "secureBootMechanism": profile.get(
            "secure_boot_mechanism",
            "microsoft-signed-shim"
            if distribution_id in {"mint", "zorin"}
            else "disabled-required",
        ),
        "minimumRamMiB": profile["min_ram_mib"],
        "minimumDiskGiB": profile["min_disk_gib"],
        "requiresEspMount": is_uefi,
        "espMountpoint": profile["esp_mountpoint"] if is_uefi else None,
        "windowsLoaderRelpath": "EFI/Microsoft/Boot/bootmgfw.efi" if is_uefi else None,
        "releaseChannelEligible": profile["release_channel_eligible"],
        "writeAuthorized": False,
    }


def plan_target_provisioning(
    *,
    distribution_id: str,
    firmware_layout: str,
    os_release_id: str,
    secure_boot_enabled: bool,
    ram_mib: int,
    disk_gib: int,
    root_uuid: str,
    esp_uuid: str,
    shrink_geometry=None,
    secure_boot_observation=None,
    secure_boot_binding=None,
    secure_boot_host_report=None,
) -> dict:
    """Validate target host parameters and produce a non-authoritative plan."""
    profile = resolve_backend_profile(distribution_id, firmware_layout)
    if type(os_release_id) is not str or os_release_id not in profile["osReleaseIds"]:
        raise ProvisioningContractError("Unexpected os-release identity for backend")
    if type(secure_boot_enabled) is not bool:
        raise ProvisioningContractError("Secure Boot status must be boolean")
    firmware_mode = "uefi" if firmware_layout == "uefi/gpt" else "bios"
    secure_boot_assessment = None
    if secure_boot_observation is not None:
        from gaslux_secure_boot_compat import (
            SecureBootObservationError,
            assert_observation_matches_plan,
        )

        try:
            assert_observation_matches_plan(
                secure_boot_observation,
                firmware_mode=firmware_mode,
                secure_boot_enabled=secure_boot_enabled,
                host_report=secure_boot_host_report,
                expected_binding=secure_boot_binding,
            )
        except SecureBootObservationError as exc:
            raise ProvisioningContractError(str(exc)) from exc
    if secure_boot_enabled:
        if not profile["supportsActiveSecureBootContract"]:
            raise ProvisioningContractError("Backend refuses active Secure Boot")
        if secure_boot_observation is None:
            raise ProvisioningContractError(
                "Active Secure Boot requires a verified compatibility observation"
            )
        from gaslux_secure_boot_compat import assess_secure_boot

        secure_boot_assessment = assess_secure_boot(
            distribution_id,
            secure_boot_observation,
            host_report=secure_boot_host_report,
            expected_binding=secure_boot_binding,
        )
        if not secure_boot_assessment["compatible"]:
            raise ProvisioningContractError(
                "Secure Boot is not compatible with this configuration: "
                + str(secure_boot_assessment["reasonCode"])
            )
    if (
        type(ram_mib) is not int
        or ram_mib < profile["minimumRamMiB"]
        or type(disk_gib) is not int
        or disk_gib < profile["minimumDiskGiB"]
    ):
        raise ProvisioningContractError("Target RAM or disk below backend minimum")
    if type(root_uuid) is not str or _UUID.fullmatch(root_uuid) is None:
        raise ProvisioningContractError("Invalid root filesystem UUID")
    if profile["requiresEspMount"]:
        if type(esp_uuid) is not str or _FAT_UUID.fullmatch(esp_uuid) is None:
            raise ProvisioningContractError(
                "UEFI provisioning requires a valid FAT ESP UUID"
            )
    elif esp_uuid != "none":
        raise ProvisioningContractError("BIOS provisioning cannot declare a UEFI ESP")

    fstab_lines = [f"UUID={root_uuid} / {profile['rootFilesystem']} defaults 0 1"]
    if profile["requiresEspMount"]:
        fstab_lines.append(
            f"UUID={esp_uuid} {profile['espMountpoint']} vfat umask=0077 0 2"
        )
    result = {
        **profile,
        "osReleaseId": os_release_id,
        "rootUuid": root_uuid,
        "espUuid": esp_uuid,
        "fstabEntries": tuple(fstab_lines),
        "writeAuthorized": False,
    }
    if secure_boot_assessment is not None:
        result["secureBootAssessment"] = secure_boot_assessment
    if shrink_geometry is not None:
        from gaslux_hop_shrink_adapter import reclaimable_bytes

        result["shrinkReclaimableBytes"] = reclaimable_bytes(shrink_geometry)
    return result
