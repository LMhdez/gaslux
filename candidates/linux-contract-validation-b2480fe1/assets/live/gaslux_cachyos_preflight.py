#!/usr/bin/env python3
"""CachyOS Archiso candidate diagnostics. Never runs pacstrap or writes disks."""

from __future__ import annotations

from gaslux_lab_media_probe import ProbeRefusal, diagnostic

BOOTLOADERS = {"bios/mbr": "grub", "uefi/gpt": "grub"}


def probe_cachyos(
    *,
    iso_path: str,
    iso_size: int,
    iso_sha256: str,
    os_release_path: str,
    firmware: str,
    partition_style: str,
    secure_boot_enabled: bool,
    bootloader: str,
    ram_mib: int,
    target_disk_gib: int,
    archiso_metadata=None,
) -> dict:
    """Inspect a candidate, never authorize pacstrap or target disk writes."""
    if (
        type(ram_mib) is not int
        or ram_mib < 2048
        or type(target_disk_gib) is not int
        or target_disk_gib < 20
    ):
        raise ProbeRefusal("CachyOS laboratory RAM or disk minimum not met")
    result = diagnostic(
        iso_path=iso_path,
        expected_size=iso_size,
        expected_sha256=iso_sha256,
        os_release_path=os_release_path,
        expected_os_id="cachyos",
        firmware=firmware,
        partition_style=partition_style,
        secure_boot_enabled=secure_boot_enabled,
        bootloader=bootloader,
        backend="archiso-cachyos",
        allowed_modes=BOOTLOADERS,
        require_secure_boot_disabled=True,
    )
    # Diagnostic labels only: this ISO probe collects no root/ESP backing evidence.
    result["labStorageSafety"] = {
        "status": "ROOT_ESP_DISPOSABILITY_UNPROVEN",
        "evidenceDerived": False,
        "rootBackingDisposableVerified": False,
        "espBackingDisposableVerified": False,
        "rootEspSameDisposableDiskVerified": False,
        "writerAuthorized": False,
    }
    result["archisoHandoffVerified"] = False
    result["pacstrapVerified"] = False
    if archiso_metadata is not None:
        from gaslux_cachyos_archiso_adapter import root_image_path

        result["archisoRootImagePath"] = root_image_path(archiso_metadata)
    return result


def assess_cachyos_lifecycle(evidence: dict) -> dict:
    from gaslux_distribution_capabilities import assess_distribution_lifecycle

    return assess_distribution_lifecycle("cachyos", evidence)
