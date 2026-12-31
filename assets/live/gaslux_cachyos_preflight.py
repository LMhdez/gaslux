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
    secure_boot_observation=None,
    secure_boot_binding=None,
    secure_boot_host_report=None,
) -> dict:
    """Inspect a candidate, never authorize pacstrap or target disk writes."""
    if (
        type(ram_mib) is not int
        or ram_mib < 2048
        or type(target_disk_gib) is not int
        or target_disk_gib < 20
    ):
        raise ProbeRefusal("CachyOS laboratory RAM or disk minimum not met")
    assessment = None
    from gaslux_secure_boot_compat import (
        SecureBootObservationError,
        assert_observation_matches_plan,
        assess_secure_boot,
    )

    if secure_boot_observation is not None:
        try:
            assert_observation_matches_plan(
                secure_boot_observation,
                firmware_mode=firmware,
                secure_boot_enabled=secure_boot_enabled,
                host_report=secure_boot_host_report,
                expected_binding=secure_boot_binding,
            )
        except SecureBootObservationError as exc:
            raise ProbeRefusal(str(exc)) from exc
    if secure_boot_enabled:
        if secure_boot_observation is None:
            raise ProbeRefusal(
                "Secure Boot enabled requires a verified CachyOS observation"
            )
        try:
            assessment = assess_secure_boot(
                "cachyos",
                secure_boot_observation,
                host_report=secure_boot_host_report,
                expected_binding=secure_boot_binding,
            )
        except ValueError as exc:
            raise ProbeRefusal(f"Secure Boot observation rejected: {exc}") from exc
        if not assessment["compatible"]:
            raise ProbeRefusal(
                "Secure Boot incompatible: "
                + str(assessment["reasonCode"])
                + "; "
                + str(assessment["requiredUserAction"])
            )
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
        require_secure_boot_disabled=not (
            secure_boot_enabled and assessment is not None
        ),
    )
    if assessment is not None:
        result["secureBootAssessment"] = assessment
    result["archisoHandoffVerified"] = False
    result["pacstrapVerified"] = False
    if archiso_metadata is not None:
        from gaslux_cachyos_archiso_adapter import root_image_path

        result["archisoRootImagePath"] = root_image_path(archiso_metadata)
    return result


def assess_cachyos_lifecycle(evidence: dict) -> dict:
    from gaslux_distribution_capabilities import assess_distribution_lifecycle

    return assess_distribution_lifecycle("cachyos", evidence)
