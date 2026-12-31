#!/usr/bin/env python3
"""Bazzite Fedora Atomic diagnostic; never starts Anaconda or touches storage."""

from __future__ import annotations

from gaslux_bazzite_bootc_adapter import (
    CONTRACT_VERSION,
    require_secure_boot_off,
    validate_bazzite_bootc_plan,
)
from gaslux_lab_media_probe import ProbeRefusal, diagnostic, read_os_release_evidence

ATOMIC_BOOTLOADERS = {"uefi/gpt": "grub"}
POTENTIAL_OS_RELEASE_IDS = frozenset({"fedora", "bazzite"})


def probe_bazzite(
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
    target_root_fs: str,
    installer_kind: str,
    secure_boot_observation=None,
    secure_boot_binding=None,
    secure_boot_host_report=None,
) -> dict:
    """Fail closed before image I/O on BIOS/MBR, encryption and resource issues.

    Bazzite may identify as Fedora in os-release; do not conflate this with
    a signed image identity. The separate Atomic installer must prove its
    edition, bootc/OSTree deployment and boot chain before any release.
    """
    if type(iso_sha256) is not str:
        raise ProbeRefusal("Missing or invalid pinned ISO SHA-256")
    try:
        validate_bazzite_bootc_plan(firmware, partition_style, f"sha256:{iso_sha256}")
    except ValueError as exc:
        raise ProbeRefusal(str(exc)) from exc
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
                "Secure Boot enabled requires a verified Bazzite observation"
            )
        try:
            assessment = assess_secure_boot(
                "bazzite",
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
    else:
        try:
            require_secure_boot_off(secure_boot_enabled)
        except ValueError as exc:
            raise ProbeRefusal(str(exc)) from exc
    if (
        type(ram_mib) is not int
        or ram_mib < 8192
        or type(target_disk_gib) is not int
        or target_disk_gib < 50
    ):
        raise ProbeRefusal("Bazzite laboratory RAM or disk minimum not met")
    if target_root_fs != "btrfs" or installer_kind != "fedora-atomic-native":
        raise ProbeRefusal("Bazzite needs native Atomic installation with a Btrfs root")

    identity = read_os_release_evidence(os_release_path)
    if identity["ID"] not in POTENTIAL_OS_RELEASE_IDS or "Bazzite" not in identity.get(
        "PRETTY_NAME", ""
    ):
        raise ProbeRefusal("Unverified Fedora/Bazzite identity")
    result = diagnostic(
        iso_path=iso_path,
        expected_size=iso_size,
        expected_sha256=iso_sha256,
        os_release_path=os_release_path,
        expected_os_id=identity["ID"],
        firmware=firmware,
        partition_style=partition_style,
        secure_boot_enabled=secure_boot_enabled,
        bootloader=bootloader,
        backend="fedora-atomic",
        allowed_modes=ATOMIC_BOOTLOADERS,
    )
    result["bootcContractVersion"] = CONTRACT_VERSION
    result["atomicDeploymentVerified"] = False
    result["nativeInstallerVerified"] = False
    result["manualKeyEnrollmentSupported"] = True
    result["sharedEspFirstPartitionRisk"] = True
    if assessment is not None:
        result["secureBootAssessment"] = assessment
    return result


def assess_bazzite_lifecycle(evidence: dict) -> dict:
    from gaslux_distribution_capabilities import assess_distribution_lifecycle

    return assess_distribution_lifecycle("bazzite", evidence)
