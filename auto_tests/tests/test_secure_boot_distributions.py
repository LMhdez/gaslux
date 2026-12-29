from __future__ import annotations

import copy
import importlib.util
import sys
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).resolve().parents[2]
LIVE = ROOT / "assets" / "live"
if str(LIVE) not in sys.path:
    sys.path.insert(0, str(LIVE))

import gaslux_secure_boot_compat as sb  # noqa: E402
from gaslux_backend_provisioning import (  # noqa: E402
    ProvisioningContractError,
    plan_target_provisioning,
)
from gaslux_q4os_calamares_adapter import (  # noqa: E402
    validate_q4os_efi_directory_identity,
)
from gaslux_q4os_preflight import ProbeRefusal  # noqa: E402


def baseline(**overrides: object) -> dict:
    observation = {
        "firmwareMode": "uefi",
        "secureBootEnabled": True,
        "setupMode": False,
        "microsoftAuthorities": ["2011", "2023"],
        "mokEnrolledSha256": [],
        "dbRevoked": False,
        "artifactsVerified": True,
        "trustPreserved": True,
        "details": {},
    }
    observation.update(overrides)
    return observation


def nobara_ready(**overrides: object) -> dict:
    observation = baseline(
        mokEnrolledSha256=[sb.NOBARA_EAC_CA_SHA256, sb.NOBARA_SECURE_BOOT_CA_SHA256],
        details={
            "requiredPackagesVerified": True,
            "efiEntryUsesShim": True,
            "eacKernelInstalled": True,
        },
    )
    observation.update(overrides)
    return observation


def q4os_ready(**overrides: object) -> dict:
    observation = baseline(
        details={
            "efiDirectory": "EFI/q4os",
            "packageUpdateEfiDirectory": "efi/Q4OS/",
            "installEfiFallback": False,
            "espFallbackReplaced": False,
            "kernelSignedBy": "debian",
            "dpkgSignedPackagesVerified": True,
        }
    )
    observation.update(overrides)
    return observation


def bazzite_ready(**overrides: object) -> dict:
    observation = baseline(
        mokEnrolledSha256=[sb.BAZZITE_SECURE_BOOT_KEY_SHA256],
        details={
            "rootFilesystem": "btrfs",
            "ostreeDeploymentVerified": True,
            "fallbackEntryUnchanged": True,
        },
    )
    observation.update(overrides)
    return observation


def cachyos_ready(**overrides: object) -> dict:
    observation = baseline(
        details={
            "customDbKeySha256": "a" * 64,
            "sbctlOwnerGuid": "a9fbbdb7-a05f-48d5-b63a-08c5df45ee70",
            "privateKeyLocalOnly": True,
            "sbctlStatusVerified": True,
            "sbctlSignedFilesVerified": True,
            "pacmanHookInstalled": True,
            "eacCaEnrolled": False,
            "eacSignedBootVerified": False,
        }
    )
    observation.update(overrides)
    return observation


def test_state_enumeration_covers_required_firmware_states() -> None:
    assert {
        "unsupported-by-firmware",
        "disabled",
        "enabled-trusted",
        "enrollment-required",
        "incompatible-or-revoked",
        "unknown",
    } == sb.SECURE_BOOT_STATES


@pytest.mark.parametrize("distribution_id", ["nobara", "q4os", "bazzite", "cachyos", "popos"])
def test_disabled_and_bios_firmware_are_handled_without_writes(distribution_id: str) -> None:
    disabled = sb.assess_secure_boot(distribution_id, baseline(secureBootEnabled=False))
    assert disabled["state"] == "disabled"
    assert disabled["decision"] == "allowed"
    assert disabled["writeAuthorized"] is False
    assert disabled["firmwareTrustModified"] is False
    assert disabled["bitlockerSuspended"] is False
    bios = sb.assess_secure_boot(
        distribution_id, baseline(firmwareMode="bios", secureBootEnabled=False)
    )
    assert bios["state"] == "unsupported-by-firmware"
    assert bios["decision"] == "allowed"


@pytest.mark.parametrize("distribution_id", ["nobara", "q4os", "bazzite", "cachyos", "popos"])
def test_unknown_or_malformed_firmware_state_fails_closed(distribution_id: str) -> None:
    unknown = sb.assess_secure_boot(distribution_id, baseline(secureBootEnabled=None))
    assert unknown["state"] == "unknown"
    assert unknown["compatible"] is False
    malformed = baseline()
    malformed["microsoftAuthorities"] = ["2040"]
    with pytest.raises(sb.SecureBootObservationError):
        sb.assess_secure_boot(distribution_id, malformed)


def test_nobara_requires_both_ca_enrollments_and_signed_minimum_packages() -> None:
    ready = sb.assess_secure_boot("nobara", nobara_ready())
    assert ready["state"] == "enabled-trusted"
    assert ready["standardKernelCompatible"] is True
    assert ready["eacKernelCompatible"] is True
    assert ready["nobaraSecureBootCaEnrolled"] is True
    assert ready["nobaraEacCaEnrolled"] is True

    missing = sb.assess_secure_boot(
        "nobara", nobara_ready(mokEnrolledSha256=[sb.NOBARA_SECURE_BOOT_CA_SHA256])
    )
    assert missing["state"] == "enrollment-required"
    assert missing["decision"] == "enrollment-required"
    assert "Nobara EAC CA" in missing["requiredUserAction"]
    assert "nobara-eac-enroll" in missing["procedure"]["command"]
    assert missing["requiresExplicitUserConfirmation"] is True

    # Installing the EAC kernel alone never establishes the trusted chain.
    no_cas = sb.assess_secure_boot("nobara", nobara_ready(mokEnrolledSha256=[]))
    assert no_cas["state"] == "enrollment-required"
    assert no_cas["automaticEnrollment"] is False

    packages = sb.assess_secure_boot(
        "nobara",
        nobara_ready(
            details={
                "requiredPackagesVerified": False,
                "efiEntryUsesShim": True,
                "eacKernelInstalled": True,
            }
        ),
    )
    assert packages["reasonCode"] == "NOBARA_SIGNED_PACKAGE_MINIMUM_NOT_MET"
    assert packages["compatible"] is False

    direct_grub = sb.assess_secure_boot(
        "nobara",
        nobara_ready(
            details={
                "requiredPackagesVerified": True,
                "efiEntryUsesShim": False,
                "eacKernelInstalled": True,
            }
        ),
    )
    assert direct_grub["reasonCode"] == "FIRMWARE_ENTRY_NOT_USING_SHIM"
    assert direct_grub["compatible"] is False


def test_nobara_missing_microsoft_trust_is_manual_firmware_requirement() -> None:
    result = sb.assess_secure_boot("nobara", nobara_ready(microsoftAuthorities=[]))
    assert result["state"] == "enrollment-required"
    assert result["decision"] == "manual-firmware-required"
    assert result["firmwareTrustModified"] is False


@pytest.mark.parametrize("authorities", [["2011"], ["2023"], ["2011", "2023"]])
def test_q4os_accepts_debian_signed_shim_for_each_microsoft_ca(authorities: list[str]) -> None:
    result = sb.assess_secure_boot("q4os", q4os_ready(microsoftAuthorities=authorities))
    assert result["state"] == "enabled-trusted"
    assert result["compatible"] is True
    assert result["microsoftCompatibility"] == authorities


def test_q4os_rejects_efi_directory_mismatch_and_fallback_replacement() -> None:
    mismatch = q4os_ready()
    mismatch["details"]["efiDirectory"] = "EFI/Q4OS_Andromeda"
    result = sb.assess_secure_boot("q4os", mismatch)
    assert result["reasonCode"] == "Q4OS_EFI_DIRECTORY_MISMATCH"
    assert result["compatible"] is False

    fallback = q4os_ready()
    fallback["details"]["installEfiFallback"] = True
    result = sb.assess_secure_boot("q4os", fallback)
    assert result["reasonCode"] == "Q4OS_FALLBACK_EFI_REPLACEMENT_FORBIDDEN"

    replaced = q4os_ready()
    replaced["details"]["espFallbackReplaced"] = True
    assert sb.assess_secure_boot("q4os", replaced)["reasonCode"] == (
        "Q4OS_FALLBACK_EFI_REPLACEMENT_FORBIDDEN"
    )

    unsigned = q4os_ready()
    unsigned["details"]["kernelSignedBy"] = "self"
    assert sb.assess_secure_boot("q4os", unsigned)["reasonCode"] == (
        "Q4OS_DEBIAN_SIGNED_ARTIFACT_MISSING"
    )

    with pytest.raises(sb.SecureBootObservationError):
        sb.assess_secure_boot("q4os", baseline(details={}))


def test_q4os_efi_identity_helper_rejects_split_directories() -> None:
    ok = validate_q4os_efi_directory_identity(
        calamares_efi_directory="/boot/efi/EFI/q4os",
        package_update_efi_directory="efi/q4os",
        install_efi_fallback=False,
    )
    assert ok["efiDirectory"] == "efi/q4os"
    assert ok["installationAuthorized"] is False
    with pytest.raises(ProbeRefusal):
        validate_q4os_efi_directory_identity(
            calamares_efi_directory="EFI/Q4OS_Andromeda",
            package_update_efi_directory="EFI/q4os",
            install_efi_fallback=False,
        )
    with pytest.raises(ProbeRefusal):
        validate_q4os_efi_directory_identity(
            calamares_efi_directory="EFI/q4os",
            package_update_efi_directory="EFI/q4os",
            install_efi_fallback=True,
        )


def test_bazzite_official_enrollment_requires_ublue_key_and_atomic_deployment() -> None:
    ready = sb.assess_secure_boot("bazzite", bazzite_ready())
    assert ready["state"] == "enabled-trusted"
    assert ready["enrolledKeySha256"] == sb.BAZZITE_SECURE_BOOT_KEY_SHA256
    assert "bootc/OSTree" in ready["updatePersistence"]

    missing = sb.assess_secure_boot("bazzite", bazzite_ready(mokEnrolledSha256=[]))
    assert missing["state"] == "enrollment-required"
    assert missing["procedure"]["command"] == "ujust enroll-secure-boot-key"
    assert missing["procedure"]["password"] == "universalblue"
    assert missing["requiresExplicitUserConfirmation"] is True
    assert missing["requiredKeySha256"] == sb.BAZZITE_SECURE_BOOT_KEY_SHA256

    non_atomic = bazzite_ready()
    non_atomic["details"]["ostreeDeploymentVerified"] = False
    assert sb.assess_secure_boot("bazzite", non_atomic)["reasonCode"] == (
        "BAZZITE_ATOMIC_DEPLOYMENT_NOT_VERIFIED"
    )
    non_btrfs = bazzite_ready()
    non_btrfs["details"]["rootFilesystem"] = "ext4"
    assert sb.assess_secure_boot("bazzite", non_btrfs)["reasonCode"] == (
        "BAZZITE_BTRFS_ROOT_REQUIRED"
    )


def test_bazzite_pinned_key_fingerprint_matches_official_key_when_available() -> None:
    key = Path("/tmp/bazzite_secure_boot.der")
    if not key.exists():
        pytest.skip("official Bazzite public key not downloaded in this environment")
    import hashlib

    assert hashlib.sha256(key.read_bytes()).hexdigest() == sb.BAZZITE_SECURE_BOOT_KEY_SHA256


def test_cachyos_setup_mode_and_missing_keys_require_explicit_authorization() -> None:
    ready = sb.assess_secure_boot("cachyos", cachyos_ready())
    assert ready["state"] == "enabled-trusted"
    assert ready["eacSupported"] is False
    assert "never sign those files with the local sbctl key" in ready["eacNote"]

    setup = sb.assess_secure_boot("cachyos", cachyos_ready(setupMode=True))
    assert setup["state"] == "incompatible-or-revoked"
    assert setup["reasonCode"] == "SETUP_MODE_WITH_SECURE_BOOT_ENABLED"
    policy = sb.official_policy("cachyos")["procedure"]
    assert any("Setup Mode" in step for step in policy["steps"])
    assert any("explicit user authorization" in step for step in policy["steps"])

    not_enrolled = cachyos_ready()
    not_enrolled["details"]["customDbKeySha256"] = ""
    result = sb.assess_secure_boot("cachyos", not_enrolled)
    assert result["reasonCode"] == "SBCTL_CUSTOM_KEYS_NOT_ENROLLED"
    assert result["firmwareTrustModified"] is False

    # EAC is independent: enabling the EAC CA and CachyOS-signed boot reports it.
    eac = cachyos_ready()
    eac["details"]["eacCaEnrolled"] = True
    eac["details"]["eacSignedBootVerified"] = True
    assert sb.assess_secure_boot("cachyos", eac)["eacSupported"] is True

    nonlocal_key = cachyos_ready()
    nonlocal_key["details"]["privateKeyLocalOnly"] = False
    assert sb.assess_secure_boot("cachyos", nonlocal_key)["reasonCode"] == (
        "SBCTL_PRIVATE_KEY_NOT_LOCAL"
    )
    unsigned = cachyos_ready()
    unsigned["details"]["sbctlSignedFilesVerified"] = False
    assert sb.assess_secure_boot("cachyos", unsigned)["reasonCode"] == (
        "SBCTL_SIGNING_OR_HOOK_NOT_VERIFIED"
    )


def test_popos_rejects_enabled_secure_boot_before_disk_mutation() -> None:
    result = sb.assess_secure_boot("popos", baseline())
    assert result["state"] == "incompatible-or-revoked"
    assert result["decision"] == "reject"
    assert result["reasonCode"] == "POPOS_REQUIRES_SECURE_BOOT_DISABLED"
    assert "never disables Secure Boot silently" in result["requiredUserAction"]
    assert result["firmwareTrustModified"] is False


@pytest.mark.parametrize(
    ("distribution_id", "factory"),
    [
        ("nobara", nobara_ready),
        ("q4os", q4os_ready),
        ("bazzite", bazzite_ready),
        ("cachyos", cachyos_ready),
    ],
)
@pytest.mark.parametrize(
    ("override", "reason"),
    [
        ({"dbRevoked": True}, "FIRMWARE_TRUST_REVOKED"),
        ({"artifactsVerified": False}, "UNSIGNED_OR_TAMPERED_ARTIFACT"),
        ({"trustPreserved": False}, "PREEXISTING_TRUST_LOST"),
    ],
)
def test_revoked_unsigned_or_lost_trust_is_rejected(
    distribution_id: str, factory, override: dict, reason: str
) -> None:
    result = sb.assess_secure_boot(distribution_id, factory(**override))
    assert result["state"] == "incompatible-or-revoked"
    assert result["decision"] == "reject"
    assert result["reasonCode"] == reason
    assert "preserve Windows Boot Manager, BCD and WinRE" in result["preserves"]


@pytest.mark.parametrize("distribution_id", ["nobara", "q4os", "bazzite", "cachyos", "popos"])
def test_no_assessment_modifies_firmware_or_authorizes_writes(distribution_id: str) -> None:
    policy = sb.official_policy(distribution_id)
    assert policy["neverAutoDisableSecureBoot"] is True
    assert policy["neverAutoModifyFirmwareTrust"] is True
    assert policy["neverAutoSuspendBitLocker"] is True
    assert policy["writeAuthorized"] is False
    assert any("BitLocker" in warning for warning in policy["warnings"])
    assert any("TPM" in item for item in policy["preserves"])


def test_provisioning_reuses_assessments_for_active_secure_boot() -> None:
    args = {
        "distribution_id": "nobara",
        "firmware_layout": "uefi/gpt",
        "os_release_id": "nobara",
        "secure_boot_enabled": True,
        "ram_mib": 4096,
        "disk_gib": 64,
        "root_uuid": "12345678-1234-1234-1234-123456789abc",
        "esp_uuid": "ABCD-1234",
    }
    with pytest.raises(ProvisioningContractError):
        plan_target_provisioning(**args)
    accepted = plan_target_provisioning(**args, secure_boot_observation=nobara_ready())
    assert accepted["secureBootAssessment"]["state"] == "enabled-trusted"
    assert accepted["writeAuthorized"] is False
    with pytest.raises(ProvisioningContractError):
        plan_target_provisioning(**args, secure_boot_observation=nobara_ready(dbRevoked=True))
    # Pop!_OS stays fail-closed even with an observation.
    pop_args = dict(
        args,
        distribution_id="popos",
        os_release_id="pop",
        secure_boot_observation=baseline(secureBootEnabled=False),
    )
    with pytest.raises(ProvisioningContractError):
        plan_target_provisioning(**pop_args)


def test_capability_contract_reflects_distribution_mechanisms() -> None:
    caps = load_live_module(
        "assets/live/gaslux_distribution_capabilities.py", "capabilities_contract"
    )
    profiles = {
        ("nobara", "nobara"): (
            "nobara-calamares",
            "fedora-dracut-iso",
            "nobara-ms-shim-mok",
            "none",
            "grub",
            ["uefi/gpt"],
        ),
        ("q4os", "q4os"): (
            "q4os-native",
            "q4os-native-iso",
            "debian-signed-shim",
            "grub",
            "grub",
            ["bios/mbr", "uefi/gpt"],
        ),
        ("bazzite", "bazzite"): (
            "fedora-atomic",
            "fedora-atomic-iso",
            "ublue-mok-enrollment",
            "none",
            "grub",
            ["uefi/gpt"],
        ),
        ("cachyos", "cachyos"): (
            "archiso-cachyos",
            "archiso",
            "sbctl-custom-keys",
            "grub",
            "grub",
            ["bios/mbr", "uefi/gpt"],
        ),
        ("popos", "pop"): (
            "system76",
            "pop-live",
            "disabled-required",
            "grub",
            "systemd-boot",
            ["bios/mbr", "uefi/gpt"],
        ),
    }
    for (distro, os_id), values in profiles.items():
        backend, source, mechanism, bios, uefi, layouts = values
        cap = {
            "version": 1,
            "backend": backend,
            "source": source,
            "secureBoot": mechanism,
            "bootloader": {"bios": bios, "uefi": uefi},
            "firmwareLayouts": layouts,
            "status": "lab-only",
            "minimumRamMiB": 1024,
            "minimumDiskGiB": 50 if distro == "bazzite" else 20,
        }
        assert caps.validate_capabilities(distro, os_id, cap) is False
        bad = copy.deepcopy(cap)
        bad["secureBoot"] = "unsupported"
        with pytest.raises(caps.CapabilityError):
            caps.validate_capabilities(distro, os_id, bad)


def test_cachyos_target_contract_requires_verified_observation_for_active_secure_boot() -> None:
    policy = load_live_module(
        "assets/live/gaslux_cachyos_pacman_policy.py", "cachyos_pacman_policy_contract"
    )
    spec = {
        "runId": "gaslux-run-123456",
        "rootUuid": "12345678-1234-1234-1234-123456789abc",
        "filesystem": "ext4",
        "firmware": "uefi",
        "partitionStyle": "gpt",
        "bootloader": "grub",
        "packageManager": "pacman",
        "initramfsTool": "mkinitcpio",
        "sudoGroup": "wheel",
        "username": "oem",
        "hostname": "gaslux-vm",
        "locale": "en_US.UTF-8",
        "timezone": "Europe/Paris",
        "passwordHash": "$6$salt$" + "a" * 86,
        "hooks": ["systemd", "sd-vconsole", "mkinitcpio-archiso"],
        "ownerMarkerPresent": True,
        "targetEmptyExceptMarker": True,
        "secureBootEnabled": False,
    }
    baseline_result = policy.validate_target_provisioning_contract(spec)
    assert baseline_result["installationAuthorized"] is False
    active = dict(spec, secureBootEnabled=True)
    with pytest.raises(ValueError):
        policy.validate_target_provisioning_contract(active)
    with pytest.raises(ValueError):
        policy.validate_target_provisioning_contract(
            active, secure_boot_observation=cachyos_ready(setupMode=True)
        )
    ok = policy.validate_target_provisioning_contract(
        active, secure_boot_observation=cachyos_ready()
    )
    assert ok["secureBootAssessment"]["state"] == "enabled-trusted"


def load_live_module(relative_path: str, module_name: str) -> ModuleType:
    path = ROOT / relative_path
    spec = importlib.util.spec_from_file_location(module_name, path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_observation_errors_do_not_mutate_input() -> None:
    observation = cachyos_ready()
    before = copy.deepcopy(observation)
    sb.assess_secure_boot("cachyos", observation)
    assert observation == before
