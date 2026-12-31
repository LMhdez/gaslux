from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import os
import struct
import subprocess
import sys
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import ModuleType

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import pkcs7
from cryptography.x509.oid import NameOID

ROOT = Path(__file__).resolve().parents[2]
LIVE = ROOT / "assets" / "live"
if str(LIVE) not in sys.path:
    sys.path.insert(0, str(LIVE))

import gaslux_secure_boot_compat as sb  # noqa: E402
import gaslux_secure_boot_observer as observer  # noqa: E402
import gaslux_secure_boot_workflow as workflow  # noqa: E402
from gaslux_backend_provisioning import (  # noqa: E402
    ProvisioningContractError,
    plan_target_provisioning,
)
from gaslux_q4os_calamares_adapter import (  # noqa: E402
    validate_calamares_target_plan,
    validate_live_handoff_plan,
    validate_q4os_efi_directory_identity,
)
from gaslux_q4os_preflight import ProbeRefusal  # noqa: E402

BINDING = {
    "candidateSha256": "1" * 64,
    "mediaSha256": "2" * 64,
    "firmwareConfigurationSha256": "3" * 64,
    "transactionId": "1a" * 16,
}
SECURITY_DATABASE_GUID = "d719b2cb-3d3a-4596-a3bc-dad00e67656f"


def runtime_receipt(
    binding: dict | None = None,
    *,
    recovery_run_id: str | None = None,
    guest_authenticated: bool = False,
    run_id: str = "gaslux-run-0001",
    compared_phase: str = "return",
) -> dict:
    """Build the existing gaslux-vm-transaction-binding-v1 host receipt."""
    observed = dict(binding or BINDING)
    receipt = {
        "schema": "gaslux-vm-transaction-binding-v1",
        "run_id": run_id,
        "baseline_phase": "baseline",
        "compared_phase": compared_phase,
        "recovery_run_id": recovery_run_id or observed["transactionId"],
        "transaction_sha256": "4" * 64,
        "plan_sha256": observed["candidateSha256"],
        "ledger_sha256": "5" * 64,
        "baseline_sha256": observed["firmwareConfigurationSha256"],
        "guest_authenticated": guest_authenticated,
    }
    canonical = "\n".join(
        str(receipt[field])
        for field in (
            "run_id",
            "baseline_phase",
            "compared_phase",
            "recovery_run_id",
            "transaction_sha256",
            "plan_sha256",
            "ledger_sha256",
            "baseline_sha256",
        )
    )
    receipt["binding_sha256"] = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return receipt


def build_host_report(
    binding: dict | None = None,
    *,
    receipt: dict | None = None,
    observation: dict | None = None,
    secure_boot_capable: bool = True,
) -> dict:
    """Build the separate trusted host lifecycle report used for verification."""
    observed = receipt or runtime_receipt(binding)
    report = {
        "schema": "gaslux-vm-lifecycle-receipt-v1",
        "run_id": observed["run_id"],
        "owned_image_chain": {
            "transaction_binding_verified": True,
            "transaction_binding_report": {
                "plan_id": observed["recovery_run_id"],
                "state_matches": True,
                "acknowledgement_matches": True,
                "run_id": observed["run_id"],
                "checkpoint_id": "c" * 64,
                "captured_checkpoint_id": "c" * 64,
                "checkpoint_verified": True,
                "verified": True,
            },
            "transaction_binding": observed,
        },
        "secure_boot_observation_binding": None,
    }
    if observation is not None:
        report["secure_boot_observation_binding"] = host_observation_binding(
            observation, secure_boot_capable=secure_boot_capable
        )
    return report


def host_observation_binding(
    observation: dict, *, secure_boot_capable: bool = True
) -> dict:
    """Mirror the lifecycle runner's host-captured observation binding."""
    mode = observation["firmwareMode"] if observation["firmwareMode"] in {"uefi", "bios"} else "uefi"
    return {
        "schema": "gaslux-secure-boot-host-binding-v1",
        "observationSha256": observer.canonical_sha256(observation),
        **observation["evidence"]["binding"],
        "firmwareMode": mode,
        "secureBootCapable": secure_boot_capable and mode == "uefi",
    }


def host_report_for_observation(observation: dict) -> dict:
    return build_host_report(observation["evidence"]["binding"], observation=observation)


def assess(distribution_id: str, observation: object, **kwargs):
    if "host_report" not in kwargs:
        try:
            binding = observation["evidence"]["binding"]  # type: ignore[index]
        except (KeyError, TypeError):
            binding = None
        kwargs["host_report"] = build_host_report(
            binding, observation=observation if binding is not None else None
        )
    return sb.assess_secure_boot(distribution_id, observation, **kwargs)


def seal_test_observation(
    observation: dict,
    binding: dict | None = None,
) -> dict:
    """Add measured evidence; the host runtime receipt is supplied separately."""
    observed_binding = dict(binding or BINDING)
    artifacts = observation["artifactsVerified"]
    chain = {
        "verified": artifacts is True,
        "status": "verified" if artifacts is True else "not-verified",
        "resultSha256": ("4" * 64) if artifacts is True else None,
        "verifierSha256": "5" * 64,
        "images": {role: "6" * 64 for role in ("shim", "grub", "mokManager")}
        if artifacts is True
        else {},
    }
    trust = {
        "baselineCaptured": observation["trustPreserved"] is not None,
        "baselineSha256": "7" * 64 if observation["trustPreserved"] is not None else None,
        "preserved": observation["trustPreserved"],
        "comparison": {"preserved": observation["trustPreserved"]},
    }
    details_sha = observer.canonical_sha256(observation["details"])
    measured = {
        key: observation[key]
        for key in (
            "firmwareMode",
            "secureBootEnabled",
            "setupMode",
            "microsoftAuthorities",
            "mokEnrolledSha256",
            "dbRevoked",
            "artifactsVerified",
            "trustPreserved",
        )
    }
    measured["detailsSha256"] = details_sha
    evidence = {
        "schema": 1,
        "collector": observer.COLLECTOR_ID,
        "collectionTrust": observer.COLLECTION_TRUST,
        "binding": observed_binding,
        "firmware": {"mode": observation["firmwareMode"]},
        "trust": trust,
        "chain": chain,
        "measurements": {},
        "detailsSha256": details_sha,
        "measured": measured,
    }
    observation["evidence"] = evidence
    return observation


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
    return seal_test_observation(observation)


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
    return seal_test_observation(observation)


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
    return seal_test_observation(observation)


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
    return seal_test_observation(observation)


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
    return seal_test_observation(observation)


def _synthetic_pe(sbat: str) -> bytes:
    data = bytearray(0x320)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<H", data, 0x84, 0x8664)
    struct.pack_into("<H", data, 0x86, 1)
    struct.pack_into("<H", data, 0x94, 0xF0)
    optional = 0x98
    struct.pack_into("<H", data, optional, 0x20B)
    struct.pack_into("<I", data, optional + 60, 0x200)
    struct.pack_into("<I", data, optional + 108, 16)
    certificate_directory = optional + 112 + (8 * 4)
    struct.pack_into("<II", data, certificate_directory, 0x300, 0x20)
    section = optional + 0xF0
    data[section : section + 8] = b".sbat\0\0\0"
    struct.pack_into("<I", data, section + 16, 0x100)
    struct.pack_into("<I", data, section + 20, 0x200)
    encoded = sbat.encode("ascii")
    data[0x200 : 0x200 + len(encoded)] = encoded
    data[0x300:0x320] = bytes(range(0x20))
    return bytes(data)


def _signed_pe(subject: str, sbat: str) -> tuple[bytes, bytes, bytes]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject)])
    now = datetime.now(UTC)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    signed_data = (
        pkcs7.PKCS7SignatureBuilder()
        .set_data(b"unit-test payload; Authenticode validation is stubbed")
        .add_signer(certificate, key, hashes.SHA256())
        .sign(serialization.Encoding.DER, [pkcs7.PKCS7Options.Binary])
    )
    entry = struct.pack("<IHH", len(signed_data) + 8, 0x200, 2) + signed_data
    entry += b"\0" * (-len(entry) % 8)
    data = bytearray(_synthetic_pe(sbat)[:0x300])
    struct.pack_into("<II", data, 0x98 + 112 + 32, 0x300, len(entry))
    data.extend(entry)
    return (
        certificate.public_bytes(serialization.Encoding.DER),
        certificate.tbs_certificate_bytes,
        bytes(data),
    )


def _efi_signature_list(signature_type: uuid.UUID, payloads: list[bytes]) -> bytes:
    signature_size = 16 + len(payloads[0])
    entries = b"".join(
        uuid.UUID(int=index + 1).bytes_le + payload for index, payload in enumerate(payloads)
    )
    return (
        signature_type.bytes_le
        + struct.pack("<III", 28 + len(entries), 0, signature_size)
        + entries
    )


def _write_executable(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    path.chmod(0o755)


def _efivar(efivars: Path, name: str, payload: bytes) -> None:
    efivars.mkdir(parents=True, exist_ok=True)
    guid = observer._VARIABLE_VENDOR_GUIDS[name]
    (efivars / f"{name}-{guid}").write_bytes(struct.pack("<I", 7) + payload)


def test_observer_reads_global_variables_under_efi_global_guid(tmp_path: Path) -> None:
    # Regression for run 52651202218: SecureBoot/SetupMode/PK/KEK were read
    # under the db GUID, so a real enforcing guest reported SecureBoot=None.
    module = observer._chain_module()
    efivars = tmp_path / "efivars"
    _efivar(efivars, "SecureBoot", b"\x01")
    _efivar(efivars, "SetupMode", b"\x00")
    _efivar(efivars, "PK", b"pk")
    sb_raw = observer._read_variable(module, efivars, "SecureBoot")
    assert observer._parse_bool_variable(sb_raw) is True
    assert observer._parse_bool_variable(observer._read_variable(module, efivars, "SetupMode")) is False
    assert observer._read_variable(module, efivars, "PK") == b"pk"
    wrong = tmp_path / "wrong"
    wrong.mkdir()
    (wrong / f"SecureBoot-{SECURITY_DATABASE_GUID}").write_bytes(struct.pack("<I", 7) + b"\x01")
    assert observer._parse_bool_variable(observer._read_variable(module, wrong, "SecureBoot")) is None


def test_observer_reads_runtime_mok_denylist_mirror(tmp_path: Path) -> None:
    # shim exposes MokList/MokListX to Linux only as MokListRT/MokListXRT.
    module = observer._chain_module()
    cert, _, _ = _signed_pe("Gaslux MOK Test", "")
    signature_list = _efi_signature_list(module.EFI_CERT_X509_GUID, [cert])
    efivars = tmp_path / "efivars"
    _efivar(efivars, "MokListRT", signature_list)
    _efivar(efivars, "MokListXRT", signature_list)
    mok = observer._read_mok(module, "openssl", efivars)
    assert mok["source"] == "MokListRT"
    assert mok["revoked"] is True
    assert mok["revokedSha256"] == [hashlib.sha256(cert).hexdigest()]
    boot_services_only = tmp_path / "bs-only"
    boot_services_only.mkdir()
    for name in ("MokList", "MokListX"):
        (boot_services_only / f"{name}-{observer.SHIM_LOCK_GUID}").write_bytes(
            struct.pack("<I", 7) + signature_list
        )
    assert observer._read_mok(module, "openssl", boot_services_only)["revoked"] is False


def _signed_fixture(tmp_path: Path):
    ms_cert, _, shim = _signed_pe("Microsoft UEFI CA 2023", "shim,4,Vendor,shim,1,url\n")
    _, _, grub = _signed_pe("Microsoft UEFI CA 2023", "grub,5,Vendor,grub,1,url\n")
    _, _, mok = _signed_pe("Microsoft UEFI CA 2023", "")
    debian_cert, _, kernel = _signed_pe("Debian Secure Boot CA", "")
    efivars = tmp_path / "efivars"
    _efivar(efivars, "SecureBoot", b"\x01")
    _efivar(efivars, "SetupMode", b"\x00")
    module = observer._chain_module()
    db = _efi_signature_list(module.EFI_CERT_X509_GUID, [ms_cert])
    _efivar(efivars, "PK", db)
    _efivar(efivars, "KEK", db)
    _efivar(efivars, "db", db)
    _efivar(efivars, "dbx", b"")
    root = tmp_path / "root"
    esp = root / "boot" / "efi"
    artifacts = tmp_path / "artifacts"
    artifacts.mkdir()
    paths = {
        "shim": artifacts / "shimx64.efi",
        "grub": artifacts / "grubx64.efi",
        "mok": artifacts / "mmx64.efi",
        "kernel": root / "boot" / "vmlinuz-test",
        "debian_cert": artifacts / "debian.der",
    }
    paths["shim"].write_bytes(shim)
    paths["grub"].write_bytes(grub)
    paths["mok"].write_bytes(mok)
    paths["kernel"].parent.mkdir(parents=True)
    paths["kernel"].write_bytes(kernel)
    paths["debian_cert"].write_bytes(debian_cert)
    commands = tmp_path / "commands"
    _write_executable(commands / "sbverify", "#!/bin/sh\nexit 0\n")
    _write_executable(commands / "mokutil", "#!/bin/sh\nprintf 'shim,4\\ngrub,5\\n'\n")
    return efivars, root, esp, paths, commands


def test_state_enumeration_covers_required_firmware_states() -> None:
    assert {
        "unsupported-by-firmware",
        "disabled",
        "enabled-trusted",
        "enrollment-required",
        "incompatible-or-revoked",
        "unknown",
    } == sb.SECURE_BOOT_STATES


Q4OS_SIGNED_FILES = {
    "/usr/lib/shim/shimx64.efi.signed": "shim-signed",
    "/usr/lib/grub/x86_64-efi-signed/grubx64.efi.signed": "grub-efi-amd64-signed",
}


def _write_dpkg_query_stub(
    commands: Path,
    *,
    packages: dict[str, tuple[str, str]],
    file_owners: dict[str, str] | None = None,
) -> None:
    """Model dpkg-query status, version and -S ownership behavior faithfully."""
    owners = Q4OS_SIGNED_FILES if file_owners is None else file_owners
    lines = [
        "#!/bin/sh",
        'last=""',
        'for arg in "$@"; do last="$arg"; done',
        'case "$last" in',
    ]
    for path, owner in owners.items():
        lines.extend(
            [
                f'  "{path}")',
                f"    printf '{owner}: {path}\\n'",
                "    ;;",
            ]
        )
    for package, (status, version) in packages.items():
        lines.extend(
            [
                f'  "{package}")',
                f"    printf '%s\\n%s\\n' '{status}' '{version}'",
                "    ;;",
            ]
        )
    lines.extend(
        [
            "  *)",
            '    echo "dpkg-query: no packages found matching $last" >&2',
            "    exit 1",
            "    ;;",
            "esac",
        ]
    )
    _write_executable(commands / "dpkg-query", "\n".join(lines) + "\n")


def _collect_q4os_observation(
    tmp_path: Path,
    *,
    packages: dict[str, tuple[str, str]] | None = None,
    file_owners: dict[str, str] | None = None,
    kernel_package: str = "linux-image-amd64",
) -> dict:
    efivars, root, esp, paths, commands = _signed_fixture(tmp_path)
    (esp / "EFI" / "q4os").mkdir(parents=True)
    (esp / "EFI" / "q4os" / "shimx64.efi").write_bytes(paths["shim"].read_bytes())
    (esp / "EFI" / "BOOT").mkdir(parents=True)
    (esp / "EFI" / "BOOT" / "BOOTX64.EFI").write_bytes(b"fallback-before")
    postinst = root / "var" / "lib" / "dpkg" / "info" / "grub-efi-amd64-signed.postinst"
    postinst.parent.mkdir(parents=True)
    postinst.write_text("grub-install --bootloader-id=q4os\n", encoding="utf-8")
    calamares = root / "etc" / "calamares" / "modules" / "bootloader.conf"
    calamares.parent.mkdir(parents=True)
    calamares.write_text("installEFIFallback: false\n", encoding="utf-8")
    if packages is None:
        packages = {
            "shim-signed": ("install ok installed", "1.58"),
            "grub-efi-amd64-signed": ("install ok installed", "1.202"),
            kernel_package: ("install ok installed", "6.12.1-1"),
        }
    _write_dpkg_query_stub(commands, packages=packages, file_owners=file_owners)
    baseline = observer.capture_trust_baseline(efivarfs=efivars, esp=esp)
    return observer.collect_observation(
        distribution_id="q4os",
        binding=BINDING,
        efivarfs=efivars,
        root=root,
        esp=esp,
        shim=paths["shim"],
        grub=paths["grub"],
        mok_manager=paths["mok"],
        kernel=paths["kernel"],
        vendor_certs=[paths["debian_cert"]],
        baseline=baseline,
        sbverify=str(commands / "sbverify"),
        mokutil=str(commands / "mokutil"),
        dpkg_query=str(commands / "dpkg-query"),
    )


@pytest.mark.parametrize(
    "kernel_package", ["linux-image-amd64", "linux-image-cloud-amd64"]
)
def test_real_observer_collects_bound_q4os_evidence(
    tmp_path: Path, kernel_package: str
) -> None:
    observation = _collect_q4os_observation(tmp_path, kernel_package=kernel_package)
    assert observation["evidence"]["collector"] == observer.COLLECTOR_ID
    assert observation["secureBootEnabled"] is True
    assert observation["artifactsVerified"] is True
    assert observation["trustPreserved"] is True
    assert observation["details"]["kernelSignedBy"] == "debian"
    assert observation["details"]["efiDirectory"] == "efi/q4os"
    assert observation["details"]["packageUpdateEfiDirectory"] == "efi/q4os"
    assert observation["details"]["dpkgSignedPackagesVerified"] is True
    result = assess("q4os", observation, expected_binding=BINDING)
    assert result["state"] == "enabled-trusted"
    with pytest.raises(sb.SecureBootObservationError):
        assess("q4os", observation, expected_binding={**BINDING, "transactionId": "2b" * 16})


@pytest.mark.parametrize(
    "missing_package",
    ["shim-signed", "grub-efi-amd64-signed"],
)
def test_q4os_observer_rejects_missing_signed_package(
    tmp_path: Path, missing_package: str
) -> None:
    packages = {
        "shim-signed": ("install ok installed", "1.58"),
        "grub-efi-amd64-signed": ("install ok installed", "1.202"),
        "linux-image-amd64": ("install ok installed", "6.12.1-1"),
    }
    packages.pop(missing_package)
    observation = _collect_q4os_observation(tmp_path, packages=packages)
    assert observation["details"]["dpkgSignedPackagesVerified"] is False


def test_q4os_observer_rejects_residual_config_and_partial_status(tmp_path: Path) -> None:
    installed = {
        "shim-signed": ("install ok installed", "1.58"),
        "grub-efi-amd64-signed": ("install ok installed", "1.202"),
        "linux-image-amd64": ("install ok installed", "6.12.1-1"),
    }
    removed = dict(installed)
    removed["shim-signed"] = ("deinstall ok config-files", "1.58")
    observation = _collect_q4os_observation(tmp_path / "removed", packages=removed)
    assert observation["details"]["dpkgSignedPackagesVerified"] is False
    assert "shim-signed" not in observation["evidence"]["measurements"]["packages"]

    half_installed = dict(installed)
    half_installed["grub-efi-amd64-signed"] = ("install ok half-installed", "1.202")
    observation = _collect_q4os_observation(
        tmp_path / "partial", packages=half_installed
    )
    assert observation["details"]["dpkgSignedPackagesVerified"] is False

    reinstreq = dict(installed)
    reinstreq["linux-image-amd64"] = (
        "install reinstreq half-installed",
        "6.12.1-1",
    )
    observation = _collect_q4os_observation(
        tmp_path / "reinstreq", packages=reinstreq
    )
    assert observation["details"]["dpkgSignedPackagesVerified"] is False

    # Both supported kernel alternatives in non-installed states.
    no_kernel = {key: value for key, value in installed.items() if "linux-image" not in key}
    no_kernel["linux-image-amd64"] = ("deinstall ok config-files", "6.12.1-1")
    no_kernel["linux-image-cloud-amd64"] = ("deinstall ok config-files", "6.12.1-1")
    observation = _collect_q4os_observation(tmp_path / "no-kernel", packages=no_kernel)
    assert observation["details"]["dpkgSignedPackagesVerified"] is False


def test_q4os_observer_rejects_incorrect_package_ownership(tmp_path: Path) -> None:
    observation = _collect_q4os_observation(
        tmp_path / "wrong-shim-owner",
        file_owners={
            **Q4OS_SIGNED_FILES,
            "/usr/lib/shim/shimx64.efi.signed": "unrelated-package",
        },
    )
    assert observation["details"]["dpkgSignedPackagesVerified"] is False
    # Cryptographic verification stays independent of package ownership.
    assert observation["artifactsVerified"] is True

    observation = _collect_q4os_observation(
        tmp_path / "wrong-grub-owner",
        file_owners={
            **Q4OS_SIGNED_FILES,
            "/usr/lib/grub/x86_64-efi-signed/grubx64.efi.signed": "grub-efi-amd64",
        },
    )
    assert observation["details"]["dpkgSignedPackagesVerified"] is False

    observation = _collect_q4os_observation(
        tmp_path / "other-path",
        file_owners={"/some/other/file.efi": "shim-signed"},
    )
    assert observation["details"]["dpkgSignedPackagesVerified"] is False


@pytest.mark.parametrize(
    "kernel_package", ["linux-image-amd64", "linux-image-cloud-amd64"]
)
def test_q4os_observer_accepts_each_kernel_alternative(tmp_path: Path, kernel_package: str) -> None:
    observation = _collect_q4os_observation(tmp_path, kernel_package=kernel_package)
    assert observation["details"]["dpkgSignedPackagesVerified"] is True
    assert kernel_package in observation["evidence"]["measurements"]["packages"]


def test_observer_rejects_forged_booleans_and_unbacked_evidence(tmp_path: Path) -> None:
    observation = _collect_q4os_observation(tmp_path)
    forged = copy.deepcopy(observation)
    forged["artifactsVerified"] = False
    with pytest.raises(sb.SecureBootObservationError):
        assess("q4os", forged)
    forged_chain = copy.deepcopy(observation)
    forged_chain["evidence"]["chain"]["verified"] = False
    forged_chain["evidence"]["chain"]["status"] = "failed"
    forged_chain["evidence"]["measured"]["artifactsVerified"] = True
    with pytest.raises(sb.SecureBootObservationError):
        assess("q4os", forged_chain)
    forged_payload = copy.deepcopy(observation)
    forged_payload["runtimeReceipt"] = runtime_receipt()
    with pytest.raises(sb.SecureBootObservationError):
        assess("q4os", forged_payload)
    with pytest.raises(sb.SecureBootObservationError):
        assess("q4os", observation, host_report=None)
    unverified_host = build_host_report(observation=observation)
    unverified_host["owned_image_chain"]["transaction_binding_verified"] = False
    with pytest.raises(sb.SecureBootObservationError):
        assess("q4os", observation, host_report=unverified_host)
    mismatched_host = build_host_report(
        receipt=runtime_receipt(recovery_run_id="2b" * 16), observation=observation
    )
    with pytest.raises(sb.SecureBootObservationError):
        assess("q4os", observation, host_report=mismatched_host)
    self_authenticated_host = build_host_report(
        receipt=runtime_receipt(guest_authenticated=True), observation=observation
    )
    with pytest.raises(sb.SecureBootObservationError):
        assess("q4os", observation, host_report=self_authenticated_host)
    no_trust_label = copy.deepcopy(observation)
    del no_trust_label["evidence"]["collectionTrust"]
    with pytest.raises(sb.SecureBootObservationError):
        assess("q4os", no_trust_label)


def test_host_receipt_must_bind_exact_observation_and_tuple() -> None:
    observation = q4os_ready()
    host = host_report_for_observation(observation)
    assert assess("q4os", observation, host_report=host)["state"] == "enabled-trusted"

    # Same transaction, different (internally consistent) observation.
    other = q4os_ready(dbRevoked=True)
    assert other["evidence"]["binding"]["transactionId"] == BINDING["transactionId"]
    with pytest.raises(sb.SecureBootObservationError, match="digest"):
        assess("q4os", other, host_report=host)

    # Missing or partial host binding fails closed even with a matching transaction.
    missing = host_report_for_observation(observation)
    missing["secure_boot_observation_binding"] = None
    with pytest.raises(sb.SecureBootObservationError, match="observation binding"):
        assess("q4os", observation, host_report=missing)
    del missing["secure_boot_observation_binding"]
    with pytest.raises(sb.SecureBootObservationError, match="observation binding"):
        assess("q4os", observation, host_report=missing)
    partial = host_report_for_observation(observation)
    del partial["secure_boot_observation_binding"]["mediaSha256"]
    with pytest.raises(sb.SecureBootObservationError, match="observation binding"):
        assess("q4os", observation, host_report=partial)

    # Each tuple member must match the host's own value, not only the transaction.
    for key, value in (
        ("candidateSha256", "a" * 64),
        ("mediaSha256", "b" * 64),
        ("firmwareConfigurationSha256", "c" * 64),
    ):
        tampered = host_report_for_observation(observation)
        tampered["secure_boot_observation_binding"][key] = value
        with pytest.raises(sb.SecureBootObservationError, match=key):
            assess("q4os", observation, host_report=tampered)
    wrong_tx = host_report_for_observation(observation)
    wrong_tx["secure_boot_observation_binding"]["transactionId"] = "2b" * 16
    with pytest.raises(sb.SecureBootObservationError, match="transaction"):
        assess("q4os", observation, host_report=wrong_tx)


def test_host_launched_firmware_contradiction_is_rejected() -> None:
    observation = q4os_ready()
    no_secboot = build_host_report(
        observation["evidence"]["binding"], observation=observation, secure_boot_capable=False
    )
    with pytest.raises(sb.SecureBootObservationError, match="without it"):
        assess("q4os", observation, host_report=no_secboot)
    bios_host = host_report_for_observation(observation)
    bios_host["secure_boot_observation_binding"].update(
        firmwareMode="bios", secureBootCapable=False
    )
    with pytest.raises(sb.SecureBootObservationError, match="firmware mode"):
        assess("q4os", observation, host_report=bios_host)
    impossible = host_report_for_observation(observation)
    impossible["secure_boot_observation_binding"].update(firmwareMode="bios")
    with pytest.raises(sb.SecureBootObservationError, match="secureBootCapable"):
        assess("q4os", observation, host_report=impossible)


@pytest.mark.parametrize("distribution_id", ["nobara", "q4os", "bazzite", "cachyos", "popos"])
def test_disabled_and_bios_firmware_are_handled_without_writes(distribution_id: str) -> None:
    disabled = assess(distribution_id, baseline(secureBootEnabled=False))
    assert disabled["state"] == "disabled"
    assert disabled["decision"] == "allowed"
    assert disabled["writeAuthorized"] is False
    assert disabled["firmwareTrustModified"] is False
    assert disabled["bitlockerSuspended"] is False
    bios = assess(distribution_id, baseline(firmwareMode="bios", secureBootEnabled=False))
    assert bios["state"] == "unsupported-by-firmware"
    assert bios["decision"] == "allowed"


@pytest.mark.parametrize("distribution_id", ["nobara", "q4os", "bazzite", "cachyos", "popos"])
def test_unknown_or_malformed_firmware_state_fails_closed(distribution_id: str) -> None:
    unknown = assess(distribution_id, baseline(secureBootEnabled=None))
    assert unknown["state"] == "unknown"
    assert unknown["compatible"] is False
    malformed = baseline()
    malformed["microsoftAuthorities"] = ["2040"]
    with pytest.raises(sb.SecureBootObservationError):
        assess(distribution_id, malformed)


def test_nobara_requires_both_ca_enrollments_and_signed_minimum_packages() -> None:
    ready = assess("nobara", nobara_ready())
    assert ready["state"] == "enabled-trusted"
    assert ready["standardKernelCompatible"] is True
    assert ready["eacKernelCompatible"] is True
    assert ready["nobaraSecureBootCaEnrolled"] is True
    assert ready["nobaraEacCaEnrolled"] is True

    missing = assess("nobara", nobara_ready(mokEnrolledSha256=[sb.NOBARA_SECURE_BOOT_CA_SHA256]))
    assert missing["state"] == "enrollment-required"
    assert missing["decision"] == "enrollment-required"
    assert "Nobara EAC CA" in missing["requiredUserAction"]
    assert "nobara-eac-enroll" in missing["procedure"]["command"]
    assert missing["requiresExplicitUserConfirmation"] is True

    no_cas = assess("nobara", nobara_ready(mokEnrolledSha256=[]))
    assert no_cas["state"] == "enrollment-required"
    assert no_cas["automaticEnrollment"] is False

    packages = assess(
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

    direct_grub = assess(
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
    result = assess("nobara", nobara_ready(microsoftAuthorities=[]))
    assert result["state"] == "enrollment-required"
    assert result["decision"] == "manual-firmware-required"
    assert result["firmwareTrustModified"] is False
    assert "factory" not in str(result["requiredUserAction"]).lower()
    assert "preserve microsoft, oem and custom keys" in result["requiredUserAction"].lower()


@pytest.mark.parametrize("authorities", [["2011"], ["2023"], ["2011", "2023"]])
def test_q4os_accepts_debian_signed_shim_for_each_microsoft_ca(authorities: list[str]) -> None:
    result = assess("q4os", q4os_ready(microsoftAuthorities=authorities))
    assert result["state"] == "enabled-trusted"
    assert result["compatible"] is True
    assert result["microsoftCompatibility"] == authorities


def test_q4os_rejects_efi_directory_mismatch_and_fallback_replacement() -> None:
    mismatch = q4os_ready()
    mismatch["details"]["efiDirectory"] = "EFI/Q4OS_Andromeda"
    result = assess("q4os", seal_test_observation(mismatch))
    assert result["reasonCode"] == "Q4OS_EFI_DIRECTORY_MISMATCH"
    assert result["compatible"] is False

    fallback = q4os_ready()
    fallback["details"]["installEfiFallback"] = True
    result = assess("q4os", seal_test_observation(fallback))
    assert result["reasonCode"] == "Q4OS_FALLBACK_EFI_REPLACEMENT_FORBIDDEN"

    replaced = q4os_ready()
    replaced["details"]["espFallbackReplaced"] = True
    assert assess("q4os", seal_test_observation(replaced))["reasonCode"] == (
        "Q4OS_FALLBACK_EFI_REPLACEMENT_FORBIDDEN"
    )

    unsigned = q4os_ready()
    unsigned["details"]["kernelSignedBy"] = "self"
    assert assess("q4os", seal_test_observation(unsigned))["reasonCode"] == (
        "Q4OS_DEBIAN_SIGNED_ARTIFACT_MISSING"
    )

    with pytest.raises(sb.SecureBootObservationError):
        assess("q4os", baseline(details={}))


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
    ready = assess("bazzite", bazzite_ready())
    assert ready["state"] == "enabled-trusted"
    assert ready["enrolledKeySha256"] == sb.BAZZITE_SECURE_BOOT_KEY_SHA256
    assert "bootc/OSTree" in ready["updatePersistence"]

    missing = assess("bazzite", bazzite_ready(mokEnrolledSha256=[]))
    assert missing["state"] == "enrollment-required"
    assert missing["procedure"]["command"] == "ujust enroll-secure-boot-key"
    assert missing["procedure"]["password"] == "universalblue"
    assert missing["requiresExplicitUserConfirmation"] is True
    assert missing["requiredKeySha256"] == sb.BAZZITE_SECURE_BOOT_KEY_SHA256

    non_atomic = bazzite_ready()
    non_atomic["details"]["ostreeDeploymentVerified"] = False
    assert assess("bazzite", seal_test_observation(non_atomic))["reasonCode"] == (
        "BAZZITE_ATOMIC_DEPLOYMENT_NOT_VERIFIED"
    )
    non_btrfs = bazzite_ready()
    non_btrfs["details"]["rootFilesystem"] = "ext4"
    assert assess("bazzite", seal_test_observation(non_btrfs))["reasonCode"] == (
        "BAZZITE_BTRFS_ROOT_REQUIRED"
    )


def test_bazzite_pinned_key_fingerprint_matches_official_key_when_available() -> None:
    assert sb.BAZZITE_SECURE_BOOT_KEY_URL == (
        "https://github.com/ublue-os/bazzite/raw/main/secure_boot.der"
    )
    key = Path(os.environ.get("GASLUX_BAZZITE_SECURE_BOOT_DER", "/tmp/bazzite_secure_boot.der"))
    if key.is_file():
        assert hashlib.sha256(key.read_bytes()).hexdigest() == sb.BAZZITE_SECURE_BOOT_KEY_SHA256


def test_cachyos_setup_mode_and_missing_keys_require_explicit_authorization() -> None:
    ready = assess("cachyos", cachyos_ready())
    assert ready["state"] == "enabled-trusted"
    assert ready["eacSupported"] is False
    assert "never sign those files with the local sbctl key" in ready["eacNote"]

    setup = assess("cachyos", cachyos_ready(setupMode=True))
    assert setup["state"] == "incompatible-or-revoked"
    assert setup["reasonCode"] == "SETUP_MODE_WITH_SECURE_BOOT_ENABLED"
    policy = sb.official_policy("cachyos")["procedure"]
    assert any("Setup Mode" in step for step in policy["steps"])
    assert any("explicit user authorization" in step for step in policy["steps"])

    not_enrolled = cachyos_ready()
    not_enrolled["details"]["customDbKeySha256"] = ""
    result = assess("cachyos", seal_test_observation(not_enrolled))
    assert result["reasonCode"] == "SBCTL_CUSTOM_KEYS_NOT_ENROLLED"
    assert result["firmwareTrustModified"] is False

    eac = cachyos_ready()
    eac["details"]["eacCaEnrolled"] = True
    eac["details"]["eacSignedBootVerified"] = True
    assert assess("cachyos", seal_test_observation(eac))["eacSupported"] is True

    nonlocal_key = cachyos_ready()
    nonlocal_key["details"]["privateKeyLocalOnly"] = False
    assert (
        assess("cachyos", seal_test_observation(nonlocal_key))["reasonCode"]
        == "SBCTL_PRIVATE_KEY_NOT_LOCAL"
    )
    unsigned = cachyos_ready()
    unsigned["details"]["sbctlSignedFilesVerified"] = False
    assert (
        assess("cachyos", seal_test_observation(unsigned))["reasonCode"]
        == "SBCTL_SIGNING_OR_HOOK_NOT_VERIFIED"
    )


def test_popos_rejects_enabled_secure_boot_before_disk_mutation() -> None:
    result = assess("popos", baseline())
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
    result = assess(distribution_id, factory(**override))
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
    assert (
        "factory" not in json.dumps(policy).lower()
        or "never reset all" in json.dumps(policy).lower()
    )
    assert policy["admission"]["productionEligibilityRelaxed"] is False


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
    accepted = plan_target_provisioning(
        **args,
        secure_boot_observation=nobara_ready(),
        secure_boot_host_report=host_report_for_observation(nobara_ready()),
        secure_boot_binding=BINDING,
    )
    assert accepted["secureBootAssessment"]["state"] == "enabled-trusted"
    assert accepted["writeAuthorized"] is False
    assert accepted["releaseChannelEligible"] is False
    assert accepted["requiresSecureBootDisabled"] is True
    with pytest.raises(ProvisioningContractError):
        plan_target_provisioning(
            **args,
            secure_boot_observation=nobara_ready(dbRevoked=True),
            secure_boot_host_report=host_report_for_observation(nobara_ready(dbRevoked=True)),
        )
    with pytest.raises(ProvisioningContractError):
        plan_target_provisioning(
            **args,
            secure_boot_observation=baseline(secureBootEnabled=False),
            secure_boot_host_report=host_report_for_observation(baseline(secureBootEnabled=False)),
        )
    with pytest.raises(ProvisioningContractError):
        plan_target_provisioning(
            **args,
            secure_boot_observation=baseline(firmwareMode="bios", secureBootEnabled=False),
            secure_boot_host_report=host_report_for_observation(
                baseline(firmwareMode="bios", secureBootEnabled=False)
            ),
        )
    with pytest.raises(ProvisioningContractError):
        plan_target_provisioning(
            **args,
            secure_boot_observation=nobara_ready(),
            secure_boot_host_report=host_report_for_observation(nobara_ready()),
            secure_boot_binding={**BINDING, "transactionId": "2b" * 16},
        )
    # Pop!_OS stays fail-closed even with an observation.
    pop_args = dict(
        args,
        distribution_id="popos",
        os_release_id="pop",
        secure_boot_observation=baseline(secureBootEnabled=False),
        secure_boot_host_report=host_report_for_observation(baseline(secureBootEnabled=False)),
    )
    with pytest.raises(ProvisioningContractError):
        plan_target_provisioning(**pop_args)


def _fake_iso(tmp_path: Path) -> tuple[Path, int, str]:
    iso = tmp_path / "candidate.iso"
    size = 40 * 2048
    data = bytearray(size)
    data[16 * 2048 : 16 * 2048 + 6] = b"\x01CD001\x01"
    iso.write_bytes(bytes(data))
    return iso, size, hashlib.sha256(iso.read_bytes()).hexdigest()


def test_every_adapter_rejects_contradictory_firmware_observation(tmp_path: Path) -> None:
    disabled = baseline(secureBootEnabled=False)
    bios = baseline(firmwareMode="bios", secureBootEnabled=False)
    enabled = nobara_ready()

    # Backend provisioning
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
    for observation in (disabled, bios):
        with pytest.raises(ProvisioningContractError):
            plan_target_provisioning(
                **args,
                secure_boot_observation=observation,
                secure_boot_host_report=host_report_for_observation(observation),
            )
    with pytest.raises(ProvisioningContractError):
        plan_target_provisioning(
            **{**args, "secure_boot_enabled": False},
            secure_boot_observation=enabled,
            secure_boot_host_report=host_report_for_observation(enabled),
        )

    # Q4OS preflight
    from gaslux_q4os_preflight import probe_q4os

    iso, size, digest = _fake_iso(tmp_path)
    os_release = tmp_path / "os-release"
    os_release.write_text('ID=debian\nVERSION_ID="13"\n', encoding="utf-8")
    version = tmp_path / "q4os-version"
    version.write_text("6.11-deb13u1\n", encoding="utf-8")
    q4_args = {
        "iso_path": str(iso),
        "iso_size": size,
        "iso_sha256": digest,
        "os_release_path": str(os_release),
        "q4os_version_path": str(version),
        "firmware": "uefi",
        "partition_style": "gpt",
        "bootloader": "grub",
        "source_kind": "native-live-calamares",
    }
    for observation in (disabled, bios):
        with pytest.raises(ProbeRefusal):
            probe_q4os(
                **q4_args,
                secure_boot_enabled=True,
                secure_boot_observation=observation,
                secure_boot_host_report=host_report_for_observation(observation),
            )
    with pytest.raises(ProbeRefusal):
        probe_q4os(
            **q4_args,
            secure_boot_enabled=False,
            secure_boot_observation=enabled,
            secure_boot_host_report=host_report_for_observation(enabled),
        )

    # Q4OS live handoff adapter
    handoff = {
        "sourceKind": "native-live-calamares",
        "osReleaseId": "debian",
        "debianVersionId": "13",
        "q4osVersion": "6.11-deb13u1",
        "isoSha256": BINDING["mediaSha256"],
        "firmware": "uefi",
        "partitionStyle": "gpt",
        "bootloader": "grub",
        "liveRootSquashfsPresent": True,
        "kernelEntry": "vmlinuz",
        "initrdEntry": "initrd",
        "isoFdBoundToQemu": True,
        "secureBootEnabled": True,
    }
    for observation in (disabled, bios):
        with pytest.raises(ProbeRefusal):
            validate_live_handoff_plan(
                handoff,
                secure_boot_observation=observation,
                secure_boot_host_report=host_report_for_observation(observation),
            )
    mismatched_binding = seal_test_observation(
        q4os_ready(), binding={**BINDING, "mediaSha256": "9" * 64}
    )
    with pytest.raises(ProbeRefusal):
        validate_live_handoff_plan(
            handoff,
            secure_boot_observation=mismatched_binding,
            secure_boot_host_report=host_report_for_observation(mismatched_binding),
        )
    with pytest.raises(ProbeRefusal):
        validate_live_handoff_plan(
            {**handoff, "secureBootEnabled": False},
            secure_boot_observation=enabled,
            secure_boot_host_report=host_report_for_observation(enabled),
        )

    # Q4OS Calamares target plan adapter (contradiction fails before geometry)
    target_plan = {
        "sourceKind": "native-live-calamares",
        "transactionId": BINDING["transactionId"],
        "diskIdentity": "gpt-disk-guid:11111111-2222-3333-4444-555555555555",
        "secureBootEnabled": True,
        "firmware": "uefi",
        "partitionStyle": "gpt",
    }
    for observation in (disabled, bios):
        with pytest.raises(ProbeRefusal):
            validate_calamares_target_plan(
                target_plan,
                secure_boot_observation=observation,
                secure_boot_host_report=host_report_for_observation(observation),
            )
    with pytest.raises(ProbeRefusal):
        validate_calamares_target_plan(
            {**target_plan, "secureBootEnabled": False},
            secure_boot_observation=q4os_ready(),
            secure_boot_host_report=host_report_for_observation(q4os_ready()),
        )

    # Bazzite preflight
    from gaslux_bazzite_preflight import probe_bazzite

    bazzite_args = {
        "iso_path": str(iso),
        "iso_size": size,
        "iso_sha256": digest,
        "os_release_path": str(os_release),
        "firmware": "uefi",
        "partition_style": "gpt",
        "bootloader": "grub",
        "ram_mib": 8192,
        "target_disk_gib": 50,
        "target_root_fs": "btrfs",
        "installer_kind": "fedora-atomic-native",
    }
    for observation in (disabled, bios):
        with pytest.raises(ProbeRefusal):
            probe_bazzite(
                **bazzite_args,
                secure_boot_enabled=True,
                secure_boot_observation=observation,
                secure_boot_host_report=host_report_for_observation(observation),
            )
    with pytest.raises(ProbeRefusal):
        probe_bazzite(
            **bazzite_args,
            secure_boot_enabled=False,
            secure_boot_observation=enabled,
            secure_boot_host_report=host_report_for_observation(enabled),
        )

    # Bazzite bootc ESP adapter
    from gaslux_bazzite_bootc_adapter import validate_bazzite_esp_policy

    bootc_args = {
        "firmware": "uefi",
        "partition_table": "gpt",
        "transaction_id": BINDING["transactionId"],
        "plan_transaction_id": BINDING["transactionId"],
        "approved_disk_guid": "11111111-2222-3333-4444-555555555555",
        "selected_disk_guid": "11111111-2222-3333-4444-555555555555",
        "windows_esp_partuuid": "22222222-2222-3333-4444-555555555555",
        "linux_esp_partuuid": "33333333-2222-3333-4444-555555555555",
        "selected_esp_partuuid": "33333333-2222-3333-4444-555555555555",
        "bootloader": "grub",
        "replace_mode": "none",
        "preserve_windows_boot_manager": True,
        "preserve_bcd": True,
        "preserve_winre": True,
    }
    for observation in (disabled, bios):
        with pytest.raises(ValueError):
            validate_bazzite_esp_policy(
                **bootc_args,
                secure_boot_enabled=True,
                secure_boot_observation=observation,
                secure_boot_host_report=host_report_for_observation(observation),
            )
    with pytest.raises(ValueError):
        validate_bazzite_esp_policy(
            **bootc_args,
            secure_boot_enabled=False,
            secure_boot_observation=enabled,
            secure_boot_host_report=host_report_for_observation(enabled),
        )

    # CachyOS preflight
    from gaslux_cachyos_preflight import probe_cachyos

    cachy_args = {
        "iso_path": str(iso),
        "iso_size": size,
        "iso_sha256": digest,
        "os_release_path": str(os_release),
        "firmware": "uefi",
        "partition_style": "gpt",
        "bootloader": "grub",
        "ram_mib": 2048,
        "target_disk_gib": 20,
    }
    for observation in (disabled, bios):
        with pytest.raises(ProbeRefusal):
            probe_cachyos(
                **cachy_args,
                secure_boot_enabled=True,
                secure_boot_observation=observation,
                secure_boot_host_report=host_report_for_observation(observation),
            )
    with pytest.raises(ProbeRefusal):
        probe_cachyos(
            **cachy_args,
            secure_boot_enabled=False,
            secure_boot_observation=enabled,
            secure_boot_host_report=host_report_for_observation(enabled),
        )

    # CachyOS target provisioning contract
    policy = load_live_module(
        "assets/live/gaslux_cachyos_pacman_policy.py", "cachyos_pacman_policy_contract"
    )
    spec = {
        "runId": BINDING["transactionId"],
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
        "secureBootEnabled": True,
    }
    for observation in (disabled, bios):
        with pytest.raises(ValueError):
            policy.validate_target_provisioning_contract(
                spec,
                secure_boot_observation=observation,
                secure_boot_host_report=host_report_for_observation(observation),
            )
    with pytest.raises(ValueError):
        policy.validate_target_provisioning_contract(
            {**spec, "secureBootEnabled": False},
            secure_boot_observation=cachyos_ready(),
            secure_boot_host_report=host_report_for_observation(cachyos_ready()),
        )

    # Nobara geometry adapter (delegates to provisioning)
    from gaslux_nobara_calamares_adapter import validate_nobara_geometry

    with pytest.raises(ProbeRefusal):
        validate_nobara_geometry(
            [
                {"mountPoint": "/", "uuid": "12345678-1234-1234-1234-123456789abc", "fs": "ext4"},
                {"mountPoint": "/boot/efi", "uuid": "ABCD-1234", "fs": "vfat"},
            ],
            secure_boot_enabled=True,
            secure_boot_observation=disabled,
            secure_boot_host_report=host_report_for_observation(disabled),
        )


def test_capability_contract_preserves_legacy_metadata_and_mint_zorin() -> None:
    caps = load_live_module(
        "assets/live/gaslux_distribution_capabilities.py", "capabilities_contract"
    )
    profiles = {
        ("nobara", "nobara"): (
            "nobara-calamares",
            "fedora-dracut-iso",
            "nobara-ms-shim-mok",
            "unsupported",
            "none",
            "grub",
            ["uefi/gpt"],
        ),
        ("q4os", "q4os"): (
            "q4os-native",
            "q4os-native-iso",
            "debian-signed-shim",
            "unsupported",
            "grub",
            "grub",
            ["bios/mbr", "uefi/gpt"],
        ),
        ("bazzite", "bazzite"): (
            "fedora-atomic",
            "fedora-atomic-iso",
            "ublue-mok-enrollment",
            "manual-enrollment",
            "none",
            "grub",
            ["uefi/gpt"],
        ),
        ("cachyos", "cachyos"): (
            "archiso-cachyos",
            "archiso",
            "sbctl-custom-keys",
            "unsupported",
            "grub",
            "grub",
            ["bios/mbr", "uefi/gpt"],
        ),
        ("popos", "pop"): (
            "system76",
            "pop-live",
            "disabled-required",
            "unsupported",
            "grub",
            "systemd-boot",
            ["bios/mbr", "uefi/gpt"],
        ),
    }
    for (distro, os_id), values in profiles.items():
        backend, source, mechanism, legacy, bios, uefi, layouts = values
        for secure_boot in (mechanism, legacy):
            cap = {
                "version": 1,
                "backend": backend,
                "source": source,
                "secureBoot": secure_boot,
                "bootloader": {"bios": bios, "uefi": uefi},
                "firmwareLayouts": layouts,
                "status": "lab-only",
                "minimumRamMiB": 1024,
                "minimumDiskGiB": 50 if distro == "bazzite" else 20,
            }
            assert caps.validate_capabilities(distro, os_id, cap) is False
            assert sb.secure_boot_admission(distro)["productionCertified"] is False
            assert sb.secure_boot_admission(distro)["productionEligible"] is False
        released = dict(cap, status="released")
        with pytest.raises(caps.CapabilityError):
            caps.validate_capabilities(distro, os_id, released)
    assert (
        caps.validate_capabilities(
            "mint",
            "linuxmint",
            {
                "version": 1,
                "backend": "debian-squashfs",
                "source": "casper-squashfs",
                "secureBoot": "ms-shim",
                "bootloader": {"bios": "grub", "uefi": "grub"},
                "firmwareLayouts": ["bios/mbr", "uefi/gpt"],
                "status": "released",
                "minimumRamMiB": 2048,
                "minimumDiskGiB": 20,
            },
        )
        is True
    )
    assert (
        caps.validate_capabilities(
            "zorin",
            "zorin",
            {
                "version": 1,
                "backend": "debian-squashfs",
                "source": "casper-squashfs",
                "secureBoot": "ms-shim",
                "bootloader": {"bios": "grub", "uefi": "grub"},
                "firmwareLayouts": ["bios/mbr", "uefi/gpt"],
                "status": "released",
                "minimumRamMiB": 2048,
                "minimumDiskGiB": 20,
            },
        )
        is True
    )


def test_admission_distinguishes_upstream_implementation_lab_and_production() -> None:
    expected_lab = {
        "nobara": (
            "52895746263",
            "447b05ed1f0e03b9f6093808030b359e7353db3a",
            "32c267f136c9de5196afb68f238696a865c75036be61f34777fe50f699bee034",
        ),
        "bazzite": (
            "52888984795",
            "c27e332d1962eb22a1de7869c53bcea3c5da0f5a",
            "0cc32ed2f4e5ff9375c82db7958a6bf865045a1595d15f420235ea7bc206c809",
        ),
        "cachyos": (
            "52895746236",
            "447b05ed1f0e03b9f6093808030b359e7353db3a",
            "97f517f473bb99d3b0a6f5d8b4b69742abfa50674a2b8686de3fb718c3d707e6",
        ),
    }
    for distribution_id in ("nobara", "q4os", "bazzite", "cachyos", "popos"):
        admission = sb.secure_boot_admission(distribution_id)
        assert admission["upstreamSupport"] is True
        assert admission["implementedSupport"] is True
        assert admission["laboratoryVerified"] is (distribution_id in expected_lab)
        assert admission["productionCertified"] is False
        assert admission["productionEligible"] is False
        assert admission["productionEligibilityRelaxed"] is False
        evidence = admission["laboratoryEvidence"]
        if distribution_id in expected_lab:
            assert (
                evidence["runId"],
                evidence["commit"],
                evidence["artifactSha256"],
            ) == expected_lab[distribution_id]
        else:
            assert evidence["runId"] is None
    for distribution_id in ("mint", "zorin"):
        assert sb.secure_boot_admission(distribution_id)["productionCertified"] is True


def test_workflows_require_explicit_confirmation_and_never_auto_reset_keys() -> None:
    observation = bazzite_ready(mokEnrolledSha256=[])
    plan = workflow.plan_enrollment_workflow(
        "bazzite", observation, host_report=host_report_for_observation(observation)
    )
    assert plan["decision"] == "enrollment-required"
    assert plan["requiresExplicitUserConfirmation"] is True
    assert plan["executionAllowed"] is False
    assert plan["writeAuthorized"] is False
    assert plan["confirmationToken"] == f"ENROLL-SECURE-BOOT:{BINDING['transactionId']}"
    assert plan["windowsUiIntegration"]["owner"] == "AGY-1"
    assert plan["windowsUiIntegration"]["ac04Satisfied"] is True
    assert plan["windowsUiIntegration"]["ac05Satisfied"] is True
    confirmation = {
        "confirmedByUser": True,
        "confirmationToken": plan["confirmationToken"],
        "transactionId": BINDING["transactionId"],
        "acknowledgedFirmwareTrustChange": True,
        "trustBaselineCaptured": True,
        "recoveryPathVerified": True,
    }
    with pytest.raises(workflow.WorkflowRefusal):
        workflow.run_confirmed_enrollment(
            "bazzite",
            observation,
            host_report=host_report_for_observation(observation),
            confirmation={**confirmation, "confirmedByUser": False},
        )
    called: list[list[str]] = []
    result = workflow.run_confirmed_enrollment(
        "bazzite",
        observation,
        host_report=host_report_for_observation(observation),
        confirmation=confirmation,
        runner=lambda command: called.append(command) or subprocess.CompletedProcess(command, 0),
    )
    assert result["returncode"] == 0
    assert called == [["ujust", "enroll-secure-boot-key"]]
    assert result["automaticKeyReset"] is False
    assert result["firmwareTrustModified"] is False
    assert result["requiresMokManagerConfirmation"] is True

    cachy_obs = cachyos_ready()
    cachy_obs["details"]["customDbKeySha256"] = ""
    cachy = workflow.plan_enrollment_workflow(
        "cachyos",
        seal_test_observation(cachy_obs),
        host_report=host_report_for_observation(seal_test_observation(cachy_obs)),
    )
    assert cachy["state"] == "enrollment-required"
    assert cachy["executableSteps"] == []
    assert cachy["manualOnlySteps"]
    with pytest.raises(workflow.WorkflowRefusal):
        workflow.run_confirmed_enrollment(
            "cachyos",
            observation,
            host_report=host_report_for_observation(observation),
            confirmation=confirmation,
        )
    notice = workflow.trust_baseline_required_notice()
    assert notice["automaticKeyResetSupported"] is False
    assert any("capture" in item.lower() for item in notice["requirements"])
    assert "capture-baseline" in notice["captureBaselineCommand"]


def test_cachyos_target_contract_requires_verified_observation_for_active_secure_boot() -> None:
    policy = load_live_module(
        "assets/live/gaslux_cachyos_pacman_policy.py", "cachyos_pacman_policy_contract"
    )
    spec = {
        "runId": BINDING["transactionId"],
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
            active,
            secure_boot_observation=cachyos_ready(setupMode=True),
            secure_boot_host_report=host_report_for_observation(cachyos_ready(setupMode=True)),
        )
    ok = policy.validate_target_provisioning_contract(
        active,
        secure_boot_observation=cachyos_ready(),
        secure_boot_host_report=host_report_for_observation(cachyos_ready()),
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
    assess("cachyos", observation)
    assert observation == before


def _load_lifecycle_runner() -> ModuleType:
    tools = ROOT / "auto_tests" / "tools"
    if str(tools) not in sys.path:
        sys.path.insert(0, str(tools))
    return importlib.import_module("gaslux_vm_lifecycle_runner")


def test_lifecycle_runner_exports_host_observation_binding(tmp_path: Path) -> None:
    runner = _load_lifecycle_runner()
    head = "e" * 40
    host_tuple = {
        "candidateSha256": runner.secure_boot_candidate_sha256(head),
        "mediaSha256": "2" * 64,
        "firmwareConfigurationSha256": runner.secure_boot_firmware_configuration_sha256(
            "uefi-gpt", "8" * 64, "9" * 64
        ),
        "transactionId": BINDING["transactionId"],
    }
    observation = seal_test_observation(q4os_ready(), host_tuple)
    path = tmp_path / "observation.json"
    path.write_text(json.dumps(observation), encoding="utf-8")
    kwargs = dict(
        candidate_head=head,
        media_sha256="2" * 64,
        firmware="uefi-gpt",
        ovmf_code_sha256="8" * 64,
        ovmf_vars_template_sha256="9" * 64,
        secure_boot_capable=True,
        transaction_id=BINDING["transactionId"],
    )
    exported = runner.secure_boot_observation_host_binding(path, **kwargs)
    assert exported["observationSha256"] == observer.canonical_sha256(observation)
    report = build_host_report(host_tuple)
    report["secure_boot_observation_binding"] = exported
    assert assess("q4os", observation, host_report=report)["state"] == "enabled-trusted"

    # The host refuses an observation whose claimed tuple is not its own run.
    for key, value in (("media_sha256", "3" * 64), ("candidate_head", "f" * 40),
                       ("ovmf_code_sha256", "7" * 64), ("transaction_id", "2b" * 16)):
        with pytest.raises(runner.HarnessError):
            runner.secure_boot_observation_host_binding(path, **{**kwargs, key: value})
    with pytest.raises(runner.HarnessError):
        runner.secure_boot_observation_host_binding(path, **{**kwargs, "transaction_id": None})
    # A non-secboot launch is exported as such and contradicts SecureBoot=1.
    report["secure_boot_observation_binding"] = runner.secure_boot_observation_host_binding(
        path, **{**kwargs, "secure_boot_capable": False}
    )
    with pytest.raises(sb.SecureBootObservationError, match="without it"):
        assess("q4os", observation, host_report=report)


def _lab_serial(raw: bytes, *, digest: str | None = None, extra: str = "") -> str:
    import base64 as b64

    body = b64.encodebytes(raw).decode("ascii")
    return (
        "root@q4os:~# printf '%s_%s\\n' GASLUX_SB_OBSERVATION BEGIN; base64 -w 76 x\r\n"
        "GASLUX_SB_OBSERVATION_BEGIN\r\n" + body + extra + "GASLUX_SB_OBSERVATION_END\r\n"
        f"GASLUX_SB_OBSERVATION_SHA256={digest or hashlib.sha256(raw).hexdigest()}\r\n"
        "GASLUX_RECEIPT_SB_OBSERVATION_RC=0\r\n"
    )


def test_q4os_lab_retrieves_serial_observation_and_probes_verifier(tmp_path: Path) -> None:
    runner = _load_lifecycle_runner()
    lab = importlib.import_module("gaslux_q4os_vm_lifecycle")
    head, media, code, vars_ = "e" * 40, "2" * 64, "8" * 64, "9" * 64
    identity = {
        "candidateHead": head,
        "transactionId": BINDING["transactionId"],
        "ovmfCodeSha256": code,
        "ovmfVarsTemplateSha256": vars_,
        "secureBootCapable": True,
    }
    host_tuple = {
        "candidateSha256": runner.secure_boot_candidate_sha256(head),
        "mediaSha256": media,
        "firmwareConfigurationSha256": runner.secure_boot_firmware_configuration_sha256(
            "uefi-gpt", code, vars_
        ),
        "transactionId": BINDING["transactionId"],
    }
    command = lab.secure_boot_observation_guest_command(
        candidate_sha256=host_tuple["candidateSha256"],
        media_sha256=media,
        firmware_config_sha256=host_tuple["firmwareConfigurationSha256"],
        transaction_id=BINDING["transactionId"],
    )
    assert "GASLUX_SB_OBSERVATION_BEGIN" not in command
    # Without all three images the observer skips chain verification (chain_artifacts_missing).
    for flag in ("--shim ", "--grub ", "--mok-manager "):
        assert flag + "/boot/efi/EFI/Gaslux-Q4OS/" in command
    with pytest.raises(lab.LifecycleError):
        lab.secure_boot_observation_guest_command(
            candidate_sha256="x; reboot", media_sha256=media,
            firmware_config_sha256=host_tuple["firmwareConfigurationSha256"],
            transaction_id=BINDING["transactionId"],
        )

    observation = seal_test_observation(q4os_ready(), host_tuple)
    raw = json.dumps(observation).encode("utf-8")
    result = lab._bind_secure_boot_observation(
        _lab_serial(raw), tmp_path, identity, media_sha256=media, first_boot={"SECUREBOOT": "1"}
    )
    assert (tmp_path / "secure-boot-observation.json").read_bytes() == raw
    assert result["binding"]["observationSha256"] == observer.canonical_sha256(observation)
    assert result["admission"]["bindingChecks"] == "PASS"
    assert "owned image chain" in result["admission"]["fullVerifier"]

    # Corrupted, duplicated or digest-mismatched streams never reach the binding.
    for serial in (
        _lab_serial(raw, digest="0" * 64),
        _lab_serial(raw, extra="not base64!\r\n"),
        _lab_serial(raw) + "GASLUX_SB_OBSERVATION_BEGIN\r\n",
    ):
        with pytest.raises(lab.LifecycleError):
            lab.extract_guest_observation(serial)

    # A different observation under the same transaction is bound by its own digest.
    other = seal_test_observation(q4os_ready(dbRevoked=True), host_tuple)
    other_result = lab._bind_secure_boot_observation(
        _lab_serial(json.dumps(other).encode()), tmp_path, identity,
        media_sha256=media, first_boot={"SECUREBOOT": "1"},
    )
    assert other_result["binding"]["observationSha256"] != result["binding"]["observationSha256"]

    # Contradictory firmware state fails closed.
    with pytest.raises(lab.LifecycleError, match="contradicts first-boot"):
        lab._bind_secure_boot_observation(
            _lab_serial(raw), tmp_path, identity, media_sha256=media, first_boot={"SECUREBOOT": "0"}
        )
    with pytest.raises(lab.LifecycleError, match="non-secboot"):
        lab._bind_secure_boot_observation(
            _lab_serial(raw), tmp_path, {**identity, "secureBootCapable": False},
            media_sha256=media, first_boot={"SECUREBOOT": "1"},
        )
    # Host media that differs from the observation's tuple is refused by the runner.
    with pytest.raises(lab.LifecycleError, match="refused"):
        lab._bind_secure_boot_observation(
            _lab_serial(raw), tmp_path, identity, media_sha256="3" * 64, first_boot={"SECUREBOOT": "1"}
        )