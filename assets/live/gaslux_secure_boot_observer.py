#!/usr/bin/env python3
"""Read-only Secure Boot observation collector for GASLUX.

Measures firmware variables (SecureBoot, SetupMode, PK/KEK/db/dbx/MOK),
certificate fingerprints, signed boot artifacts, package versions and
revocation state. Reuses ``libertix-secure-boot-chain.py`` for shim/GRUB/
MokManager chain verification. The collector never writes disks or firmware
variables, and never reads private key material into evidence.

The output is an unauthenticated guest observation bound to the candidate,
media, firmware configuration and installation transaction named by the host
runtime. A self-computed checksum is not authenticity proof. Acceptance
requires the separate runtime receipt produced by the existing host lifecycle
transaction binding, and caller-supplied booleans alone are never proof.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

COLLECTOR_ID = "gaslux-secure-boot-observer-v1"
EVIDENCE_SCHEMA = 1
SECURITY_DATABASE_GUID = "d719b2cb-3d3a-4596-a3bc-dad00e67656f"
EFI_GLOBAL_VARIABLE_GUID = "8be4df61-93ca-11d2-aa0d-00e098032b8c"
SHIM_LOCK_GUID = "605dab50-e046-4300-abb6-3dd810dd8b23"
# SecureBoot/SetupMode/PK/KEK are EFI global variables; only db/dbx use the image security database GUID.
# MokList/MokListX are boot-services-only; shim mirrors them to the OS as MokListRT/MokListXRT.
_VARIABLE_VENDOR_GUIDS = {
    "SecureBoot": EFI_GLOBAL_VARIABLE_GUID,
    "SetupMode": EFI_GLOBAL_VARIABLE_GUID,
    "PK": EFI_GLOBAL_VARIABLE_GUID,
    "KEK": EFI_GLOBAL_VARIABLE_GUID,
    "db": SECURITY_DATABASE_GUID,
    "dbx": SECURITY_DATABASE_GUID,
    "MokListRT": SHIM_LOCK_GUID,
    "MokListXRT": SHIM_LOCK_GUID,
}
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_TX_RE = re.compile(r"^[0-9a-f]{32}$")
COLLECTION_TRUST = "guest-observation-not-authenticated"
_BINDING_KEYS = (
    "candidateSha256",
    "mediaSha256",
    "firmwareConfigurationSha256",
    "transactionId",
)

CHAIN_VERIFIER = Path(__file__).with_name("libertix-secure-boot-chain.py")


class ObservationError(ValueError):
    """The observation cannot be collected or is malformed."""


def canonical_sha256(value: object) -> str:
    encoded = json.dumps(
        value, ensure_ascii=True, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def _chain_module():
    specification = importlib.util.spec_from_file_location(
        "gaslux_secure_boot_chain_verifier", CHAIN_VERIFIER
    )
    if specification is None or specification.loader is None:
        raise ObservationError("libertix-secure-boot-chain.py is unavailable")
    module = importlib.util.module_from_spec(specification)
    specification.loader.exec_module(module)
    return module


def _read_variable(
    module, efivarfs: Path, name: str, *, required: bool = False
) -> bytes | None:
    guid = _VARIABLE_VENDOR_GUIDS[name]
    try:
        if guid == SECURITY_DATABASE_GUID:
            return module.read_efi_variable(efivarfs, name, required=required)
        expected = f"{name}-{guid}".lower()
        candidates = [
            path for path in efivarfs.glob(f"{name}-*") if path.name.lower() == expected
        ]
        if len(candidates) != 1:
            if not candidates and not required:
                return b""
            raise ObservationError(f"firmware variable {name} is unavailable or ambiguous")
        raw = candidates[0].read_bytes()
        if len(raw) < 4:
            raise ObservationError(f"firmware variable {name} is truncated")
        return raw[4:]
    except Exception as exc:
        if required:
            raise ObservationError(
                f"firmware variable {name} unavailable: {exc}"
            ) from exc
        return None


def _variable_sha(raw: bytes | None) -> str | None:
    return hashlib.sha256(raw).hexdigest() if raw is not None else None


def _parse_bool_variable(raw: bytes | None) -> bool | None:
    if raw is None or len(raw) < 1:
        return None
    if raw[0] not in {0, 1}:
        return None
    return bool(raw[0])


def _certificate_subjects(
    openssl: str, certificates: list[bytes]
) -> list[tuple[bytes, str]]:
    result: list[tuple[bytes, str]] = []
    with tempfile.TemporaryDirectory(prefix="gaslux-sb-observer-") as directory:
        root = Path(directory)
        for index, certificate in enumerate(certificates):
            path = root / f"cert-{index}.der"
            path.write_bytes(certificate)
            subject = subprocess.run(
                [
                    openssl,
                    "x509",
                    "-inform",
                    "DER",
                    "-in",
                    str(path),
                    "-noout",
                    "-subject",
                ],
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
            if subject.returncode:
                raise ObservationError("cannot inspect firmware certificate subject")
            result.append((certificate, subject.stdout.strip()))
    return result


def _parse_signature_db(module, data: bytes | None):
    if data is None:
        return None
    return module.parse_efi_signature_lists(data)


def _microsoft_authorities(
    module, openssl: str, db_certificates: list[bytes] | None
) -> list[str] | None:
    if db_certificates is None:
        return None
    authorities: set[str] = set()
    for _certificate, subject in _certificate_subjects(openssl, db_certificates):
        for authority in ("2011", "2023"):
            if module.authority_matches(subject, authority):
                authorities.add(authority)
    return sorted(authorities)


def _read_mok(
    module,
    openssl: str,
    efivarfs: Path,
    baseline_variables: dict | None = None,
) -> dict:
    result: dict[str, object] = {
        "listSha256": None,
        "revokedSha256": [],
        "enrolledSha256": None,
        "revoked": None,
        "source": None,
    }
    raw_enrolled = _read_variable(module, efivarfs, "MokListRT")
    source = "MokListRT"
    raw_revoked = _read_variable(module, efivarfs, "MokListXRT")
    if raw_enrolled is None:
        return result
    try:
        enrolled = module.parse_efi_signature_lists(raw_enrolled)
        revoked = (
            module.parse_efi_signature_lists(raw_revoked)
            if raw_revoked is not None
            else ([], {}, [])
        )
    except Exception as exc:
        raise ObservationError(f"MOK list is malformed: {exc}") from exc
    enrolled_fingerprints = sorted(
        {hashlib.sha256(cert).hexdigest() for cert in enrolled[0]}
    )
    revoked_fingerprints = sorted(
        {hashlib.sha256(cert).hexdigest() for cert in revoked[0]}
    )
    active_revoked = sorted(set(enrolled_fingerprints) & set(revoked_fingerprints))
    result.update(
        {
            "listSha256": _variable_sha(raw_enrolled),
            "revokedSha256": active_revoked,
            "enrolledSha256": enrolled_fingerprints,
            "revoked": bool(active_revoked),
            "source": source,
        }
    )
    return result


def _firmware_mode(efivarfs: Path) -> str:
    if efivarfs.is_dir():
        return "uefi"
    if not Path("/sys/firmware/efi").exists():
        return "bios"
    return "unknown"


def capture_trust_baseline(
    *,
    efivarfs: Path = Path("/sys/firmware/efi/efivars"),
    esp: Path | None = None,
    openssl: str = "openssl",
) -> dict:
    """Capture read-only trust anchors and boot fallback hashes before changes."""
    module = _chain_module()
    efivarfs = Path(efivarfs)
    mode = _firmware_mode(efivarfs)
    baseline: dict[str, object] = {
        "schema": 1,
        "firmwareMode": mode,
        "variables": {},
        "certificateSha256": {},
        "mok": {},
        "espBootx64Sha256": None,
    }
    if mode != "uefi":
        baseline["baselineSha256"] = canonical_sha256(baseline)
        return baseline
    variables: dict[str, str | None] = {}
    certs: dict[str, list[str]] = {}
    for name in ("PK", "KEK", "db", "dbx"):
        raw = _read_variable(module, efivarfs, name)
        variables[name] = _variable_sha(raw)
        if raw is None:
            certs[name] = []
            continue
        try:
            parsed = module.parse_efi_signature_lists(raw)
        except Exception as exc:
            raise ObservationError(
                f"firmware variable {name} is malformed: {exc}"
            ) from exc
        certs[name] = sorted({hashlib.sha256(cert).hexdigest() for cert in parsed[0]})
    mok = _read_mok(module, openssl, efivarfs)
    baseline["variables"] = variables
    baseline["certificateSha256"] = certs
    baseline["mok"] = {
        "listSha256": mok["listSha256"],
        "enrolledSha256": mok["enrolledSha256"],
        "revokedSha256": mok["revokedSha256"],
    }
    if esp is not None:
        fallback = Path(esp) / "EFI" / "BOOT" / "BOOTX64.EFI"
        if fallback.is_file():
            baseline["espBootx64Sha256"] = file_sha256(fallback)
    baseline["baselineSha256"] = canonical_sha256(baseline)
    return baseline


def compare_trust_baseline(module, openssl: str, baseline: dict, current: dict) -> dict:
    """Compare measured trust anchors against a previously captured baseline."""
    if type(baseline) is not dict or baseline.get("schema") != 1:
        raise ObservationError("trust baseline has an invalid format")
    if baseline.get("firmwareMode") != "uefi":
        return {
            "baselineCaptured": True,
            "baselineSha256": baseline.get("baselineSha256"),
            "preserved": baseline.get("firmwareMode") == current["firmwareMode"],
            "missingCertificates": [],
            "changedVariables": [],
            "espFallbackUnchanged": None,
        }
    missing: list[str] = []
    changed_variables: list[str] = []
    baseline_vars = baseline.get("variables", {})
    for name in ("PK", "KEK", "db", "dbx"):
        before = set(baseline.get("certificateSha256", {}).get(name, []))
        after = set(current["certificateSha256"].get(name, []))
        if not before.issubset(after):
            missing.extend(f"{name}:{item}" for item in sorted(before - after))
        if (
            baseline_vars.get(name) is not None
            and current["variables"].get(name) is None
        ):
            changed_variables.append(name)
    mok_before = set(baseline.get("mok", {}).get("enrolledSha256") or [])
    mok_after = set(current["mok"].get("enrolledSha256") or [])
    if baseline.get("mok", {}).get(
        "enrolledSha256"
    ) is not None and not mok_before.issubset(mok_after):
        missing.extend(f"MOK:{item}" for item in sorted(mok_before - mok_after))
    esp_fallback = None
    if baseline.get("espBootx64Sha256") is not None:
        esp_fallback = baseline.get("espBootx64Sha256") == current.get(
            "espBootx64Sha256"
        )
        if not esp_fallback:
            changed_variables.append("EFI/BOOT/BOOTX64.EFI")
    preserved = not missing and not changed_variables
    return {
        "baselineCaptured": True,
        "baselineSha256": baseline.get("baselineSha256"),
        "preserved": preserved,
        "missingCertificates": sorted(missing),
        "changedVariables": sorted(changed_variables),
        "espFallbackUnchanged": esp_fallback,
    }


def _run(
    command: list[str],
    *,
    timeout: int = 60,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        command,
        capture_output=True,
        text=True,
        check=False,
        timeout=timeout,
    )


def _command_ok(command: list[str]) -> tuple[bool, str]:
    try:
        result = _run(command)
    except (OSError, subprocess.SubprocessError):
        return False, ""
    return result.returncode == 0, (result.stdout or "") + (result.stderr or "")


def _verify_boot_artifacts(
    *,
    distribution_id: str,
    efivarfs: Path,
    shim: Path | None,
    grub: Path | None,
    mok_manager: Path | None,
    kernels: list[Path],
    vendor_certs: list[Path],
    mok_certificates: list[bytes] | None,
    authorities: list[str] | None,
    sbverify: str,
    mokutil: str,
    openssl: str,
    workdir: Path,
) -> dict:
    module = _chain_module()
    evidence: dict[str, object] = {
        "verified": False,
        "status": "not-run",
        "reason": None,
        "revoked": None,
        "selectedAuthority": None,
        "trustedCertificateSha256": None,
        "resultSha256": None,
        "verifierSha256": file_sha256(CHAIN_VERIFIER),
        "images": {},
        "kernels": {},
        "failureSha256": None,
    }
    if authorities is None:
        evidence["reason"] = "fw_db_unknown"
        return evidence
    if not shim or not grub or not mok_manager:
        evidence["reason"] = "chain_artifacts_missing"
        return evidence
    for role, path in (("shim", shim), ("grub", grub), ("mokManager", mok_manager)):
        if not path.is_file():
            evidence["reason"] = f"{role}_missing"
            return evidence
        evidence["images"][role] = file_sha256(path)
    last_failure = ""
    for authority in sorted(authorities, reverse=True):
        output = workdir / f"chain-{authority}.json"
        result = _run(
            [
                sys.executable,
                str(CHAIN_VERIFIER),
                "--shim",
                str(shim),
                "--grub",
                str(grub),
                "--mok-manager",
                str(mok_manager),
                "--authority",
                authority,
                "--secure-boot-enabled",
                "--efivarfs",
                str(efivarfs),
                "--sbverify",
                sbverify,
                "--mokutil",
                mokutil,
                "--openssl",
                openssl,
                "--output",
                str(output),
            ],
            timeout=180,
        )
        if result.returncode == 0 and output.is_file():
            raw = output.read_bytes()
            parsed = json.loads(raw.decode("utf-8"))
            evidence.update(
                {
                    "verified": True,
                    "status": parsed.get("status"),
                    "selectedAuthority": authority,
                    "trustedCertificateSha256": parsed.get("trustedCertificateSha256"),
                    "resultSha256": hashlib.sha256(raw).hexdigest(),
                    "sbatRevocationsSha256": parsed.get("sbatRevocationsSha256"),
                    "revoked": False,
                    "firmwareDbSha256": parsed.get("firmwareDbSha256"),
                    "firmwareDbxSha256": parsed.get("firmwareDbxSha256"),
                }
            )
            break
        last_failure = (result.stderr or result.stdout).strip()
        if "revoked" in last_failure.lower():
            evidence["revoked"] = True
    if not evidence["verified"]:
        evidence["reason"] = (
            last_failure[-500:] if last_failure else "chain_verification_failed"
        )
        if last_failure:
            evidence["failureSha256"] = hashlib.sha256(
                last_failure.encode("utf-8")
            ).hexdigest()
        if evidence["revoked"] is None:
            evidence["revoked"] = False
        return evidence

    certificate_pool: list[tuple[str, bytes]] = []
    for path in vendor_certs:
        if path.is_file():
            certificate_pool.append((path.name, path.read_bytes()))
    if mok_certificates:
        for index, certificate in enumerate(mok_certificates):
            certificate_pool.append((f"mok:{index}", certificate))
    for kernel in kernels:
        if not kernel.is_file():
            evidence["kernels"][str(kernel)] = {"verified": False, "reason": "missing"}
            evidence["verified"] = False
            evidence["status"] = "kernel-missing"
            continue
        kernel_bytes = kernel.read_bytes()
        verified = False
        signer = None
        if certificate_pool:
            with tempfile.TemporaryDirectory(prefix="gaslux-sb-kernel-") as directory:
                root = Path(directory)
                for label, certificate in certificate_pool:
                    cert_path = root / "trust.der"
                    cert_path.write_bytes(certificate)
                    if module.sbverify_accepts(
                        sbverify, cert_path, kernel, openssl=openssl
                    ):
                        verified = True
                        signer = label
                        break
        evidence["kernels"][str(kernel)] = {
            "verified": verified,
            "sha256": hashlib.sha256(kernel_bytes).hexdigest(),
            "signer": signer,
        }
        if not verified:
            evidence["verified"] = False
            evidence["status"] = "kernel-unverified"
    return evidence


def _parse_rpm_packages(output: str) -> dict[str, str]:
    packages: dict[str, str] = {}
    for line in output.splitlines():
        parts = line.strip().split(maxsplit=1)
        if len(parts) == 2 and parts[1] and parts[1] != "(none)":
            packages[parts[0]] = parts[1]
    return packages


def _rpm_version(evr: str) -> tuple[tuple[int, ...], int, int]:
    match = re.match(r"^(\d+(?:\.\d+)*)-([0-9]+)", evr)
    if not match:
        return (), -1, -1
    version = tuple(int(part) for part in match.group(1).split("."))
    release = int(match.group(2))
    distro = 1 if ".lts" in evr else 0
    return version, release, distro


def _version_at_least(current: str, minimum: str) -> bool:
    current_value = _rpm_version(current)
    minimum_value = _rpm_version(minimum)
    return current_value[0] > () and current_value >= minimum_value


def _measure_nobara(
    *,
    root: Path,
    esp: Path,
    rpm: str,
    efibootmgr: str,
    kernel: Path | None,
    kernel_eac: Path | None,
) -> tuple[dict, dict]:
    package_names = (
        "kernel-core",
        "kernel-eac-core",
        "grub2-efi-x64",
        "shim-x64",
        "nobara-eac",
        "nobara-updater",
    )
    ok, output = _command_ok(
        [
            rpm,
            "--root",
            str(root),
            "-q",
            "--qf",
            "%{NAME} %{VERSION}-%{RELEASE}\\n",
            *package_names,
        ]
    )
    packages = _parse_rpm_packages(output) if ok else {}
    evidence = {
        "packages": packages,
        "packageQuerySha256": hashlib.sha256(output.encode()).hexdigest(),
    }
    requirements = {
        "grub2-efi-x64": "2.12-65",
        "nobara-eac": "1.2-1",
    }
    required_ok = all(name in packages for name in package_names)
    required_ok = required_ok and all(
        name in packages and _version_at_least(packages[name], minimum)
        for name, minimum in requirements.items()
    )
    required_ok = required_ok and _version_at_least(packages.get("shim-x64", ""), "1-1")
    for name in ("kernel-core", "kernel-eac-core"):
        version = packages.get(name, "")
        if ".lts" in version:
            required_ok = required_ok and _version_at_least(version, "6.18.60-200")
        else:
            required_ok = required_ok and _version_at_least(version, "7.3.1-202")
    shim_present = (esp / "EFI" / "fedora" / "shimx64.efi").is_file()
    _ok, boot_output = _command_ok([efibootmgr, "-v"])
    current_boot = ""
    current_entry = ""
    for line in boot_output.splitlines():
        if line.startswith("BootCurrent:"):
            current_boot = line.split(":", 1)[1].strip()
    if current_boot:
        for line in boot_output.splitlines():
            if line.startswith(f"Boot{current_boot}"):
                current_entry = line
                break
    shim_entry = bool(
        shim_present
        and current_entry
        and "shimx64.efi" in current_entry.lower()
        and "fedora" in current_entry.lower()
    )
    eac_files = (
        list((root / "boot").glob("vmlinuz-*eac*")) if (root / "boot").is_dir() else []
    )
    eac_installed = "kernel-eac-core" in packages and (
        (kernel_eac is not None and kernel_eac.is_file()) or bool(eac_files)
    )
    evidence["efiBootOutputSha256"] = hashlib.sha256(boot_output.encode()).hexdigest()
    evidence["currentBootEntry"] = current_entry
    return (
        {
            "requiredPackagesVerified": bool(required_ok),
            "efiEntryUsesShim": shim_entry,
            "eacKernelInstalled": bool(eac_installed),
        },
        evidence,
    )


def _query_dpkg_installed(
    dpkg_query: str, admindir: Path, package: str
) -> tuple[bool, str, str]:
    """Return (installed, version, raw_output) for an explicitly installed package.

    A residual configuration entry (deinstall ok config-files) or a partially
    installed package still yields exit code zero and a version, so the dpkg
    status word must be an explicit installed state.
    """
    ok, output = _command_ok(
        [
            dpkg_query,
            "--admindir",
            str(admindir),
            "-W",
            "-f=${Status}\\n${Version}\\n",
            package,
        ]
    )
    if not ok:
        return False, "", output
    lines = output.splitlines()
    if len(lines) < 2:
        return False, "", output
    status = " ".join(lines[0].split())
    version = lines[1].strip()
    installed = status in {"install ok installed", "hold ok installed"} and bool(version)
    return installed, version, output


def _dpkg_path_owners(output: str, path: str) -> set[str]:
    """Parse dpkg-query -S output into owner package names for one exact path."""
    owners: set[str] = set()
    for line in output.splitlines():
        if ": " not in line:
            continue
        owner_token, line_path = line.split(": ", 1)
        if line_path.strip() != path:
            continue
        owner = owner_token.split(":", 1)[0].strip()
        if owner:
            owners.add(owner)
    return owners


def _measure_q4os(
    *,
    root: Path,
    esp: Path,
    dpkg_query: str,
    kernel: Path | None,
    vendor_certs: list[Path],
    sbverify: str,
    mokutil: str,
    openssl: str,
) -> tuple[dict, dict]:
    efi_root = esp / "EFI"
    efi_dirs = (
        sorted(p.name for p in efi_root.iterdir() if p.is_dir())
        if efi_root.is_dir()
        else []
    )
    q4os_dir = next((name for name in efi_dirs if name.lower() == "q4os"), None)
    if q4os_dir is None:
        q4os_dir = next(
            (name for name in efi_dirs if name.lower().startswith("q4os")), "unknown"
        )
    efi_directory = (
        f"efi/{q4os_dir.lower()}" if q4os_dir != "unknown" else "efi/unknown"
    )

    postinst_dir = root / "var" / "lib" / "dpkg" / "info"
    package_update_dir = "efi/unknown"
    postinst_evidence: list[str] = []
    for pattern in (
        "grub-efi-amd64-signed.postinst",
        "*grub-efi*.postinst",
        "shim-signed.postinst",
    ):
        for path in sorted(postinst_dir.glob(pattern)):
            if not path.is_file() or path.is_symlink():
                continue
            text = path.read_text(encoding="utf-8", errors="replace")[:200000]
            postinst_evidence.append(str(path))
            match = re.search(r"--bootloader-id=(?:EFI/)?([A-Za-z0-9._-]+)", text)
            if match:
                package_update_dir = f"efi/{match.group(1).lower()}"
                break
        if package_update_dir != "efi/unknown":
            break

    bootloader_conf = root / "etc" / "calamares" / "modules" / "bootloader.conf"
    fallback = True
    fallback_text = ""
    if bootloader_conf.is_file() and not bootloader_conf.is_symlink():
        fallback_text = bootloader_conf.read_text(encoding="utf-8", errors="replace")
        match = re.search(
            r"^\s*installEFIFallback\s*:\s*(\S+)\s*$", fallback_text, re.MULTILINE
        )
        if match and match.group(1).lower() == "false":
            fallback = False

    kernel_signed_by = "unknown"
    if kernel is not None and kernel.is_file():
        cert_pool: list[tuple[str, bytes]] = []
        for cert in vendor_certs:
            if cert.is_file():
                cert_pool.append((cert.name, cert.read_bytes()))
        if cert_pool:
            module = _chain_module()
            with tempfile.TemporaryDirectory(prefix="gaslux-q4os-kernel-") as directory:
                root_tmp = Path(directory)
                for _label, certificate in cert_pool:
                    cert_path = root_tmp / "trust.der"
                    cert_path.write_bytes(certificate)
                    if module.sbverify_accepts(
                        sbverify, cert_path, kernel, openssl=openssl
                    ):
                        subjects = _certificate_subjects(openssl, [certificate])
                        subject = subjects[0][1].lower() if subjects else ""
                        if "debian" in subject:
                            kernel_signed_by = "debian"
                        break

    admindir = root / "var" / "lib" / "dpkg"
    packages: dict[str, str] = {}
    query_outputs: list[str] = []
    for package_name in ("shim-signed", "grub-efi-amd64-signed"):
        installed, version, package_output = _query_dpkg_installed(
            dpkg_query, admindir, package_name
        )
        query_outputs.append(package_output)
        if installed:
            packages[package_name] = version
    kernel_package_installed = False
    for kernel_package in ("linux-image-amd64", "linux-image-cloud-amd64"):
        installed, version, package_output = _query_dpkg_installed(
            dpkg_query, admindir, kernel_package
        )
        query_outputs.append(package_output)
        if installed:
            packages[kernel_package] = version
            kernel_package_installed = True
    owned_ok = {"shim-signed", "grub-efi-amd64-signed"} <= set(packages)
    if owned_ok:
        for expected_package, relpath in (
            ("shim-signed", "usr/lib/shim/shimx64.efi.signed"),
            (
                "grub-efi-amd64-signed",
                "usr/lib/grub/x86_64-efi-signed/grubx64.efi.signed",
            ),
        ):
            package_ok, owner_output = _command_ok(
                [
                    dpkg_query,
                    "--admindir",
                    str(admindir),
                    "-S",
                    f"/{relpath}",
                ]
            )
            query_outputs.append(owner_output)
            if not package_ok or expected_package not in _dpkg_path_owners(
                owner_output, f"/{relpath}"
            ):
                owned_ok = False
    packages_ok = (
        {"shim-signed", "grub-efi-amd64-signed"} <= set(packages)
        and kernel_package_installed
        and owned_ok
    )
    output = "\n".join(query_outputs)
    return (
        {
            "efiDirectory": efi_directory,
            "packageUpdateEfiDirectory": package_update_dir,
            "installEfiFallback": fallback,
            "kernelSignedBy": kernel_signed_by,
            "dpkgSignedPackagesVerified": bool(packages_ok),
        },
        {
            "packages": packages,
            "packageQueryOutputSha256": hashlib.sha256(output.encode()).hexdigest(),
            "bootloaderConfSha256": hashlib.sha256(fallback_text.encode()).hexdigest(),
            "postinstFiles": postinst_evidence,
            "efiDirectories": efi_dirs,
        },
    )


def _measure_bazzite(*, root: Path, stat_tool: str, ostree: str) -> tuple[dict, dict]:
    ok_fs, fs_output = _command_ok([stat_tool, "-f", "-c", "%T", str(root)])
    root_fs = (
        fs_output.strip().splitlines()[-1].strip()
        if ok_fs and fs_output.strip()
        else "unknown"
    )
    deployment_markers = [
        path
        for path in (root / "ostree" / "deploy", root / "sysroot" / "ostree" / "deploy")
        if path.is_dir()
    ]
    ok_ostree, ostree_output = _command_ok([ostree, "admin", "status"])
    current = any(line.lstrip().startswith("*") for line in ostree_output.splitlines())
    return (
        {
            "rootFilesystem": root_fs,
            "ostreeDeploymentVerified": bool(
                deployment_markers and ok_ostree and current
            ),
        },
        {
            "ostreeMarkerPaths": [str(path) for path in deployment_markers],
            "ostreeOutputSha256": hashlib.sha256(ostree_output.encode()).hexdigest(),
        },
    )


def _measure_cachyos(
    *,
    root: Path,
    esp: Path,
    sbctl: str,
    openssl: str,
    db_certificates: list[bytes] | None,
    eac_boot: Path | None,
    sbverify: str,
) -> tuple[dict, dict]:
    sbctl_key = root / "var" / "lib" / "sbctl" / "keys" / "db" / "db.pem"
    if not sbctl_key.is_file():
        sbctl_key = root / "usr" / "share" / "secureboot" / "keys" / "db" / "db.pem"
    key_path = root / "var" / "lib" / "sbctl" / "keys" / "db" / "db.key"
    if not key_path.is_file():
        key_path = root / "usr" / "share" / "secureboot" / "keys" / "db" / "db.key"
    custom_key_sha = ""
    if sbctl_key.is_file() and not sbctl_key.is_symlink():
        result = subprocess.run(
            [openssl, "x509", "-in", str(sbctl_key), "-outform", "DER"],
            capture_output=True,
            check=False,
            timeout=30,
        )
        if result.returncode == 0:
            der = result.stdout
            fingerprint = hashlib.sha256(der).hexdigest()
            current_fingerprints = (
                {hashlib.sha256(cert).hexdigest() for cert in db_certificates}
                if db_certificates is not None
                else set()
            )
            if fingerprint in current_fingerprints:
                custom_key_sha = fingerprint
    owner_guid = ""
    ok_status, status_output = _command_ok([sbctl, "status"])
    for line in status_output.splitlines():
        if "Owner GUID" in line:
            candidate = line.split(":", 1)[-1].strip()
            if re.fullmatch(r"[0-9a-fA-F-]{36}", candidate):
                owner_guid = candidate.lower()
    status_lower = status_output.lower()
    status_verified = bool(
        ok_status
        and owner_guid
        and custom_key_sha
        and "setup mode" in status_lower
        and "disabled" in status_lower
        and "secure boot" in status_lower
        and "enabled" in status_lower
    )
    ok_verify, verify_output = _command_ok([sbctl, "verify"])
    ok_files, files_output = _command_ok([sbctl, "list-files"])
    signed_files_verified = bool(ok_verify and ok_files and files_output.strip())
    hooks = list(root.glob("usr/share/libalpm/hooks/*sbctl*.hook")) + list(
        root.glob("etc/pacman.d/hooks/*sbctl*.hook")
    )
    hook_ok = False
    for hook in hooks:
        if (
            hook.is_file()
            and not hook.is_symlink()
            and "sbctl" in hook.read_text(encoding="utf-8", errors="replace")
        ):
            hook_ok = True
            break
    private_local = False
    if key_path.is_file() and not key_path.is_symlink():
        info = os.lstat(key_path)
        private_local = (
            stat.S_ISREG(info.st_mode)
            and stat.S_IMODE(info.st_mode) == 0o600
            and info.st_uid == 0
        )
    eac_cert: bytes | None = None
    eac_ca = False
    if db_certificates:
        for certificate, subject in _certificate_subjects(openssl, db_certificates):
            lowered = subject.lower()
            if "cachyos" in lowered and ("eac" in lowered or "secure boot" in lowered):
                eac_ca = True
                if eac_cert is None:
                    eac_cert = certificate
    eac_signed_boot = False
    if eac_ca and eac_cert is not None and eac_boot and eac_boot.is_file():
        module = _chain_module()
        with tempfile.TemporaryDirectory(prefix="gaslux-cachy-eac-") as directory:
            cert_path = Path(directory) / "eac.der"
            cert_path.write_bytes(eac_cert)
            eac_signed_boot = module.sbverify_accepts(
                sbverify, cert_path, eac_boot, openssl=openssl
            )
    return (
        {
            "customDbKeySha256": custom_key_sha,
            "sbctlOwnerGuid": owner_guid,
            "privateKeyLocalOnly": bool(private_local),
            "sbctlStatusVerified": bool(status_verified),
            "sbctlSignedFilesVerified": bool(signed_files_verified),
            "pacmanHookInstalled": bool(hook_ok),
            "eacCaEnrolled": bool(eac_ca),
            "eacSignedBootVerified": bool(eac_signed_boot),
        },
        {
            "sbctlStatusOutputSha256": hashlib.sha256(
                status_output.encode()
            ).hexdigest(),
            "sbctlVerifyOutputSha256": hashlib.sha256(
                verify_output.encode()
            ).hexdigest(),
            "sbctlListFilesOutputSha256": hashlib.sha256(
                files_output.encode()
            ).hexdigest(),
            "publicKeyPath": str(sbctl_key) if custom_key_sha else None,
            "privateKeyPath": str(key_path) if private_local else None,
            "hookPaths": [str(path) for path in hooks],
            "eacBootPath": str(eac_boot) if eac_signed_boot and eac_boot else None,
        },
    )


def _binding_value(
    *,
    value: str | None,
    path: str | None,
    label: str,
    digest: bool = True,
) -> str:
    if value is not None:
        if digest and not _SHA256_RE.fullmatch(value):
            raise ObservationError(f"{label} must be a lowercase SHA-256 digest")
        return value
    if path is not None:
        candidate = Path(path)
        if not candidate.is_file() or candidate.is_symlink():
            raise ObservationError(f"{label} file is missing or unsafe")
        return file_sha256(candidate)
    raise ObservationError(f"{label} is required to bind evidence")


def _validate_binding(binding: dict) -> dict:
    if type(binding) is not dict or set(binding) != set(_BINDING_KEYS):
        raise ObservationError("evidence binding must contain exact binding keys")
    for key in ("candidateSha256", "mediaSha256", "firmwareConfigurationSha256"):
        if type(binding[key]) is not str or not _SHA256_RE.fullmatch(binding[key]):
            raise ObservationError(f"invalid binding {key}")
    if type(binding["transactionId"]) is not str or not _TX_RE.fullmatch(
        binding["transactionId"]
    ):
        raise ObservationError("invalid binding transactionId")
    return binding


def _public_key(certificate: bytes | None) -> str | None:
    return hashlib.sha256(certificate).hexdigest() if certificate is not None else None


def finalize_observation(
    *,
    measured: dict,
    binding: dict,
    firmware: dict,
    trust: dict,
    chain: dict,
    measurement_evidence: dict,
    baseline: dict | None = None,
) -> dict:
    """Build the measured observation; it is not self-authenticating.

    The host runtime receipt is not part of this untrusted guest observation.
    The trusted host boundary supplies it separately during verification.
    """
    binding = _validate_binding(binding)
    details = measured["details"]
    evidence = {
        "schema": EVIDENCE_SCHEMA,
        "collector": COLLECTOR_ID,
        "collectionTrust": COLLECTION_TRUST,
        "binding": binding,
        "firmware": firmware,
        "trust": trust,
        "chain": chain,
        "measurements": measurement_evidence,
        "detailsSha256": canonical_sha256(details),
        "measured": {
            "firmwareMode": measured["firmwareMode"],
            "secureBootEnabled": measured["secureBootEnabled"],
            "setupMode": measured["setupMode"],
            "microsoftAuthorities": measured["microsoftAuthorities"],
            "mokEnrolledSha256": measured["mokEnrolledSha256"],
            "dbRevoked": measured["dbRevoked"],
            "artifactsVerified": measured["artifactsVerified"],
            "trustPreserved": measured["trustPreserved"],
            "detailsSha256": canonical_sha256(details),
        },
    }
    if baseline is not None:
        evidence["baseline"] = baseline
    observation = {
        "firmwareMode": measured["firmwareMode"],
        "secureBootEnabled": measured["secureBootEnabled"],
        "setupMode": measured["setupMode"],
        "microsoftAuthorities": measured["microsoftAuthorities"],
        "mokEnrolledSha256": measured["mokEnrolledSha256"],
        "dbRevoked": measured["dbRevoked"],
        "artifactsVerified": measured["artifactsVerified"],
        "trustPreserved": measured["trustPreserved"],
        "details": details,
        "evidence": evidence,
    }
    return observation


def collect_observation(
    *,
    distribution_id: str,
    binding: dict,
    efivarfs: Path = Path("/sys/firmware/efi/efivars"),
    root: Path = Path("/"),
    esp: Path | None = None,
    shim: Path | None = None,
    grub: Path | None = None,
    mok_manager: Path | None = None,
    kernel: Path | None = None,
    kernel_eac: Path | None = None,
    vendor_certs: list[Path] | None = None,
    eac_boot: Path | None = None,
    baseline: dict | None = None,
    openssl: str = "openssl",
    sbverify: str = "sbverify",
    mokutil: str = "mokutil",
    rpm: str = "rpm",
    dpkg_query: str = "dpkg-query",
    efibootmgr: str = "efibootmgr",
    stat_tool: str = "stat",
    ostree: str = "ostree",
    sbctl: str = "sbctl",
) -> dict:
    """Measure Secure Boot state and artifacts, then seal a bound observation."""
    if distribution_id not in {
        "mint",
        "zorin",
        "nobara",
        "q4os",
        "bazzite",
        "cachyos",
        "popos",
    }:
        raise ObservationError("unknown distribution for Secure Boot observation")
    binding = _validate_binding(binding)
    efivarfs = Path(efivarfs)
    root = Path(root)
    esp = Path(esp) if esp is not None else root / "boot" / "efi"
    vendor_certs = list(vendor_certs or [])
    module = _chain_module()
    mode = _firmware_mode(efivarfs)
    firmware: dict[str, object] = {
        "mode": mode,
        "secureBootRawSha256": None,
        "setupModeRawSha256": None,
        "dbSha256": None,
        "dbxSha256": None,
        "pkSha256": None,
        "kekSha256": None,
        "mokListSha256": None,
        "mokListxSha256": None,
        "espBootx64Sha256": None,
    }
    current_variables = {
        "variables": {},
        "certificateSha256": {},
        "mok": {},
        "espBootx64Sha256": None,
        "firmwareMode": mode,
    }
    secure_boot_enabled = None
    setup_mode = None
    authorities = None
    mok_enrolled = None
    mok_revoked = False
    db_certificates: list[bytes] | None = None
    mok_certificates: list[bytes] | None = None
    db_revoked = None
    trust_preserved = None

    if mode == "uefi":
        raw_sb = _read_variable(module, efivarfs, "SecureBoot")
        raw_setup = _read_variable(module, efivarfs, "SetupMode")
        secure_boot_enabled = _parse_bool_variable(raw_sb)
        setup_mode = _parse_bool_variable(raw_setup)
        firmware["secureBootRawSha256"] = _variable_sha(raw_sb)
        firmware["setupModeRawSha256"] = _variable_sha(raw_setup)
        db_raw = _read_variable(module, efivarfs, "db")
        dbx_raw = _read_variable(module, efivarfs, "dbx")
        pk_raw = _read_variable(module, efivarfs, "PK")
        kek_raw = _read_variable(module, efivarfs, "KEK")
        firmware["dbSha256"] = _variable_sha(db_raw)
        firmware["dbxSha256"] = _variable_sha(dbx_raw)
        firmware["pkSha256"] = _variable_sha(pk_raw)
        firmware["kekSha256"] = _variable_sha(kek_raw)
        current_variables["variables"] = {
            "PK": _variable_sha(pk_raw),
            "KEK": _variable_sha(kek_raw),
            "db": _variable_sha(db_raw),
            "dbx": _variable_sha(dbx_raw),
        }
        try:
            db_parsed = _parse_signature_db(module, db_raw)
            dbx_parsed = _parse_signature_db(module, dbx_raw)
        except Exception as exc:
            raise ObservationError(
                f"firmware signature database is malformed: {exc}"
            ) from exc
        if db_parsed is not None:
            db_certificates = db_parsed[0]
            for name in ("PK", "KEK"):
                raw = pk_raw if name == "PK" else kek_raw
                parsed = _parse_signature_db(module, raw)
                current_variables["certificateSha256"][name] = (
                    sorted({hashlib.sha256(cert).hexdigest() for cert in parsed[0]})
                    if parsed is not None
                    else []
                )
            current_variables["certificateSha256"]["db"] = sorted(
                {hashlib.sha256(cert).hexdigest() for cert in db_parsed[0]}
            )
            current_variables["certificateSha256"]["dbx"] = (
                sorted({hashlib.sha256(cert).hexdigest() for cert in dbx_parsed[0]})
                if dbx_parsed is not None
                else []
            )
        authorities = _microsoft_authorities(module, openssl, db_certificates)
        mok = _read_mok(module, openssl, efivarfs)
        mok_enrolled = mok["enrolledSha256"]
        mok_revoked = bool(mok["revoked"])
        firmware["mokListSha256"] = mok["listSha256"]
        current_variables["mok"] = mok
        raw_mokx = _read_variable(module, efivarfs, "MokListXRT")
        current_variables["mok"]["listxSha256"] = _variable_sha(raw_mokx)
        firmware["mokListxSha256"] = _variable_sha(raw_mokx)
        fallback = esp / "EFI" / "BOOT" / "BOOTX64.EFI"
        current_variables["espBootx64Sha256"] = (
            file_sha256(fallback) if fallback.is_file() else None
        )
        firmware["espBootx64Sha256"] = current_variables["espBootx64Sha256"]
        db_revoked = bool(mok_revoked)
        if baseline is not None:
            comparison = compare_trust_baseline(
                module, openssl, baseline, current_variables
            )
            trust_preserved = comparison["preserved"]
        else:
            comparison = {"baselineCaptured": False, "preserved": None}

    measurement_evidence: dict[str, object] = {}
    details: dict = {}
    kernels: list[Path] = []
    if kernel is not None:
        kernels.append(kernel)

    chain_dir = tempfile.mkdtemp(prefix="gaslux-sb-chain-")
    try:
        chain = _verify_boot_artifacts(
            distribution_id=distribution_id,
            efivarfs=efivarfs,
            shim=shim,
            grub=grub,
            mok_manager=mok_manager,
            kernels=kernels if kernel is not None and mode == "uefi" else [],
            vendor_certs=vendor_certs,
            mok_certificates=mok_certificates,
            authorities=authorities,
            sbverify=sbverify,
            mokutil=mokutil,
            openssl=openssl,
            workdir=Path(chain_dir),
        )
    finally:
        import shutil

        shutil.rmtree(chain_dir, ignore_errors=True)
    if chain.get("revoked") is True:
        db_revoked = True
    elif chain.get("revoked") is False and db_revoked is False:
        db_revoked = False
    artifacts_verified = bool(chain.get("verified")) and secure_boot_enabled is True

    if distribution_id == "nobara" and mode == "uefi":
        details, measurement_evidence = _measure_nobara(
            root=root,
            esp=esp,
            rpm=rpm,
            efibootmgr=efibootmgr,
            kernel=kernel,
            kernel_eac=kernel_eac,
        )
        if kernel_eac is not None and kernel_eac not in kernels:
            kernels.append(kernel_eac)
    elif distribution_id == "q4os" and mode == "uefi":
        details, measurement_evidence = _measure_q4os(
            root=root,
            esp=esp,
            dpkg_query=dpkg_query,
            kernel=kernel,
            vendor_certs=vendor_certs,
            sbverify=sbverify,
            mokutil=mokutil,
            openssl=openssl,
        )
        if baseline is not None:
            esp_unchanged = compare_trust_baseline(
                module, openssl, baseline, current_variables
            )["espFallbackUnchanged"]
            details["espFallbackReplaced"] = esp_unchanged is False
        else:
            details["espFallbackReplaced"] = True
    elif distribution_id == "bazzite" and mode == "uefi":
        details, measurement_evidence = _measure_bazzite(
            root=root, stat_tool=stat_tool, ostree=ostree
        )
        if baseline is not None:
            esp_unchanged = compare_trust_baseline(
                module, openssl, baseline, current_variables
            )["espFallbackUnchanged"]
            details["fallbackEntryUnchanged"] = esp_unchanged is True
        else:
            details["fallbackEntryUnchanged"] = False
    elif distribution_id == "cachyos" and mode == "uefi":
        details, measurement_evidence = _measure_cachyos(
            root=root,
            esp=esp,
            sbctl=sbctl,
            openssl=openssl,
            db_certificates=db_certificates,
            eac_boot=eac_boot,
            sbverify=sbverify,
        )
    if distribution_id in {"mint", "zorin"} and mode == "uefi":
        # The existing chain verifier proves the signed shim/GRUB/MokManager chain.
        pass
    if baseline is not None:
        comparison = compare_trust_baseline(
            module, openssl, baseline, current_variables
        )
        trust_preserved = comparison["preserved"]

    trust = {
        "baselineCaptured": baseline is not None,
        "baselineSha256": baseline.get("baselineSha256")
        if baseline is not None
        else None,
        "preserved": trust_preserved,
        "comparison": comparison if baseline is not None else None,
        "microsoftAuthorities": authorities,
        "enrolledMokSha256": mok_enrolled,
        "mokRevokedSha256": (current_variables.get("mok") or {}).get(
            "revokedSha256", []
        ),
    }
    measured = {
        "firmwareMode": mode,
        "secureBootEnabled": secure_boot_enabled,
        "setupMode": setup_mode,
        "microsoftAuthorities": authorities,
        "mokEnrolledSha256": mok_enrolled,
        "dbRevoked": db_revoked,
        "artifactsVerified": artifacts_verified if mode == "uefi" else None,
        "trustPreserved": trust_preserved,
        "details": details,
    }
    return finalize_observation(
        measured=measured,
        binding=binding,
        firmware=firmware,
        trust=trust,
        chain=chain,
        measurement_evidence=measurement_evidence,
        baseline=baseline,
    )


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    capture = subparsers.add_parser("capture-baseline")
    capture.add_argument("--efivarfs", default="/sys/firmware/efi/efivars")
    capture.add_argument("--esp", default=None)
    capture.add_argument("--openssl", default="openssl")
    capture.add_argument("--output", required=True)

    observe = subparsers.add_parser("observe")
    observe.add_argument("--distribution", required=True)
    observe.add_argument("--efivarfs", default="/sys/firmware/efi/efivars")
    observe.add_argument("--root", default="/")
    observe.add_argument("--esp", default=None)
    observe.add_argument("--shim", default=None)
    observe.add_argument("--grub", default=None)
    observe.add_argument("--mok-manager", default=None)
    observe.add_argument("--kernel", default=None)
    observe.add_argument("--kernel-eac", default=None)
    observe.add_argument("--vendor-cert", action="append", default=[])
    observe.add_argument("--eac-boot", default=None)
    observe.add_argument("--baseline", default=None)
    observe.add_argument("--candidate-sha256", default=None)
    observe.add_argument("--media-sha256", default=None)
    observe.add_argument("--media-path", default=None)
    observe.add_argument("--firmware-config-sha256", default=None)
    observe.add_argument("--firmware-config", default=None)
    observe.add_argument("--transaction-id", required=True)
    observe.add_argument("--openssl", default="openssl")
    observe.add_argument("--sbverify", default="sbverify")
    observe.add_argument("--mokutil", default="mokutil")
    observe.add_argument("--rpm", default="rpm")
    observe.add_argument("--dpkg-query", default="dpkg-query")
    observe.add_argument("--efibootmgr", default="efibootmgr")
    observe.add_argument("--stat", dest="stat_tool", default="stat")
    observe.add_argument("--ostree", default="ostree")
    observe.add_argument("--sbctl", default="sbctl")
    observe.add_argument("--output", required=True)
    return parser.parse_args()


def _write_output(path: str, payload: dict) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    temporary = target.with_name(f".{target.name}.{os.getpid()}.tmp")
    with temporary.open("x", encoding="utf-8", newline="\n") as stream:
        json.dump(payload, stream, ensure_ascii=True, sort_keys=True, indent=2)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, target)


def main() -> int:
    args = parse_args()
    try:
        if args.command == "capture-baseline":
            baseline = capture_trust_baseline(
                efivarfs=Path(args.efivarfs),
                esp=Path(args.esp) if args.esp else None,
                openssl=args.openssl,
            )
            _write_output(args.output, baseline)
            return 0
        binding = {
            "candidateSha256": _binding_value(
                value=args.candidate_sha256,
                path=None,
                label="candidateSha256",
            ),
            "mediaSha256": _binding_value(
                value=args.media_sha256,
                path=args.media_path,
                label="mediaSha256",
            ),
            "firmwareConfigurationSha256": _binding_value(
                value=args.firmware_config_sha256,
                path=args.firmware_config,
                label="firmwareConfigurationSha256",
            ),
            "transactionId": args.transaction_id,
        }
        baseline = None
        if args.baseline:
            baseline_path = Path(args.baseline)
            if not baseline_path.is_file() or baseline_path.is_symlink():
                raise ObservationError("baseline file is missing or unsafe")
            baseline = json.loads(baseline_path.read_text(encoding="utf-8"))
        observation = collect_observation(
            distribution_id=args.distribution,
            binding=binding,
            efivarfs=Path(args.efivarfs),
            root=Path(args.root),
            esp=Path(args.esp) if args.esp else None,
            shim=Path(args.shim) if args.shim else None,
            grub=Path(args.grub) if args.grub else None,
            mok_manager=Path(args.mok_manager) if args.mok_manager else None,
            kernel=Path(args.kernel) if args.kernel else None,
            kernel_eac=Path(args.kernel_eac) if args.kernel_eac else None,
            vendor_certs=[Path(item) for item in args.vendor_cert],
            eac_boot=Path(args.eac_boot) if args.eac_boot else None,
            baseline=baseline,
            openssl=args.openssl,
            sbverify=args.sbverify,
            mokutil=args.mokutil,
            rpm=args.rpm,
            dpkg_query=args.dpkg_query,
            efibootmgr=args.efibootmgr,
            stat_tool=args.stat_tool,
            ostree=args.ostree,
            sbctl=args.sbctl,
        )
        _write_output(args.output, observation)
    except (ObservationError, OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"GASLUX secure boot observation failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
