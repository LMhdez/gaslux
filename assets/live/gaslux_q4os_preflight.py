"""Q4OS native-live diagnostics and #558 source-provenance classifier.

Never invoke Calamares, download media, execute installers, or import Windows
filesystem-contained WinSetup assumptions.
"""

from __future__ import annotations

import re
from pathlib import Path
from types import MappingProxyType
from urllib.parse import urlsplit

from gaslux_lab_media_probe import ProbeRefusal, diagnostic, read_os_release_evidence

BOOTLOADERS = {"bios/mbr": "grub", "uefi/gpt": "grub"}
_Q4OS_VERSION = re.compile(r"6\.[0-9]+(?:-deb[0-9]+u[0-9]+)?\Z")
_SHA256_HEX = re.compile(r"[0-9a-f]{64}\Z")
_MD5_HEX = re.compile(r"[0-9a-f]{32}\Z")
_PGP_FPR = re.compile(r"[0-9A-F]{40}\Z")
_WINSETUP_MARKER = re.compile(r"winsetup|\.exe\Z", re.IGNORECASE)

ALLOWED_OFFICIAL_ISO_HOSTS = frozenset(
    {"downloads.sourceforge.net", "mirror.velden.media"}
)

PROVENANCE_CLASSES = frozenset(
    {
        "CRYPTOGRAPHIC_GPG_SIGNED",
        "HTTPS_SHA256_CHECKSUM_ONLY",
        "LEGACY_MD5_ONLY",
        "REJECTED_WINSETUP_MEDIA",
        "UNVERIFIED_MEDIA",
    }
)

# Pinned native live ISO metadata verified against upstream listings as of 2026-12-25.
# None of these releases currently ships a detached GPG ISO signature; APT repository
# keys do NOT authenticate ISO releases.
PINNED_NATIVE_RELEASES = MappingProxyType(
    {
        "6.10-r2": MappingProxyType(
            {
                "release": "6.10-r2",
                "fileName": "q4os-6.10-x64.r2.iso",
                "url": "https://downloads.sourceforge.net/project/q4os/stable/q4os-6.10-x64.r2.iso",
                "sha256": "1df141eaa342bbfd0092791a60f1ae9cf5230e8ebb472f87fcb463203e3eb95d",
                "sizeBytes": 1_851_392_000,
                "md5": "37504e9def0bba954027870c1eea41dd",
                "sourceKind": "native-live-calamares",
                "checksumKind": "HTTPS_SHA256_CHECKSUM_ONLY",
                "detachedGpgSignatureAvailable": False,
                "upstreamAvailability": "REMOVED_FROM_STABLE_404_AS_OF_2026_12_25",
            }
        ),
        "6.11-r1": MappingProxyType(
            {
                "release": "6.11-r1",
                "fileName": "q4os-6.11-x64.r1.iso",
                "url": "https://downloads.sourceforge.net/project/q4os/stable/q4os-6.11-x64.r1.iso",
                "sha256": "e29032193ac73f97184e520935ce6af24dbb2cd3bbf813fe25d4c33b89775463",
                "sizeBytes": 1_855_488_000,
                "md5": "1f49477e6516181e117e95fdc574561e",
                "sourceKind": "native-live-calamares",
                "checksumKind": "HTTPS_SHA256_CHECKSUM_ONLY",
                "detachedGpgSignatureAvailable": False,
                "upstreamAvailability": "PRESENT_ON_STABLE_2026_12_25",
            }
        ),
        "6.11-r2": MappingProxyType(
            {
                "release": "6.11-r2",
                "fileName": "q4os-6.11-x64.r2.iso",
                "url": "https://downloads.sourceforge.net/project/q4os/stable/q4os-6.11-x64.r2.iso",
                "sha256": "b2bfb7dcc51be15526a1b0d62ac1e448ffd78fcad93e954d9a758115f2c5fef0",
                "sizeBytes": 1_847_296_000,
                "md5": "8033d7deead8b82a3d64094b82f2cade",
                "sourceKind": "native-live-calamares",
                "checksumKind": "HTTPS_SHA256_CHECKSUM_ONLY",
                "detachedGpgSignatureAvailable": False,
                "upstreamAvailability": "PRESENT_ON_STABLE_2026_12_25",
            }
        ),
    }
)

_PINNED_BY_FILENAME = {
    meta["fileName"]: meta for meta in PINNED_NATIVE_RELEASES.values()
}


def _is_winsetup_artifact(*values: object) -> bool:
    return any(
        type(value) is str and _WINSETUP_MARKER.search(value) for value in values
    )


def _is_allowed_https_url(url: str) -> tuple[bool, str | None]:
    if type(url) is not str or not url:
        return False, "SOURCE_URL_MISSING"
    parsed = urlsplit(url)
    if parsed.scheme != "https":
        return False, "SOURCE_URL_NOT_HTTPS"
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        return False, "SOURCE_URL_UNSAFE_COMPONENTS"
    try:
        port = parsed.port
    except ValueError:
        return False, "SOURCE_URL_UNSAFE_COMPONENTS"
    if port is not None and port != 443:
        return False, "SOURCE_URL_NON_DEFAULT_PORT"
    if parsed.hostname not in ALLOWED_OFFICIAL_ISO_HOSTS:
        return False, "SOURCE_HOST_NOT_ALLOWLISTED"
    if ".." in parsed.path.split("/") or not parsed.path.endswith(".iso"):
        return False, "SOURCE_PATH_NOT_NATIVE_ISO"
    return True, None


def classify_q4os_source_provenance(
    *,
    source_kind: str,
    file_name: str,
    source_url: str | None = None,
    sha256: str | None = None,
    size_bytes: int | None = None,
    md5: str | None = None,
    detached_signature_verified: bool = False,
    signature_scope: str | None = None,
    publisher_key_fingerprint: str | None = None,
    trusted_keyring_fingerprints: tuple[str, ...] = (),
) -> dict:
    """Fail-closed provenance classifier for Q4OS media (#558).

    Distinguishes cryptographically GPG-signed official media, HTTPS-only
    SHA-256 published checksums, legacy MD5-only checksums, rejected WinSetup
    artifacts, and unverified media. Never fabricates signing trust or grants
    installation or release authority.
    """

    def _result(
        classification: str,
        reason: str,
        *,
        matched_release: str | None = None,
        cryptographically_signed: bool = False,
        publisher_signature_verified: bool = False,
    ) -> dict:
        return {
            "backend": "q4os-native",
            "classification": classification,
            "reasonCode": reason,
            "matchedPinnedRelease": matched_release,
            "cryptographicallySigned": cryptographically_signed,
            "publisherSignatureVerified": publisher_signature_verified,
            "sourceAuthenticityGateSatisfied": False,
            "acceptedForLab": classification
            in {"CRYPTOGRAPHIC_GPG_SIGNED", "HTTPS_SHA256_CHECKSUM_ONLY"},
            "installationAuthorized": False,
            "releaseEligible": False,
        }

    if source_kind != "native-live-calamares" or _is_winsetup_artifact(
        source_kind, file_name, source_url
    ):
        return _result(
            "REJECTED_WINSETUP_MEDIA", "WINSETUP_NOT_NATIVE_PARTITIONED_INSTALL"
        )

    if (
        type(file_name) is not str
        or "/" in file_name
        or "\\" in file_name
        or not file_name
    ):
        return _result("UNVERIFIED_MEDIA", "INVALID_FILENAME")

    if signature_scope is not None and signature_scope != "iso-release":
        reason = (
            "APT_REPO_KEY_NOT_ISO_SIGNATURE"
            if signature_scope == "apt-repository"
            else "INVALID_SIGNATURE_SCOPE"
        )
        return _result("UNVERIFIED_MEDIA", reason)

    if source_url is not None:
        ok, url_reason = _is_allowed_https_url(source_url)
        if not ok:
            return _result("UNVERIFIED_MEDIA", url_reason or "SOURCE_URL_INVALID")
        if urlsplit(source_url).path.rsplit("/", 1)[-1] != file_name:
            return _result("UNVERIFIED_MEDIA", "SOURCE_URL_FILENAME_MISMATCH")

    pinned = _PINNED_BY_FILENAME.get(file_name)

    if sha256 is None:
        if type(md5) is str and _MD5_HEX.fullmatch(md5):
            return _result(
                "LEGACY_MD5_ONLY",
                "MD5_ONLY_INSUFFICIENT_FOR_PROVENANCE",
                matched_release=pinned["release"] if pinned else None,
            )
        return _result("UNVERIFIED_MEDIA", "MISSING_SHA256")

    if type(sha256) is not str or _SHA256_HEX.fullmatch(sha256) is None:
        return _result("UNVERIFIED_MEDIA", "INVALID_SHA256_FORMAT")

    if pinned is None:
        return _result("UNVERIFIED_MEDIA", "RELEASE_NOT_PINNED")

    if source_url is not None and source_url != pinned["url"]:
        parsed = urlsplit(source_url)
        if (
            parsed.hostname != "mirror.velden.media"
            or parsed.path != f"/isos/q4os/stable/{file_name}"
        ):
            return _result("UNVERIFIED_MEDIA", "SOURCE_URL_NOT_PINNED_FOR_RELEASE")

    if sha256 != pinned["sha256"]:
        return _result(
            "UNVERIFIED_MEDIA", "SHA256_MISMATCH", matched_release=pinned["release"]
        )

    if type(size_bytes) is not int or size_bytes != pinned["sizeBytes"]:
        return _result(
            "UNVERIFIED_MEDIA", "SIZE_MISMATCH", matched_release=pinned["release"]
        )

    # Cryptographic GPG verification path: requires explicit caller-verified
    # detached signature over the ISO release and an explicitly trusted key.
    # Never inferred from HTTPS checksums or APT repository keys.
    if (
        type(detached_signature_verified) is bool
        and detached_signature_verified is True
        and signature_scope == "iso-release"
        and type(publisher_key_fingerprint) is str
        and _PGP_FPR.fullmatch(publisher_key_fingerprint) is not None
        and isinstance(trusted_keyring_fingerprints, tuple)
        and publisher_key_fingerprint in trusted_keyring_fingerprints
    ):
        return _result(
            "CRYPTOGRAPHIC_GPG_SIGNED",
            "VERIFIED_DETACHED_ISO_SIGNATURE",
            matched_release=pinned["release"],
            cryptographically_signed=True,
            publisher_signature_verified=True,
        )

    if type(detached_signature_verified) is not bool:
        return _result("UNVERIFIED_MEDIA", "INVALID_SIGNATURE_FLAG")

    if detached_signature_verified is True:
        return _result(
            "UNVERIFIED_MEDIA",
            "SIGNATURE_WITHOUT_TRUSTED_ISO_RELEASE_KEY",
            matched_release=pinned["release"],
        )

    return _result(
        "HTTPS_SHA256_CHECKSUM_ONLY",
        "UPSTREAM_HTTPS_SHA256_NO_DETACHED_GPG",
        matched_release=pinned["release"],
    )


def probe_q4os(
    *,
    iso_path: str,
    iso_size: int,
    iso_sha256: str,
    os_release_path: str,
    q4os_version_path: str,
    firmware: str,
    partition_style: str,
    secure_boot_enabled: bool,
    bootloader: str,
    source_kind: str,
    calamares_partitions=None,
    secure_boot_observation=None,
    secure_boot_binding=None,
    secure_boot_host_report=None,
) -> dict:
    """Inspect native candidate media with Q4OS-specific extra marker checks.

    Q4OS 6.x reports ID=debian, not ID=q4os, so require separate version
    evidence; no trust binding between that evidence and the ISO exists here.
    """
    if source_kind != "native-live-calamares" or _is_winsetup_artifact(iso_path):
        raise ProbeRefusal(
            "Windows-folder WinSetup is not a native Q4OS ISO installation"
        )
    if type(q4os_version_path) is not str or not Path(q4os_version_path).is_absolute():
        raise ProbeRefusal("Q4OS version evidence path must be absolute")
    version_file = Path(q4os_version_path)
    if (
        version_file.is_symlink()
        or not version_file.is_file()
        or version_file.stat().st_size > 128
    ):
        raise ProbeRefusal("Invalid Q4OS version evidence file")
    try:
        q4os_version = version_file.read_text(encoding="utf-8").strip()
    except (OSError, UnicodeError) as exc:
        raise ProbeRefusal("Unreadable Q4OS version evidence") from exc
    if _Q4OS_VERSION.fullmatch(q4os_version) is None:
        raise ProbeRefusal("Unexpected Q4OS native release identity")
    identity = read_os_release_evidence(os_release_path)
    if identity["ID"] != "debian" or identity.get("VERSION_ID") != "13":
        raise ProbeRefusal("Unexpected Q4OS Debian 13 live base")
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
                "Secure Boot enabled requires a verified Q4OS observation"
            )
        try:
            assessment = assess_secure_boot(
                "q4os",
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
        expected_os_id="debian",
        firmware=firmware,
        partition_style=partition_style,
        secure_boot_enabled=secure_boot_enabled,
        bootloader=bootloader,
        backend="q4os-native",
        allowed_modes=BOOTLOADERS,
        require_secure_boot_disabled=not (
            secure_boot_enabled and assessment is not None
        ),
    )
    if assessment is not None:
        result["secureBootAssessment"] = assessment
    result["q4osVersionEvidence"] = q4os_version
    result["calamaresPayloadVerified"] = False
    result["q4osIdentityBoundToIso"] = False
    # Local descriptor classification only: source_url is intentionally None
    # because probe_q4os inspects local files without attesting download origin.
    result["provenanceClassification"] = classify_q4os_source_provenance(
        source_kind=source_kind,
        file_name=Path(iso_path).name,
        sha256=iso_sha256,
        size_bytes=iso_size,
    )
    if calamares_partitions is not None:
        from gaslux_q4os_calamares_adapter import root_uuid

        result["calamaresRootUuid"] = root_uuid(calamares_partitions)
    return result


def assess_q4os_lifecycle(evidence: dict) -> dict:
    from gaslux_distribution_capabilities import assess_distribution_lifecycle

    return assess_distribution_lifecycle("q4os", evidence)
