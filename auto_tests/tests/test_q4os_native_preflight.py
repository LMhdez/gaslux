"""Q4OS native media vs Windows-folder setup: synthetic tests only."""

import hashlib
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "assets/live"))
from gaslux_lab_media_probe import ProbeRefusal  # noqa: E402
from gaslux_q4os_preflight import probe_q4os  # noqa: E402


@pytest.fixture
def media(tmp_path):
    data = bytearray(40 * 2048)
    data[32768:32775] = b"\x01CD001\x01"
    data[34816:34823] = b"\xffCD001\x01"
    iso = tmp_path / "q4os.iso"
    iso.write_bytes(data)
    os_release = tmp_path / "os-release"
    os_release.write_text(
        'ID=debian\nVERSION_ID="13"\nPRETTY_NAME="Debian GNU/Linux 13 (trixie)"\n',
        encoding="utf-8",
    )
    version = tmp_path / "q4os_version"
    version.write_text("6.10-deb13u1\n", encoding="utf-8")
    return {
        "iso_path": str(iso),
        "iso_size": iso.stat().st_size,
        "iso_sha256": hashlib.sha256(data).hexdigest(),
        "os_release_path": str(os_release),
        "q4os_version_path": str(version),
        "firmware": "uefi",
        "partition_style": "gpt",
        "secure_boot_enabled": False,
        "bootloader": "grub",
        "source_kind": "native-live-calamares",
    }


@pytest.mark.parametrize(
    ("firmware", "table"),
    [("uefi", "gpt"), ("bios", "mbr")],
)
def test_native_candidate_only_diagnostic(media, firmware, table):
    media.update(firmware=firmware, partition_style=table)
    result = probe_q4os(**media)
    assert result["osReleaseId"] == "debian"
    assert result["q4osIdentityBoundToIso"] is False
    assert result["calamaresPayloadVerified"] is False
    assert result["installationAuthorized"] is False


@pytest.mark.parametrize(
    "change",
    [
        {"source_kind": "windows-winsetup-folder"},
        {"firmware": "uefi", "partition_style": "mbr"},
        {"firmware": "bios", "partition_style": "gpt"},
        {"bootloader": "systemd-boot"},
        {"secure_boot_enabled": True},
        {"iso_sha256": "0" * 64},
    ],
)
def test_q4os_wrong_source_layout_or_media_rejected(media, change):
    media.update(change)
    with pytest.raises(ProbeRefusal):
        probe_q4os(**media)


@pytest.mark.parametrize(
    ("os_release", "version"),
    [
        ("ID=q4os\nVERSION_ID=6\n", "6.10-deb13u1"),
        ("ID=debian\nVERSION_ID=12\n", "6.10-deb13u1"),
        ("ID=debian\nVERSION_ID=13\n", "7.0-deb13u1"),
        ("ID=debian\nVERSION_ID=13\n", "../6.10"),
    ],
)
def test_q4os_identity_requires_separate_native_version_marker(media, os_release, version):
    Path(media["os_release_path"]).write_text(os_release, encoding="utf-8")
    Path(media["q4os_version_path"]).write_text(version, encoding="utf-8")
    with pytest.raises(ProbeRefusal):
        probe_q4os(**media)


def test_missing_native_version_marker_refused(media):
    Path(media["q4os_version_path"]).unlink()
    with pytest.raises(ProbeRefusal, match="version evidence"):
        probe_q4os(**media)


def test_supervisor_q4os_lifecycle_truth_table():
    from gaslux_q4os_preflight import assess_q4os_lifecycle

    fn = assess_q4os_lifecycle
    gates = (
        "source-authenticity",
        "windows-preflight",
        "install",
        "linux-first-boot",
        "windows-return",
        "linux-update-reboot",
        "uninstall-windows-integrity",
        "fault-injection-rollback",
    )
    for mask in range(1 << len(gates)):
        evidence = {gate: bool(mask & (1 << i)) for i, gate in enumerate(gates)}
        before = dict(evidence)
        result = fn(evidence)
        assert evidence == before
        assert result == {
            "backend": "q4os",
            "missingGates": sorted(gate for gate in gates if not evidence[gate]),
            "installationAuthorized": False,
            "releaseEligible": False,
        }
        assert result["installationAuthorized"] is False
        assert result["releaseEligible"] is False
    for value in (None, 0, 1, "true", [], {}):
        result = fn(dict.fromkeys(gates, value))
        assert result["missingGates"] == sorted(gates)
        assert result["installationAuthorized"] is False
        assert result["releaseEligible"] is False
    assert fn({})["missingGates"] == sorted(gates)


def test_probe_q4os_rejects_winsetup_filename(media, tmp_path):
    bad_iso = tmp_path / "q4os-winsetup-6.11-r2.zip"
    bad_iso.write_bytes(Path(media["iso_path"]).read_bytes())
    media["iso_path"] = str(bad_iso)
    with pytest.raises(ProbeRefusal, match="WinSetup"):
        probe_q4os(**media)


def test_probe_q4os_synthetic_media_reports_unverified_provenance(media):
    result = probe_q4os(**media)
    prov = result["provenanceClassification"]
    assert prov["classification"] == "UNVERIFIED_MEDIA"
    assert prov["acceptedForLab"] is False
    assert prov["cryptographicallySigned"] is False
    assert prov["sourceAuthenticityGateSatisfied"] is False
    assert prov["installationAuthorized"] is False
    assert prov["releaseEligible"] is False


@pytest.mark.parametrize("release_key", ["6.10-r2", "6.11-r1", "6.11-r2"])
def test_pinned_native_releases_classify_as_https_sha256_only(release_key):
    from gaslux_q4os_preflight import PINNED_NATIVE_RELEASES, classify_q4os_source_provenance

    meta = PINNED_NATIVE_RELEASES[release_key]
    assert meta["detachedGpgSignatureAvailable"] is False
    result = classify_q4os_source_provenance(
        source_kind="native-live-calamares",
        file_name=meta["fileName"],
        source_url=meta["url"],
        sha256=meta["sha256"],
        size_bytes=meta["sizeBytes"],
    )
    assert result["classification"] == "HTTPS_SHA256_CHECKSUM_ONLY"
    assert result["reasonCode"] == "UPSTREAM_HTTPS_SHA256_NO_DETACHED_GPG"
    assert result["matchedPinnedRelease"] == release_key
    assert result["cryptographicallySigned"] is False
    assert result["publisherSignatureVerified"] is False
    assert result["sourceAuthenticityGateSatisfied"] is False
    assert result["acceptedForLab"] is True
    assert result["installationAuthorized"] is False
    assert result["releaseEligible"] is False


def test_official_swiss_mirror_allowed_for_pinned_release():
    from gaslux_q4os_preflight import PINNED_NATIVE_RELEASES, classify_q4os_source_provenance

    meta = PINNED_NATIVE_RELEASES["6.11-r2"]
    result = classify_q4os_source_provenance(
        source_kind="native-live-calamares",
        file_name=meta["fileName"],
        source_url=f"https://mirror.velden.media/isos/q4os/stable/{meta['fileName']}",
        sha256=meta["sha256"],
        size_bytes=meta["sizeBytes"],
    )
    assert result["classification"] == "HTTPS_SHA256_CHECKSUM_ONLY"
    assert result["acceptedForLab"] is True


def test_cryptographic_gpg_signed_requires_trusted_iso_release_key():
    from gaslux_q4os_preflight import PINNED_NATIVE_RELEASES, classify_q4os_source_provenance

    meta = PINNED_NATIVE_RELEASES["6.11-r2"]
    synthetic_fpr = "A" * 40
    # Caller-supplied trusted keyring only; module never hardcodes a fabricated key.
    signed = classify_q4os_source_provenance(
        source_kind="native-live-calamares",
        file_name=meta["fileName"],
        source_url=meta["url"],
        sha256=meta["sha256"],
        size_bytes=meta["sizeBytes"],
        detached_signature_verified=True,
        signature_scope="iso-release",
        publisher_key_fingerprint=synthetic_fpr,
        trusted_keyring_fingerprints=(synthetic_fpr,),
    )
    assert signed["classification"] == "CRYPTOGRAPHIC_GPG_SIGNED"
    assert signed["cryptographicallySigned"] is True
    assert signed["publisherSignatureVerified"] is True
    assert signed["sourceAuthenticityGateSatisfied"] is False
    assert signed["installationAuthorized"] is False
    assert signed["releaseEligible"] is False

    # Same claim with empty keyring fails closed.
    untrusted = classify_q4os_source_provenance(
        source_kind="native-live-calamares",
        file_name=meta["fileName"],
        source_url=meta["url"],
        sha256=meta["sha256"],
        size_bytes=meta["sizeBytes"],
        detached_signature_verified=True,
        signature_scope="iso-release",
        publisher_key_fingerprint=synthetic_fpr,
        trusted_keyring_fingerprints=(),
    )
    assert untrusted["classification"] == "UNVERIFIED_MEDIA"
    assert untrusted["reasonCode"] == "SIGNATURE_WITHOUT_TRUSTED_ISO_RELEASE_KEY"
    assert untrusted["acceptedForLab"] is False


@pytest.mark.parametrize(
    ("kwargs", "expected_class", "expected_reason"),
    [
        (
            {
                "source_kind": "windows-winsetup-folder",
                "file_name": "q4os-6.11-x64.r2.iso",
            },
            "REJECTED_WINSETUP_MEDIA",
            "WINSETUP_NOT_NATIVE_PARTITIONED_INSTALL",
        ),
        (
            {
                "source_kind": "native-live-calamares",
                "file_name": "q4os-winsetup-6.11-r2.zip",
            },
            "REJECTED_WINSETUP_MEDIA",
            "WINSETUP_NOT_NATIVE_PARTITIONED_INSTALL",
        ),
        (
            {
                "source_kind": "native-live-calamares",
                "file_name": "WinSetup.exe",
            },
            "REJECTED_WINSETUP_MEDIA",
            "WINSETUP_NOT_NATIVE_PARTITIONED_INSTALL",
        ),
        (
            {
                "source_kind": "native-live-calamares",
                "file_name": "q4os-6.11-x64.r2.iso",
                "md5": "8033d7deead8b82a3d64094b82f2cade",
            },
            "LEGACY_MD5_ONLY",
            "MD5_ONLY_INSUFFICIENT_FOR_PROVENANCE",
        ),
        (
            {
                "source_kind": "native-live-calamares",
                "file_name": "q4os-6.11-x64.r2.iso",
                "sha256": "b2bfb7dcc51be15526a1b0d62ac1e448ffd78fcad93e954d9a758115f2c5fef0",
                "size_bytes": 1_847_296_000,
                "detached_signature_verified": True,
                "signature_scope": "apt-repository",
                "publisher_key_fingerprint": "B" * 40,
                "trusted_keyring_fingerprints": ("B" * 40,),
            },
            "UNVERIFIED_MEDIA",
            "APT_REPO_KEY_NOT_ISO_SIGNATURE",
        ),
        (
            {
                "source_kind": "native-live-calamares",
                "file_name": "q4os-6.11-x64.r2.iso",
                "source_url": "http://downloads.sourceforge.net/project/q4os/stable/q4os-6.11-x64.r2.iso",
                "sha256": "b2bfb7dcc51be15526a1b0d62ac1e448ffd78fcad93e954d9a758115f2c5fef0",
                "size_bytes": 1_847_296_000,
            },
            "UNVERIFIED_MEDIA",
            "SOURCE_URL_NOT_HTTPS",
        ),
        (
            {
                "source_kind": "native-live-calamares",
                "file_name": "q4os-6.11-x64.r2.iso",
                "source_url": "https://evil.example/q4os-6.11-x64.r2.iso",
                "sha256": "b2bfb7dcc51be15526a1b0d62ac1e448ffd78fcad93e954d9a758115f2c5fef0",
                "size_bytes": 1_847_296_000,
            },
            "UNVERIFIED_MEDIA",
            "SOURCE_HOST_NOT_ALLOWLISTED",
        ),
        (
            {
                "source_kind": "native-live-calamares",
                "file_name": "q4os-6.11-x64.r2.iso",
                "sha256": "0" * 64,
                "size_bytes": 1_847_296_000,
            },
            "UNVERIFIED_MEDIA",
            "SHA256_MISMATCH",
        ),
        (
            {
                "source_kind": "native-live-calamares",
                "file_name": "q4os-6.11-x64.r2.iso",
                "sha256": "b2bfb7dcc51be15526a1b0d62ac1e448ffd78fcad93e954d9a758115f2c5fef0",
                "size_bytes": 1_847_296_001,
            },
            "UNVERIFIED_MEDIA",
            "SIZE_MISMATCH",
        ),
        (
            {
                "source_kind": "native-live-calamares",
                "file_name": "q4os-6.11-x64.r2.iso",
                "sha256": "b2bfb7dcc51be15526a1b0d62ac1e448ffd78fcad93e954d9a758115f2c5fef0",
                "size_bytes": 1_847_296_000,
                "detached_signature_verified": 1,
                "signature_scope": "iso-release",
                "publisher_key_fingerprint": "C" * 40,
                "trusted_keyring_fingerprints": ("C" * 40,),
            },
            "UNVERIFIED_MEDIA",
            "INVALID_SIGNATURE_FLAG",
        ),
        (
            {
                "source_kind": "native-live-calamares",
                "file_name": "../q4os-6.11-x64.r2.iso",
            },
            "UNVERIFIED_MEDIA",
            "INVALID_FILENAME",
        ),
        (
            {
                "source_kind": "native-live-calamares",
                "file_name": "q4os-6.11-x64.r2.iso",
                "source_url": "https://downloads.sourceforge.net/project/q4os/stable/q4os-6.11-x64.r1.iso",
                "sha256": "b2bfb7dcc51be15526a1b0d62ac1e448ffd78fcad93e954d9a758115f2c5fef0",
                "size_bytes": 1_847_296_000,
            },
            "UNVERIFIED_MEDIA",
            "SOURCE_URL_FILENAME_MISMATCH",
        ),
        (
            {
                "source_kind": "native-live-calamares",
                "file_name": "q4os-9.99-x64.r1.iso",
                "sha256": "b" * 64,
                "size_bytes": 1_800_000_000,
            },
            "UNVERIFIED_MEDIA",
            "RELEASE_NOT_PINNED",
        ),
        (
            {
                "source_kind": "native-live-calamares",
                "file_name": "q4os-6.11-x64.r2.iso",
                "source_url": (
                    "https://downloads.sourceforge.net:8443/project/q4os/stable/"
                    "q4os-6.11-x64.r2.iso"
                ),
                "sha256": "b2bfb7dcc51be15526a1b0d62ac1e448ffd78fcad93e954d9a758115f2c5fef0",
                "size_bytes": 1_847_296_000,
            },
            "UNVERIFIED_MEDIA",
            "SOURCE_URL_NON_DEFAULT_PORT",
        ),
        (
            {
                "source_kind": "native-live-calamares",
                "file_name": "q4os-6.11-x64.r2.iso",
                "source_url": (
                    "https://mirror.velden.media/isos/q4os/stable/evil/q4os-6.11-x64.r2.iso"
                ),
                "sha256": "b2bfb7dcc51be15526a1b0d62ac1e448ffd78fcad93e954d9a758115f2c5fef0",
                "size_bytes": 1_847_296_000,
            },
            "UNVERIFIED_MEDIA",
            "SOURCE_URL_NOT_PINNED_FOR_RELEASE",
        ),
        (
            {
                "source_kind": "native-live-calamares",
                "file_name": "q4os-6.11-x64.r2.iso",
                "sha256": "b2bfb7dcc51be15526a1b0d62ac1e448ffd78fcad93e954d9a758115f2c5fef0",
                "size_bytes": 1_847_296_000,
                "detached_signature_verified": True,
                "signature_scope": "unrecognized-scope",
                "publisher_key_fingerprint": "D" * 40,
                "trusted_keyring_fingerprints": ("D" * 40,),
            },
            "UNVERIFIED_MEDIA",
            "INVALID_SIGNATURE_SCOPE",
        ),
    ],
)
def test_provenance_classifier_fail_closed_rejections(kwargs, expected_class, expected_reason):
    from gaslux_q4os_preflight import classify_q4os_source_provenance

    result = classify_q4os_source_provenance(**kwargs)
    assert result["classification"] == expected_class
    assert result["reasonCode"] == expected_reason
    assert result["acceptedForLab"] is False
    assert result["cryptographicallySigned"] is False
    assert result["sourceAuthenticityGateSatisfied"] is False
    assert result["installationAuthorized"] is False
    assert result["releaseEligible"] is False


def test_provenance_report_classifier_bridge():
    tools = str(ROOT / "auto_tests/tools")
    if tools not in sys.path:
        sys.path.insert(0, tools)
    import q4os_official_iso_provenance as provenance

    report = {
        "media": {
            "filename": "q4os-6.10-x64.r2.iso",
            "sha256": "1df141eaa342bbfd0092791a60f1ae9cf5230e8ebb472f87fcb463203e3eb95d",
            "sizeBytes": 1_851_392_000,
        },
        "candidateCatalogFieldsUnsigned": {
            "isoInstaller": (
                "https://downloads.sourceforge.net/project/q4os/stable/q4os-6.10-x64.r2.iso"
            ),
        },
    }
    classified = provenance.classify_provenance_for_report(report)
    assert classified["classification"] == "HTTPS_SHA256_CHECKSUM_ONLY"
    assert classified["matchedPinnedRelease"] == "6.10-r2"
    assert classified["cryptographicallySigned"] is False
    assert classified["installationAuthorized"] is False
    with pytest.raises(provenance.InspectRefusal, match="MEDIA_INSPECT_BAD_CONFIGURATION"):
        provenance.classify_provenance_for_report({})
