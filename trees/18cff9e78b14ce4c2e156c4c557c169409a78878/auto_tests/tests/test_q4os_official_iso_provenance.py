"""Offline adversarial tests for the real Q4OS ISO provenance inspector.

Synthetic config text is deliberately not a claim of verified live media.
"""

from __future__ import annotations

import importlib
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import q4os_native_live_boot_readiness as readiness  # noqa: E402
import q4os_official_iso_provenance as provenance  # noqa: E402

OS_RELEASE = 'ID=debian\nVERSION_ID="13"\n'
VERSION = "6.10-deb13u1"
SETTINGS = "sequence:\n  - show:\n      - welcome\n"
BOOTLOADER = "installEFIFallback: true\n"
KERNELS = ["vmlinuz-6.12.111+deb13-amd64"]
INITRDS = ["initrd.img-6.12.111+deb13-amd64"]


def inspect(**override):
    try:
        importlib.import_module("yaml")
    except ImportError:
        pytest.fail("PyYAML is required for YAML-dependent tests", pytrace=False)
    details = {
        "os_release": OS_RELEASE,
        "version": VERSION,
        "settings_yaml": SETTINGS,
        "bootloader_yaml": BOOTLOADER,
        "kernel_names": KERNELS,
        "initrd_names": INITRDS,
    }
    details.update(override)
    return provenance.validate_native_fields(**details)


def test_missing_pyyaml_is_external_failure(monkeypatch):
    monkeypatch.setitem(sys.modules, "yaml", None)
    with pytest.raises(provenance.InspectRefusal, match="^MEDIA_INSPECT_EXTERNAL_FAILURE$"):
        provenance._unique_yaml(SETTINGS)


def test_yaml_dependent_tests_report_missing_pyyaml(monkeypatch):
    monkeypatch.setitem(sys.modules, "yaml", None)
    with pytest.raises(pytest.fail.Exception, match="PyYAML is required for YAML-dependent tests"):
        inspect()


def test_native_iso_identity_requires_q4os_marker_and_calamares():
    result = inspect()
    assert result["debianOsReleaseId"] == "debian"
    assert result["debianVersionId"] == "13"
    assert result["q4osVersion"] == VERSION
    assert result["configurationFamily"] == "Calamares"
    assert result["calamaresSettingsSequenceIsList"] is True
    assert result["installEFIFallback"] is True


def test_empty_calamares_sequence_is_only_a_list_shape_observation():
    result = inspect(settings_yaml="sequence: []\n")
    assert result["calamaresSettingsSequenceIsList"] is True
    assert "calamaresSequenceVerified" not in result


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        ({"os_release": "ID=ubuntu\nVERSION_ID=24\n"}, "MEDIA_INSPECT_BAD_IDENTITY"),
        ({"os_release": "ID=debian\nVERSION_ID=12\n"}, "MEDIA_INSPECT_BAD_IDENTITY"),
        ({"version": "6.9-deb13u1"}, "MEDIA_INSPECT_BAD_IDENTITY"),
        ({"version": "7.0-deb13u1"}, "MEDIA_INSPECT_BAD_IDENTITY"),
        ({"version": "../6.10"}, "MEDIA_INSPECT_BAD_IDENTITY"),
        ({"kernel_names": []}, "MEDIA_INSPECT_BAD_KERNEL"),
        ({"initrd_names": []}, "MEDIA_INSPECT_BAD_KERNEL"),
        ({"kernel_names": ["../../secret"]}, "MEDIA_INSPECT_BAD_KERNEL"),
        ({"initrd_names": ["../foo"]}, "MEDIA_INSPECT_BAD_KERNEL"),
        ({"settings_yaml": "bootloader: grub\n"}, "MEDIA_INSPECT_BAD_INSTALLER"),
        ({"settings_yaml": "sequence: [1]\nsequence: [2]\n"}, "MEDIA_INSPECT_BAD_CONFIGURATION"),
        (
            {"bootloader_yaml": "installEFIFallback: true\ninstallEFIFallback: false\n"},
            "MEDIA_INSPECT_BAD_CONFIGURATION",
        ),
        ({"bootloader_yaml": "installEFIFallback: unknown\n"}, "MEDIA_INSPECT_BAD_CONFIGURATION"),
        (
            {"bootloader_yaml": "installEFIFallback: !!python/object/apply:os.system ['exit 1']"},
            "MEDIA_INSPECT_BAD_CONFIGURATION",
        ),
    ],
)
def test_reject_unverified_version_boot_paths_and_unsafe_installer(change, reason):
    with pytest.raises(provenance.InspectRefusal, match=reason):
        inspect(**change)


@pytest.mark.parametrize(
    "member",
    [
        "etc/../../../etc/shadow",
        "../etc/os-release",
        "etc/calamares/modules/partition.conf",
        "etc/calamares/modules/bootloader.conf/../shadow",
        "etc/os-release\0",
    ],
)
def test_reject_non_allowlisted_squashfs_member_before_subprocess(member, monkeypatch):
    called = []

    def forbidden(*_args, **_kwargs):
        called.append(True)
        raise AssertionError("unexpected unsquashfs launch")

    monkeypatch.setattr(provenance.subprocess, "Popen", forbidden)
    with pytest.raises(provenance.InspectRefusal, match="MEDIA_INSPECT_BAD_CONFIGURATION"):
        provenance._bounded_unsquashfs(Path("/not-used"), member)
    assert not called


def _run_fake_unsquashfs(monkeypatch, script, *, timeout=5, windows_timeout=False):
    original_popen = subprocess.Popen
    children = []

    def launch(command, **kwargs):
        assert command[0:2] == ["unsquashfs", "-cat"]
        child = original_popen([sys.executable, "-c", script], **kwargs)
        children.append(child)
        return child

    monkeypatch.setattr(provenance.subprocess, "Popen", launch)
    monkeypatch.setattr(provenance, "_UNSQUASHFS_TIMEOUT", timeout)
    if os.name == "nt":

        class PipeSelector:
            def __enter__(self):
                return self

            def __exit__(self, *_args):
                pass

            def register(self, *_args):
                pass

            def select(self, delay):
                if windows_timeout:
                    time.sleep(delay)
                    return []
                return [True]

        monkeypatch.setattr(provenance.selectors, "DefaultSelector", PipeSelector)
    return children


def test_unsquashfs_output_limit_kills_and_reaps_producer(monkeypatch):
    children = _run_fake_unsquashfs(
        monkeypatch,
        "import sys,time; sys.stdout.buffer.write(b'x'*200000); sys.stdout.flush(); time.sleep(20)",
    )
    original_read = os.read
    reads = []

    def tracked_read(fd, size):
        data = original_read(fd, size)
        if children and fd == children[0].stdout.fileno():
            reads.append((size, len(data)))
        return data

    monkeypatch.setattr(provenance.os, "read", tracked_read)
    with pytest.raises(provenance.InspectRefusal, match="^MEDIA_INSPECT_BAD_CONFIGURATION$"):
        provenance._bounded_unsquashfs(Path("/not-used"), "etc/os-release", max_bytes=16)
    assert len(children) == 1 and children[0].poll() is not None
    assert children[0].stdout.closed
    assert reads and sum(length for _, length in reads) == 17
    assert max(size for size, _ in reads) <= 17


def test_unsquashfs_accepts_exact_limit_and_reaps_producer(monkeypatch):
    children = _run_fake_unsquashfs(monkeypatch, "import sys; sys.stdout.buffer.write(b'x'*16)")
    assert provenance._bounded_unsquashfs(Path("/not-used"), "etc/os-release", max_bytes=16) == (
        "x" * 16
    )
    assert len(children) == 1 and children[0].returncode == 0
    assert children[0].stdout.closed


def test_unsquashfs_timeout_kills_and_reaps_producer(monkeypatch):
    children = _run_fake_unsquashfs(
        monkeypatch, "import time; time.sleep(20)", timeout=0.1, windows_timeout=True
    )
    with pytest.raises(provenance.InspectRefusal, match="^MEDIA_INSPECT_EXTERNAL_FAILURE$"):
        provenance._bounded_unsquashfs(Path("/not-used"), "etc/os-release")
    assert len(children) == 1 and children[0].poll() is not None
    assert children[0].stdout.closed


def test_unsquashfs_timeout_after_stdout_closed_reaps_producer(monkeypatch):
    children = _run_fake_unsquashfs(
        monkeypatch, "import os,time; os.close(1); time.sleep(20)", timeout=0.1
    )
    with pytest.raises(provenance.InspectRefusal, match="^MEDIA_INSPECT_EXTERNAL_FAILURE$"):
        provenance._bounded_unsquashfs(Path("/not-used"), "etc/os-release")
    assert len(children) == 1 and children[0].poll() is not None
    assert children[0].stdout.closed


@pytest.mark.parametrize(
    "script",
    [
        "import sys; sys.exit(1)",
        "import sys; sys.stdout.buffer.write(b'\\xff')",
    ],
)
def test_unsquashfs_refuses_failed_or_invalid_output(monkeypatch, script):
    children = _run_fake_unsquashfs(monkeypatch, script)
    with pytest.raises(provenance.InspectRefusal, match="^MEDIA_INSPECT_BAD_CONFIGURATION$"):
        provenance._bounded_unsquashfs(Path("/not-used"), "etc/os-release")
    assert len(children) == 1 and children[0].poll() is not None
    assert children[0].stdout.closed


def test_probe_refuses_non_mount_before_any_source_read(tmp_path, monkeypatch):
    called = []

    def forbidden(*_args, **_kwargs):
        called.append(True)
        raise AssertionError("unexpected mount inspection")

    monkeypatch.setattr(provenance.subprocess, "run", forbidden)
    with pytest.raises(provenance.InspectRefusal, match="MEDIA_INSPECT_EXTERNAL_FAILURE"):
        provenance.inspect_mounted_native_iso(tmp_path, tmp_path / readiness.ISO_NAME)
    assert not called


def _mock_mount_source(tmp_path, monkeypatch, options, backing=None):
    iso = tmp_path / readiness.ISO_NAME
    iso.write_bytes(b"hashed ISO")
    backing = backing or iso
    backing.parent.mkdir(parents=True, exist_ok=True)
    if not backing.exists():
        backing.write_bytes(b"other ISO")
    mounted_root = tmp_path / "mount"
    monkeypatch.setattr(provenance.os.path, "ismount", lambda _path: True)
    calls = []

    def fake_run(command, **_kwargs):
        calls.append(command)
        if command[0] == "findmnt":
            return SimpleNamespace(stdout=f"/dev/loop7 iso9660 {options}".encode("ascii"))
        if command[0] == "losetup":
            return SimpleNamespace(stdout=f"{backing}\n".encode("ascii"))
        raise AssertionError(f"unexpected command: {command[0]}")

    monkeypatch.setattr(provenance.subprocess, "run", fake_run)
    return iso, mounted_root, calls


def test_mount_options_do_not_accept_ro_substring(tmp_path, monkeypatch):
    iso, mounted_root, calls = _mock_mount_source(
        tmp_path, monkeypatch, "errors=remount-ro,nosuid,nodev,noexec"
    )

    with pytest.raises(provenance.InspectRefusal, match="MEDIA_INSPECT_EXTERNAL_FAILURE"):
        provenance.inspect_mounted_native_iso(mounted_root, iso)
    assert [call[0] for call in calls] == ["findmnt"]


def test_mount_source_must_be_the_measured_iso(tmp_path, monkeypatch):
    other_iso = tmp_path / "different.iso"
    iso, mounted_root, calls = _mock_mount_source(
        tmp_path,
        monkeypatch,
        "ro,nosuid,nodev,noexec",
        backing=other_iso,
    )

    with pytest.raises(provenance.InspectRefusal, match="MEDIA_INSPECT_EXTERNAL_FAILURE"):
        provenance.inspect_mounted_native_iso(mounted_root, iso)
    assert [call[0] for call in calls] == ["findmnt", "losetup"]


def test_mount_source_must_be_read_only(tmp_path, monkeypatch):
    iso, mounted_root, calls = _mock_mount_source(
        tmp_path, monkeypatch, "ro,rw,nosuid,nodev,noexec"
    )

    with pytest.raises(provenance.InspectRefusal, match="MEDIA_INSPECT_EXTERNAL_FAILURE"):
        provenance.inspect_mounted_native_iso(mounted_root, iso)
    assert [call[0] for call in calls] == ["findmnt"]


@pytest.mark.parametrize(
    "mount_output",
    [
        b"/dev/sda1 iso9660 ro,nosuid,nodev,noexec",
        b"/dev/loop7 ext4 ro,nosuid,nodev,noexec",
        b"/dev/loop7 iso9660 ro,nosuid,nodev",
        b"/dev/loop7 iso9660 ro,nosuid,nodev,noexec extra",
        b"\xff",
    ],
)
def test_invalid_mount_identity_refused_before_backing_read(tmp_path, monkeypatch, mount_output):
    calls = []

    def fake_run(command, **_kwargs):
        calls.append(command[0])
        return SimpleNamespace(stdout=mount_output)

    monkeypatch.setattr(provenance.os.path, "ismount", lambda _path: True)
    monkeypatch.setattr(provenance.subprocess, "run", fake_run)
    with pytest.raises(provenance.InspectRefusal, match="MEDIA_INSPECT_EXTERNAL_FAILURE"):
        provenance.inspect_mounted_native_iso(tmp_path / "mount", tmp_path / readiness.ISO_NAME)
    assert calls == ["findmnt"]


def test_forged_signing_can_never_be_inferred_from_public_checksum(tmp_path, monkeypatch):
    calls = []
    measured = {
        "sha256": readiness.UPSTREAM_SHA256,
        "sizeBytes": 1_910_000_000,
        "fdAccessModeReadOnly": True,
        "qemuFdBound": False,
    }

    def fixed_measurement(_iso):
        calls.append("measure")
        return dict(measured)

    def fixed_inspection(_root, _iso):
        calls.append("inspect")
        return inspect()

    monkeypatch.setattr(provenance.readiness, "measure_official_iso", fixed_measurement)
    monkeypatch.setattr(provenance, "inspect_mounted_native_iso", fixed_inspection)
    result = provenance.report_for_inspection(tmp_path / readiness.ISO_NAME, tmp_path)
    assert calls == ["measure", "inspect", "measure"]
    assert result["decision"] == "DENY"
    assert result["publisherSignatureVerified"] is False
    assert result["publisherSigningKeyTrusted"] is False
    assert result["gasluxCatalogSignatureVerified"] is False
    assert result["isoFdBoundToQemu"] is False
    assert result["guestBooted"] is False
    assert result["candidateCatalogFieldsUnsigned"]["signed"] is False
    assert result["candidateCatalogFieldsUnsigned"]["isoInstallerSizeBytes"] == 1_910_000_000
    assert result["candidateCatalogFieldsUnsigned"]["productionEligible"] is False


def test_inode_or_hash_measurement_changed_between_inspections_denied(tmp_path, monkeypatch):
    values = [
        {"sha256": readiness.UPSTREAM_SHA256, "sizeBytes": 1_900_000_000},
        {"sha256": readiness.UPSTREAM_SHA256, "sizeBytes": 1_900_000_001},
    ]

    def changing_measurement(_path):
        return values.pop(0)

    monkeypatch.setattr(provenance.readiness, "measure_official_iso", changing_measurement)
    monkeypatch.setattr(provenance, "inspect_mounted_native_iso", lambda _root, _iso: inspect())
    with pytest.raises(provenance.InspectRefusal, match="MEDIA_NOT_AUTHENTICATED"):
        provenance.report_for_inspection(tmp_path / readiness.ISO_NAME, tmp_path)


def test_candidate_matches_stable_catalog_field_names(tmp_path, monkeypatch):
    media = {"sha256": readiness.UPSTREAM_SHA256, "sizeBytes": 1234567890}
    monkeypatch.setattr(provenance.readiness, "measure_official_iso", lambda _p: dict(media))
    monkeypatch.setattr(provenance, "inspect_mounted_native_iso", lambda _root, _iso: inspect())
    result = provenance.report_for_inspection(tmp_path / readiness.ISO_NAME, tmp_path)
    candidate = result["candidateCatalogFieldsUnsigned"]
    repo = Path(__file__).resolve().parents[2]
    stable = json.loads((repo / "release-config.json").read_text(encoding="utf-8"))
    example = stable["distributions"][0]
    fields = (
        "id",
        "name",
        "isoInstaller",
        "isoInstallerFileName",
        "isoInstallerSha256",
        "isoInstallerSizeBytes",
    )
    for field in fields:
        assert field in example and field in candidate
    assert not any(item["id"] == "q4os" for item in stable["distributions"])
    assert candidate["experimental"] is True
    assert candidate["signed"] is False


def test_public_q4os_checksum_is_literal_pinned_and_not_publisher_signature():
    assert readiness.UPSTREAM_SHA256 == (
        "1df141eaa342bbfd0092791a60f1ae9cf5230e8ebb472f87fcb463203e3eb95d"
    )
    assert readiness.SIGNED_RELEASE_METADATA_VERIFIED is False
    assert not hasattr(provenance, "sign") and not hasattr(provenance, "authorize_live_boot")


def test_provenance_schema_rejects_forged_signatures_and_unsigned_catalog():
    import jsonschema

    repo = Path(__file__).resolve().parents[2]
    schema = json.loads(
        (repo / "schemas/gaslux-q4os-iso-provenance-evidence.schema.json").read_text()
    )
    jsonschema.Draft202012Validator.check_schema(schema)
    media = {
        "sha256": readiness.UPSTREAM_SHA256,
        "sizeBytes": 1_910_000_000,
        "fdAccessModeReadOnly": True,
        "qemuFdBound": False,
    }
    original_measure = provenance.readiness.measure_official_iso
    original_inspect = provenance.inspect_mounted_native_iso
    try:
        provenance.readiness.measure_official_iso = lambda _p: dict(media)
        provenance.inspect_mounted_native_iso = lambda _root, _iso: inspect()
        report = provenance.report_for_inspection(Path("/test.iso"), Path("/mount"))
    finally:
        provenance.readiness.measure_official_iso = original_measure
        provenance.inspect_mounted_native_iso = original_inspect
    jsonschema.validate(report, schema)
    forged = json.loads(json.dumps(report))
    forged["inspection"]["calamaresSequenceVerified"] = True
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(forged, schema)
    forged = json.loads(json.dumps(report))
    forged["media"]["fdReadOnlyPinnedDuringMeasurement"] = True
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(forged, schema)
    for field in ("publisherSignatureVerified", "gasluxCatalogSignatureVerified", "guestBooted"):
        forged = json.loads(json.dumps(report))
        forged[field] = True
        with pytest.raises(jsonschema.ValidationError):
            jsonschema.validate(forged, schema)
    forged = json.loads(json.dumps(report))
    forged["candidateCatalogFieldsUnsigned"]["signed"] = True
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(forged, schema)
    forged = json.loads(json.dumps(report))
    forged["media"]["sizeBytes"] = -1
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(forged, schema)


def test_invalid_squashfs_member_refusal_does_not_emit_private_path(capsys):
    private = Path("/private/SECRET_SENTINEL_ABC")
    with pytest.raises(provenance.InspectRefusal):
        provenance._bounded_unsquashfs(private, "../etc/shadow")
    assert "SECRET_SENTINEL_ABC" not in "".join(capsys.readouterr())


def test_experimental_iso_candidate_pins_measured_size_without_forging_signature():
    repo = Path(__file__).resolve().parents[2]
    candidate = json.loads(
        (repo / "auto_tests/fixtures/q4os_6_10_r2_unsigned_catalog_candidate.json").read_text(
            encoding="utf-8"
        )
    )
    assert candidate["artifactType"] == "UNSIGNED_EXPERIMENTAL_CATALOG_CANDIDATE"
    assert candidate["candidateOnly"] is True
    assert candidate["productionEligible"] is False
    assert candidate["signed"] is False
    assert candidate["stable"] is False
    assert candidate["iso"]["sha256"] == readiness.UPSTREAM_SHA256
    assert candidate["iso"]["sizeBytes"] == 1851392000
    assert candidate["iso"]["publisherSignatureValidated"] is False
    assert candidate["iso"]["publisherKeyFingerprint"] is None
    assert candidate["iso"]["detachedSignatureFile"] is None
    assert candidate["catalogCompatibleFields"]["isoInstallerSizeBytes"] == 1851392000
    assert candidate["catalogCompatibleFields"]["isoInstallerSha256"] == readiness.UPSTREAM_SHA256
    assert candidate["trust"]["catalogPromotionAllowed"] is False
    assert candidate["trust"]["publisherSignedRelease"] is False
    assert candidate["trust"]["authenticatedGasluxCatalog"] is False
    catalog = json.loads((repo / "release-config.json").read_text(encoding="utf-8"))
    assert "q4os" not in {item["id"] for item in catalog["distributions"]}
