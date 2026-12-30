"""Offline tests for historical source evidence; no ISO or guest is launched."""

import hashlib
import json
import os
import sys
from pathlib import Path
from zipfile import ZipFile

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent / "tools"))
import zorin_ubiquity_static_evidence as evidence  # noqa: E402
from zorin_ubiquity_static_evidence import (  # noqa: E402
    StaticEvidenceRefused,
    historical_source_gap,
    parse_inode_metadata,
    read_historical_map,
)


def test_untrusted_archive_never_claims_authenticated_history(tmp_path):
    archive = tmp_path / "fake.zip"
    archive.write_bytes(b"not the pinned historical archive")
    with pytest.raises(StaticEvidenceRefused, match="ARCHIVE_IDENTITY_MISMATCH"):
        historical_source_gap(archive)


def test_synthetic_archive_gate_checks_digests_without_attesting_origin(monkeypatch, tmp_path):
    mapped = {
        "isoSha256": evidence.ISO_SHA,
        "installer": {"sha256": evidence.UBIQUITY_EXEC_SHA, "version": evidence.UBIQUITY_VERSION},
        "modules": [],
        "unreadablePaths": list(evidence.SOURCE_PATHS),
    }
    raw = json.dumps(mapped).encode()
    schema = tmp_path / "synthetic-schema.json"
    schema.write_text('{"type":"object"}')
    archive = tmp_path / "synthetic.zip"
    with ZipFile(archive, "w") as fixture:
        fixture.writestr("zorin-native-ubiquity-code-map.json", raw)
        fixture.writestr("zorin-native-installer-discovery.json", b"{}")
        fixture.writestr("zorin-native-target-denied.json", b"{}")
    monkeypatch.setattr(evidence, "ARCHIVE_SHA256", hashlib.sha256(archive.read_bytes()).hexdigest())
    monkeypatch.setattr(evidence, "MAP_SHA256", hashlib.sha256(raw).hexdigest())
    monkeypatch.setattr(evidence, "MAP_SCHEMA", schema)
    monkeypatch.setattr(evidence, "validate_consistency", lambda _: None)
    result = historical_source_gap(archive)
    assert result["matchesHistoricalArchiveDigest"]
    assert not result["archiveProvenanceIndependentlyAttested"]
    assert not result["productionStorageWritesAuthorized"]
    monkeypatch.setattr(evidence, "MAP_SHA256", "0" * 64)
    with pytest.raises(StaticEvidenceRefused, match="MAP_IDENTITY_MISMATCH"):
        historical_source_gap(archive)


def test_digest_match_does_not_claim_independent_provenance(monkeypatch, tmp_path):
    mapped = {
        "modules": [],
        "unreadablePaths": list(evidence.SOURCE_PATHS),
    }
    monkeypatch.setattr(evidence, "read_historical_map", lambda _: mapped)
    result = historical_source_gap(tmp_path / "synthetic-only.zip")
    assert result["matchesHistoricalArchiveDigest"]
    assert not result["archiveProvenanceIndependentlyAttested"]
    assert not result["nonMutatingPrecommitProven"]
    assert not result["productionStorageWritesAuthorized"]


def test_symlink_and_fifo_archive_are_refused(tmp_path):
    target = tmp_path / "file"
    target.write_bytes(b"fixture")
    link = tmp_path / "link"
    link.symlink_to(target)
    with pytest.raises(StaticEvidenceRefused):
        read_historical_map(link)
    fifo = tmp_path / "pipe"
    os.mkfifo(fifo)
    with pytest.raises(StaticEvidenceRefused, match="ARCHIVE_TYPE_INVALID"):
        read_historical_map(fifo)


def test_symlink_metadata_remains_text_only_and_ambiguity_refuses():
    path = "lib/partman/lib/commit.sh"
    line = "lrwxrwxrwx root/root 0 date squashfs-root/" + path + " -> ../../../target"
    result = parse_inode_metadata(line, path)
    assert result["type"] == "SYMLINK_NOT_FOLLOWED"
    assert not result["targetProvenanceAuthenticated"]
    assert parse_inode_metadata(line + "\n" + line, path)["type"] == "UNRESOLVED"
    with pytest.raises(StaticEvidenceRefused):
        parse_inode_metadata(line, "../foreign")
    with pytest.raises(StaticEvidenceRefused):
        parse_inode_metadata(line, [])
