"""Offline tests for historical source evidence; no ISO or guest is launched."""

import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent / "tools"))
import zorin_ubiquity_static_evidence as evidence  # noqa: E402
from zorin_ubiquity_static_evidence import (  # noqa: E402
    StaticEvidenceRefused,
    historical_source_gap,
    parse_inode_metadata,
    python_calls,
    read_historical_map,
    shell_references,
)


def test_untrusted_archive_never_claims_authenticated_history(tmp_path):
    archive = tmp_path / "fake.zip"
    archive.write_bytes(b"not the pinned historical archive")
    with pytest.raises(StaticEvidenceRefused, match="ARCHIVE_IDENTITY_MISMATCH"):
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


def test_static_calls_do_not_authenticate_effects():
    result = python_calls(b"def select(x):\n    if x:\n        partman.commit()\n")
    assert result["calls"] == [{"callee": "partman.commit", "line": 3}]
    assert not result["sourceAuthenticated"]
    assert not result["runtimeReachabilityProven"]
    assert not result["persistentWriteProven"]
    assert not result["diskWritesAuthorized"]


def test_shell_references_exclude_comments_and_never_prove_writes():
    report = shell_references(b"# mkfs.ext4\n. /some/base.sh\nmkfs.ext4 $dev\neval $cmd\n")
    assert [entry["token"] for entry in report["effectCandidates"]] == ["mkfs.ext4", "eval"]
    assert not report["sourceAuthenticated"]
    assert not report["runtimeEffectsAuthenticated"]
    assert not report["firstPersistentWriteVerified"]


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


@pytest.mark.parametrize("data", [b"", b"\xff", b"def broken(:"])
def test_invalid_python_is_refused(data):
    with pytest.raises(StaticEvidenceRefused):
        python_calls(data)


def test_oversized_and_unbounded_source_refused():
    with pytest.raises(StaticEvidenceRefused, match="PYTHON_SOURCE_BOUNDS"):
        python_calls(b"x" * (512 * 1024 + 1))
    with pytest.raises(StaticEvidenceRefused, match="SHELL_REFERENCE_LIMIT_EXCEEDED"):
        shell_references(b"mkfs.ext4 x\n" * 301)
    with pytest.raises(StaticEvidenceRefused, match="PYTHON_ATTRIBUTE_DEPTH"):
        python_calls(("partman" + ".child" * 129 + "()").encode())
