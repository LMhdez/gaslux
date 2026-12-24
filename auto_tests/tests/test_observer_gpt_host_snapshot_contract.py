"""Read-only GPT freshness comparisons, with synthetic files only."""

import os
import shutil
import sys
import uuid
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "assets" / "live"))

from auto_tests.installer_observer import gpt_host_snapshot_contract as contract  # noqa: E402
from auto_tests.installer_observer.gpt_host_snapshot_contract import (  # noqa: E402
    GptSnapshotRefused,
    capture_host_gpt,
    compare_immediate,
)
from auto_tests.tests.test_disk_identity_gate import make_image  # noqa: E402


@pytest.fixture
def samples(tmp_path):
    tmp_path.chmod(0o700)
    host = tmp_path / "host.raw"
    immediate = tmp_path / "immediate.raw"
    make_image(host)
    shutil.copyfile(host, immediate)
    return tmp_path, host, immediate


def test_distinct_matching_observations_do_not_claim_freshness(samples):
    root, host, immediate = samples
    capture = capture_host_gpt(host, root)
    result = compare_immediate(capture, immediate)
    assert result["gptBytesMatch"] is True
    assert result["distinctLocalFilesObserved"] is True
    for key in (
        "freshExportAuthenticated",
        "qemuTerminationAuthenticated",
        "guestOriginAuthenticated",
        "inputAuthorized",
        "diskWritesAuthorized",
        "productionInstallationAuthorized",
    ):
        assert result[key] is False


def test_changed_gpt_refused(samples):
    root, host, immediate = samples
    baseline = capture_host_gpt(host, root)
    make_image(immediate, part_id=uuid.uuid4())
    with pytest.raises(GptSnapshotRefused, match="GPT_MISMATCH"):
        compare_immediate(baseline, immediate)


def test_baseline_path_replacement_refused_even_for_identical_bytes(samples):
    root, host, immediate = samples
    baseline = capture_host_gpt(host, root)
    replacement = root / "replacement"
    shutil.copyfile(host, replacement)
    os.replace(replacement, host)
    with pytest.raises(GptSnapshotRefused, match="BASELINE_CHANGED"):
        compare_immediate(baseline, immediate)


def test_baseline_change_during_immediate_read_is_refused(samples, monkeypatch):
    root, host, immediate = samples
    baseline = capture_host_gpt(host, root)
    original = contract.capture_host_gpt

    def capture_then_change(path, workspace):
        result = original(path, workspace)
        if path == immediate:
            with host.open("r+b") as stream:
                stream.seek(40 * 512)
                stream.write(b"changed")
        return result

    monkeypatch.setattr(contract, "capture_host_gpt", capture_then_change)
    with pytest.raises(GptSnapshotRefused, match="BASELINE_CHANGED"):
        compare_immediate(baseline, immediate)


def test_hardlink_and_symlink_are_not_fresh_observations(samples):
    root, host, immediate = samples
    baseline = capture_host_gpt(host, root)
    immediate.unlink()
    os.link(host, immediate)
    with pytest.raises(GptSnapshotRefused):
        compare_immediate(baseline, immediate)
    immediate.unlink()
    immediate.symlink_to(host)
    with pytest.raises(GptSnapshotRefused):
        compare_immediate(baseline, immediate)


def test_invalid_gpt_and_foreign_paths_refused(samples):
    root, host, _ = samples
    host.write_bytes(b"not a GPT" * 4096)
    with pytest.raises(GptSnapshotRefused):
        capture_host_gpt(host, root)
    with pytest.raises(GptSnapshotRefused):
        capture_host_gpt(root.parent / "foreign", root)


def test_workspace_alias_refused(samples):
    root, host, _ = samples
    alias = root.parent / "workspace-alias"
    alias.symlink_to(root, target_is_directory=True)
    with pytest.raises(GptSnapshotRefused, match="WORKSPACE_UNSAFE"):
        capture_host_gpt(alias / host.name, alias)
