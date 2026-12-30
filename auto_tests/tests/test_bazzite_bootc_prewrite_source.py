"""Negative contracts for pinned bootc v1.17.1 Rust source review, no native install."""

from __future__ import annotations

import copy
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "auto_tests"))

import bazzite_bootc_prewrite_source as prewrite  # noqa: E402
from bazzite_bootc_prewrite_source import (  # noqa: E402
    NO_AUTHORITY,
    Refusal,
    _read_source,
    _require_fragments,
    assess_candidate,
    git_blob_id,
)

WINDOWS = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"
LINUX_ESP = "11111111-2222-4333-8444-555555555555"
DISK = "33333333-4444-4555-8666-777777777777"
SAFE_NOFOLLOW = bool(
    getattr(os, "O_NOFOLLOW", 0) and getattr(os, "O_DIRECTORY", 0) and os.open in os.supports_dir_fd
)
requires_nofollow = pytest.mark.skipif(
    not SAFE_NOFOLLOW, reason="safe no-follow source reads unsupported on this platform"
)


def candidate():
    return {
        "firmware": "uefi",
        "partitionTable": "gpt",
        "planComplete": True,
        "transactionId": "BZD-PREWRITE-TEST-01",
        "planTransactionId": "BZD-PREWRITE-TEST-01",
        "approvedDiskGuid": DISK,
        "selectedDiskGuid": DISK,
        "windowsEspPartuuid": WINDOWS,
        "linuxEspPartuuid": LINUX_ESP,
        "selectedEspPartuuid": LINUX_ESP,
        "plannedBootloader": "grub",
        "requestedBootloader": "grub",
        "replaceMode": "none",
    }


def test_structurally_coherent_claim_still_never_authorizes():
    report = assess_candidate(candidate())
    assert report["decision"] == "PREWRITE_UNPROVEN"
    assert report["destinationIdentityAuthenticated"] is False
    assert report["espContentsAndBootloaderWriteSetVerified"] is False
    assert all(report[key] is False for key in NO_AUTHORITY)


@pytest.mark.parametrize(
    ("field", "changed", "reason"),
    [
        ("selectedEspPartuuid", WINDOWS, "WINDOWS_ESP_OR_FOREIGN_ESP_SELECTED"),
        ("selectedEspPartuuid", DISK, "WINDOWS_ESP_OR_FOREIGN_ESP_SELECTED"),
        ("selectedDiskGuid", LINUX_ESP, "FOREIGN_DESTINATION"),
        ("requestedBootloader", "systemd-boot", "UNPLANNED_BOOTLOADER"),
        ("requestedBootloader", "grub-bios", "UNPLANNED_BOOTLOADER"),
        ("firmware", "bios", "BIOS_MBR_UNSUPPORTED"),
        ("partitionTable", "mbr", "BIOS_MBR_UNSUPPORTED"),
        ("planTransactionId", "other-transaction", "FOREIGN_TRANSACTION"),
        ("transactionId", "", "FOREIGN_TRANSACTION"),
        ("planComplete", False, "PARTIAL_PLAN"),
        ("planComplete", 1, "PARTIAL_PLAN"),
        ("replaceMode", "alongside", "DESTRUCTIVE_REPLACE_MODE_REFUSED"),
        ("replaceMode", "wipe", "DESTRUCTIVE_REPLACE_MODE_REFUSED"),
        ("approvedDiskGuid", "bad", "INVALID_DISK_OR_PARTITION_GUID"),
        ("selectedEspPartuuid", None, "INVALID_DISK_OR_PARTITION_GUID"),
    ],
)
def test_prewrite_plan_fail_closed(field, changed, reason):
    value = candidate()
    value[field] = changed
    with pytest.raises(Refusal, match=reason):
        assess_candidate(value)


@pytest.mark.parametrize("field", ("firmware", "selectedDiskGuid", "planTransactionId"))
def test_missing_required_plan_fields_denied(field):
    value = candidate()
    del value[field]
    with pytest.raises(Refusal, match="PARTIAL_OR_UNKNOWN_PLAN"):
        assess_candidate(value)


def test_unexpected_writer_or_claimed_evidence_not_accepted():
    value = candidate()
    value["installationAuthorized"] = True
    with pytest.raises(Refusal, match="PARTIAL_OR_UNKNOWN_PLAN"):
        assess_candidate(value)


def test_partial_no_plan_and_ambiguous_guids_rejected():
    for invalid in (None, {}, [], "x", True):
        with pytest.raises(Refusal):
            assess_candidate(invalid)
    same_esp = candidate()
    same_esp["linuxEspPartuuid"] = WINDOWS
    with pytest.raises(Refusal, match="WINDOWS_ESP"):
        assess_candidate(same_esp)


def test_git_blob_framing_uses_nul_not_literal_backslash_zero():
    content = b"actual upstream pinned source bytes"
    expected = hashlib.sha1(b"blob 35\0" + content, usedforsecurity=False).hexdigest()
    assert len(content) == 35
    assert git_blob_id(content) == expected


def test_reader_refuses_without_safe_nofollow(tmp_path, monkeypatch):
    monkeypatch.delattr(os, "O_NOFOLLOW", raising=False)
    with pytest.raises(Refusal, match="SAFE_NOFOLLOW_UNAVAILABLE"):
        _read_source(tmp_path / "source", "0" * 40)


def test_analyzer_cli_refuses_untrusted_source_using_real_reader(tmp_path):
    for relative in prewrite.SOURCE_BLOBS:
        path = tmp_path / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("synthetic untrusted source", encoding="utf-8")
    result = subprocess.run(
        [
            sys.executable,
            "-B",
            str(ROOT / "auto_tests" / "bazzite_bootc_prewrite_source.py"),
            "--upstream-root",
            str(tmp_path),
        ],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert result.returncode == 3, result.stderr
    report = json.loads(result.stdout)
    assert report["decision"] == "REFUSED_UPSTREAM_SOURCE"
    expected = "UPSTREAM_SOURCE_BLOB_MISMATCH" if SAFE_NOFOLLOW else "SAFE_NOFOLLOW_UNAVAILABLE"
    assert report["reason"] == expected
    assert all(report[key] is False for key in NO_AUTHORITY)


def test_reader_skip_exemption_is_windows_only(monkeypatch, request):
    test_hooks = next(
        plugin
        for plugin in request.config.pluginmanager.get_plugins()
        if Path(getattr(plugin, "__file__", "")).resolve()
        == Path(__file__).with_name("conftest.py").resolve()
    )
    report = SimpleNamespace(
        nodeid="test_bazzite_bootc_prewrite_source.py::test_reader_refuses_symlink",
        longrepr=(
            str(Path(__file__)),
            1,
            "Skipped: safe no-follow source reads unsupported on this platform",
        ),
    )
    reporter = SimpleNamespace(stats={"skipped": [report]}, write_sep=lambda *_: None)
    manager = SimpleNamespace(get_plugin=lambda _: reporter)
    session = SimpleNamespace(config=SimpleNamespace(pluginmanager=manager), exitstatus=0)
    fake_os = SimpleNamespace(name="posix", open=os.open, supports_dir_fd=set())
    monkeypatch.setattr(test_hooks, "os", fake_os)
    test_hooks.pytest_sessionfinish(session, 0)
    assert session.exitstatus == pytest.ExitCode.TESTS_FAILED
    fake_os.name = "nt"
    session.exitstatus = 0
    test_hooks.pytest_sessionfinish(session, 0)
    assert session.exitstatus == 0


@requires_nofollow
def test_reader_refuses_modified_git_blob(tmp_path):
    path = tmp_path / "install.rs"
    path.write_bytes(b"first")
    expected = git_blob_id(b"first")
    with pytest.raises(Refusal, match="BLOB_MISMATCH"):
        _read_source(path, git_blob_id(b"other"))
    content, measurement = _read_source(path, expected)
    assert content == "first"
    assert measurement["gitBlob"] == expected
    assert measurement["sha256"] == hashlib.sha256(b"first").hexdigest()


@requires_nofollow
def test_reader_refuses_symlink(tmp_path):
    source = tmp_path / "source"
    source.write_bytes(b"real")
    alias = tmp_path / "alias"
    try:
        alias.symlink_to(source)
    except (OSError, NotImplementedError):
        pytest.skip("symlink creation unavailable on this platform")
    with pytest.raises((Refusal, OSError)):
        _read_source(alias, git_blob_id(b"real"))


@requires_nofollow
def test_reader_refuses_symlinked_parent(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    (source / "file").write_bytes(b"real")
    alias = tmp_path / "alias"
    try:
        alias.symlink_to(source, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlink creation unavailable on this platform")
    with pytest.raises((Refusal, OSError)):
        _read_source(alias / "file", git_blob_id(b"real"))


@requires_nofollow
def test_reader_refuses_hardlink(tmp_path):
    source = tmp_path / "source"
    source.write_bytes(b"real")
    hardlink = tmp_path / "hard"
    os.link(source, hardlink)
    with pytest.raises(Refusal, match="FOREIGN_OR_UNBOUNDED"):
        _read_source(source, git_blob_id(b"real"))


@requires_nofollow
def test_reader_refuses_unbounded_and_empty_sources(tmp_path):
    path = tmp_path / "source"
    for data in (b"", b"x" * (512 * 1024 + 1)):
        path.write_bytes(data)
        with pytest.raises(Refusal, match="FOREIGN_OR_UNBOUNDED"):
            _read_source(path, git_blob_id(data))


def test_upstream_esp_anchors_must_remain():
    actual = (
        "fn clean_esp_bootloader_dirs(efidir: &Dir) {"
        'for name in ["EFI", "loader"] {'
        "remove_dir_no_xdev(efidir, name, false);"
        "} }"
    )
    _require_fragments(
        actual,
        ("fn clean_esp_bootloader_dirs(", 'for name in ["EFI", "loader"]', "remove_dir_no_xdev("),
        "ESP",
    )
    replaced = actual.replace('["EFI", "loader"]', '["EFI/BOOT"]')
    with pytest.raises(Refusal, match="CONTROL_FLOW_ESP"):
        _require_fragments(replaced, ('for name in ["EFI", "loader"]',), "ESP")


def test_analyze_source_synthetic_six_file_contract(tmp_path, monkeypatch):
    files = {
        "crates/lib/src/install.rs": """
            pub(crate) async fn install_to_filesystem(
            let state = prepare_install(
            Some(ReplaceMode::Wipe) =>
            remove_all_in_dir_no_xdev(&rootfs_fd, true)
            Some(ReplaceMode::Alongside) =>
            clean_boot_directories(&target_rootfs_fd, &target_root_path, is_already_ostree)
            None => require_empty_rootdir(&rootfs_fd)?
            install_to_filesystem_impl(&state, &mut rootfs, cleanup).await?
            pub(crate) async fn install_to_existing_root(
            std::fs::create_dir(ALONGSIDE_ROOT_MOUNT)?
            fn clean_boot_directories(
            crate::bootloader::mount_esp_part(&rootfs, &rootfs_path, is_ostree)?
            clean_esp_bootloader_dirs(&efidir)?
            fn clean_esp_bootloader_dirs(
            for name in ["EFI", "loader"]
            remove_dir_no_xdev(efidir, name, false)
            Task::new("Initializing ostree layout", "ostree")
            .args(["admin", "init-fs", "--modern", "."])
            install_container(state, rootfs, ostree, storage, has_ostree).await?
            crate::bootloader::install_via_bootupd(
        """,
        "crates/lib/src/bootloader.rs": """
            let mut bootupd_args: Vec<&str> = vec!["backend", "install"]
            ["--update-firmware", "--auto"]
            Some(device.require_single_root()?.path())
            Command::new("bootupctl")
            let mut bootctl_args = vec![
            "install",
            "--esp-path",
            bootctl_args.push("--no-variables")
            Command::new("bootctl")
        """,
        "crates/lib/src/install/baseline.rs": "fn mkfs< fn systemd_repart( fn wipefs(",
        "crates/lib/src/deploy.rs": "async fn deploy( ostree.stage_tree_with_options(",
        "crates/lib/src/bootc_composefs/update.rs": (
            "pub(crate) async fn do_upgrade( write_composefs_state( composefs_gc( apply_upgrade("
        ),
        "docs/src/man/bootc-install-to-filesystem.8.md": (
            "prepared and mounted by an external tool or script --replace"
        ),
    }
    calls = []

    def synthetic_reader(path, pin):
        relative = path.relative_to(tmp_path).as_posix()
        calls.append((relative, pin))
        return files[relative], {"gitBlob": pin}

    monkeypatch.setattr(prewrite, "_read_source", synthetic_reader)
    result = prewrite.analyze_source(tmp_path)
    assert dict(calls) == prewrite.SOURCE_BLOBS
    assert set(result["sourceFiles"]) == set(files)
    assert result["decision"] == "PREWRITE_UNPROVEN"
    assert result["sourceBehaviorAnchorsAreLiteralSubstrings"] is True
    assert result["controlFlowAnalysisPerformed"] is False
    assert all(result[key] is False for key in NO_AUTHORITY)
    assert result["sourceToBazziteElfCryptographicBindingVerified"] is False
    files["crates/lib/src/bootloader.rs"] = ""
    with pytest.raises(Refusal, match="UNRESOLVED_UPSTREAM_CONTROL_FLOW_BOOTLOADER"):
        prewrite.analyze_source(tmp_path)


def test_candidate_result_does_not_self_promote_after_mutation():
    value = copy.deepcopy(candidate())
    first = assess_candidate(value)
    value["plannedBootloader"] = "systemd-boot"
    with pytest.raises(Refusal, match="UNPLANNED_BOOTLOADER"):
        assess_candidate(value)
    assert all(first[key] is False for key in NO_AUTHORITY)
