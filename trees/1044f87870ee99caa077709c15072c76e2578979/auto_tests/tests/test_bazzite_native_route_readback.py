"""Offline contract tests for PR #320 native route readback (zero skips, deny-only)."""

from __future__ import annotations

import copy
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "auto_tests"))

import bazzite_native_route_readback as route_mod  # noqa: E402
from bazzite_native_route_readback import (  # noqa: E402
    NO_WRITE,
    SOURCE_PINS,
    Refusal,
    classify,
    git_blob,
    read_sources,
)


def _synthetic_pins(tmp_path: Path) -> tuple[dict, dict[str, bytes]]:
    pins: dict[str, tuple[str, str, str, str, str]] = {}
    contents: dict[str, bytes] = {}
    for name, (repo, commit, path, _blob, phrase) in SOURCE_PINS.items():
        data = f"# synthetic {name}\n{phrase}\n".encode()
        (tmp_path / f"{name}.md").write_bytes(data)
        pins[name] = (repo, commit, path, git_blob(data), phrase)
        contents[name] = data
    return pins, contents


def test_blob_hash_includes_git_header():
    assert git_blob(b"hello\n") == "ce013625030ba8dba906f756967f9e9ca394464a"


def test_synthetic_pinned_docs_classify_six_routes_deny_only(tmp_path, monkeypatch):
    pins, _ = _synthetic_pins(tmp_path)
    monkeypatch.setattr(route_mod, "SOURCE_PINS", pins)

    evidence = read_sources(tmp_path)
    assert set(evidence) == set(pins)
    for name, item in evidence.items():
        assert item["gitBlob"] == pins[name][3]
        assert item["runtimeAttested"] is False
        assert len(item["sha256"]) == 64

    decision = classify(evidence)
    assert {r["route"]: r["status"] for r in decision["routes"]} == {
        "ISO45_CUSTOM_GPT_4_6": "INCOMPATIBLE_ROUTE",
        "ISO45_AUTOMATIC_WINDOWS": "BLOCKED_BY_SAFETY_CONTRACT",
        "LEGACY_BLIVET": "BLOCKED_BY_SAFETY_CONTRACT",
        "BOOTC_TO_DISK": "INCOMPATIBLE_ROUTE",
        "BOOTC_TO_EXISTING_ROOT": "INCOMPATIBLE_ROUTE",
        "BOOTC_TO_FILESYSTEM": "BLOCKED_BY_SAFETY_CONTRACT",
    }
    assert decision["guestAuthenticated"] is False
    assert decision["anacondaDbusObserved"] is False
    assert decision["bootcRuntimeProven"] is False
    assert all(decision[k] is False for k in NO_WRITE)
    for route in decision["routes"]:
        assert route["nativeWriteSetObserved"] is False
        assert route["windowsPreservationProven"] is False
        assert route["bazziteRuntimeCompatibilityProven"] is False
        assert all(route[k] is False for k in NO_WRITE)


@pytest.mark.parametrize("name", list(SOURCE_PINS))
def test_tampered_source_bytes_refused(tmp_path, monkeypatch, name):
    pins, _ = _synthetic_pins(tmp_path)
    monkeypatch.setattr(route_mod, "SOURCE_PINS", pins)
    target = tmp_path / f"{name}.md"
    target.write_bytes(target.read_bytes() + b"\nattacker")
    with pytest.raises(Refusal, match="Changed official Git blob"):
        read_sources(tmp_path)


def test_extra_missing_symlink_and_hardlink_sources_refused(tmp_path, monkeypatch):
    pins, _ = _synthetic_pins(tmp_path)
    monkeypatch.setattr(route_mod, "SOURCE_PINS", pins)

    extra = tmp_path / "unknown.md"
    extra.write_text("unexpected", encoding="utf-8")
    with pytest.raises(Refusal, match="Unexpected or absent"):
        read_sources(tmp_path)
    extra.unlink()

    modern = tmp_path / "modern.md"
    saved = modern.read_bytes()
    modern.unlink()
    with pytest.raises(Refusal, match="Unexpected or absent"):
        read_sources(tmp_path)

    real = tmp_path.parent / "outside-modern.md"
    real.write_bytes(saved)
    modern.symlink_to(real)
    with pytest.raises(Refusal, match="Symlink"):
        read_sources(tmp_path)
    modern.unlink()

    os.link(real, modern)
    with pytest.raises(Refusal, match="FOREIGN_OR_UNBOUNDED"):
        read_sources(tmp_path)


def test_mismatched_commit_or_forged_attestation_rejected(tmp_path, monkeypatch):
    pins, _ = _synthetic_pins(tmp_path)
    monkeypatch.setattr(route_mod, "SOURCE_PINS", pins)
    evidence = read_sources(tmp_path)

    forged = copy.deepcopy(evidence)
    forged["to-filesystem"]["commit"] = "0" * 40
    with pytest.raises(Refusal, match="Substituted"):
        classify(forged)

    forged = copy.deepcopy(evidence)
    forged["modern"]["runtimeAttested"] = True
    with pytest.raises(Refusal, match="forged"):
        classify(forged)


def test_invalid_source_cli_exit_3(tmp_path):
    script = ROOT / "auto_tests" / "bazzite_native_route_readback.py"
    call = subprocess.run(
        [sys.executable, "-B", str(script), "--sources-dir", str(tmp_path)],
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )
    assert call.returncode == 3
    assert "REFUSED_SOURCE" in call.stderr


def test_strict_type_subclasses_rejected(tmp_path, monkeypatch):
    class DictSub(dict):
        pass

    class StrSub(str):
        pass

    pins, _ = _synthetic_pins(tmp_path)
    monkeypatch.setattr(route_mod, "SOURCE_PINS", pins)
    evidence = read_sources(tmp_path)

    with pytest.raises(Refusal, match="Missing official sources"):
        classify(DictSub(evidence))

    bad_item = copy.deepcopy(evidence)
    bad_item["modern"] = DictSub(bad_item["modern"])
    with pytest.raises(Refusal, match="Substituted source"):
        classify(bad_item)

    bad_repo = copy.deepcopy(evidence)
    bad_repo["modern"]["repo"] = StrSub(bad_repo["modern"]["repo"])
    with pytest.raises(Refusal, match="Substituted source"):
        classify(bad_repo)
