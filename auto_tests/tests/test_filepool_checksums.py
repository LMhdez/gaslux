from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).parents[2]


def load_checksum_module():
    script = Path(__file__).parents[2] / "iso-tools" / "sync_filepool_checksums.py"
    spec = importlib.util.spec_from_file_location("sync_filepool_checksums", script)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def catalog(*, bios_hash: str = "0" * 64, uefi_hash: str = "1" * 64) -> dict:
    return {
        "schemaVersion": 1,
        "artifacts": {
            "miniIso": {
                "bios": {
                    "fileName": "gaslux-installer-bios.iso",
                    "url": "gaslux-installer-bios.iso",
                    "sha256": bios_hash,
                    "sizeBytes": 1,
                },
                "uefi": {
                    "fileName": "gaslux-installer-uefi.iso",
                    "url": "gaslux-installer-uefi.iso",
                    "sha256": uefi_hash,
                    "sizeBytes": 1,
                },
            }
        },
        "distributions": [{"id": "mint"}, {"id": "zorin"}],
    }


def test_checksum_sync_updates_only_supplied_artifact(tmp_path: Path) -> None:
    module = load_checksum_module()
    metadata = tmp_path / "catalog.json"
    bios_iso = tmp_path / "gaslux-installer-bios.iso"
    bios_iso.write_bytes(b"verified BIOS image")
    metadata.write_text(json.dumps(catalog()), encoding="utf-8")

    module.update_metadata(metadata, bios_iso, None)

    updated = json.loads(metadata.read_text(encoding="utf-8"))["artifacts"]["miniIso"]
    assert updated["bios"]["sha256"] == module.sha256(bios_iso)
    assert updated["bios"]["sizeBytes"] == bios_iso.stat().st_size
    assert updated["uefi"]["sha256"] == "1" * 64


def test_checksum_sync_generates_metadata_without_mutating_template(tmp_path: Path) -> None:
    module = load_checksum_module()
    template = tmp_path / "template.json"
    metadata = tmp_path / "runtime" / "catalog.json"
    uefi_iso = tmp_path / "gaslux-installer-uefi.iso"
    uefi_iso.write_bytes(b"verified UEFI image")
    original = json.dumps(catalog())
    template.write_text(original, encoding="utf-8")

    module.update_metadata(metadata, None, uefi_iso, template_path=template)

    assert template.read_text(encoding="utf-8") == original
    mini_iso = json.loads(metadata.read_text(encoding="utf-8"))["artifacts"]["miniIso"]
    assert mini_iso["bios"]["sha256"] == "0" * 64
    assert mini_iso["uefi"]["sha256"] == module.sha256(uefi_iso)


def test_partial_checksum_sync_preserves_other_runtime_firmware_hash(tmp_path: Path) -> None:
    module = load_checksum_module()
    template = tmp_path / "template.json"
    metadata = tmp_path / "runtime" / "catalog.json"
    bios_iso = tmp_path / "gaslux-installer-bios.iso"
    bios_iso.write_bytes(b"new BIOS image")
    template.write_text(json.dumps(catalog()), encoding="utf-8")
    metadata.parent.mkdir(parents=True)
    metadata.write_text(
        json.dumps(catalog(bios_hash="2" * 64, uefi_hash="f" * 64)), encoding="utf-8"
    )

    module.update_metadata(metadata, bios_iso, None, template_path=template)

    mini_iso = json.loads(metadata.read_text(encoding="utf-8"))["artifacts"]["miniIso"]
    assert mini_iso["bios"]["sha256"] == module.sha256(bios_iso)
    assert mini_iso["uefi"]["sha256"] == "f" * 64


@pytest.mark.parametrize("first", ["bios", "uefi"])
@pytest.mark.parametrize("has_legacy", [False, True])
def test_generated_catalogue_waits_for_both_branded_builds(
    tmp_path: Path, first: str, has_legacy: bool
) -> None:
    module = load_checksum_module()
    template = module.DEFAULT_TEMPLATE
    original = template.read_bytes()
    signature_path = template.with_name("catalog.json.sig")
    signature = signature_path.read_bytes()
    metadata = tmp_path / "catalog.json"
    historical = json.loads(original)["artifacts"]
    if has_legacy:
        metadata.write_bytes(original)
    paths = {}
    for firmware in ("bios", "uefi"):
        output_dir = tmp_path / firmware
        output_dir.mkdir()
        paths[firmware] = output_dir / f"gaslux-installer-{firmware}.iso"

    def build(firmware: str, payload: bytes) -> None:
        paths[firmware].write_bytes(payload)
        module.update_metadata(
            metadata,
            paths["bios"] if firmware == "bios" else None,
            paths["uefi"] if firmware == "uefi" else None,
            template_path=template,
        )

    build(first, b"first branded build")
    if has_legacy:
        assert metadata.read_bytes() == original
    else:
        assert not metadata.exists()

    second = "uefi" if first == "bios" else "bios"
    build(second, b"second branded build")

    completed = json.loads(metadata.read_bytes())["artifacts"]
    for firmware, path in paths.items():
        assert completed["miniIso"][firmware] == {
            "fileName": path.name,
            "url": path.name,
            "sha256": module.sha256(path),
            "sizeBytes": path.stat().st_size,
        }
    assert completed["wpf"] == historical["wpf"]

    build(first, b"rebuilt first firmware")
    rebuilt = json.loads(metadata.read_bytes())["artifacts"]["miniIso"]
    assert rebuilt[first]["sha256"] == module.sha256(paths[first])
    assert rebuilt[first]["sha256"] != completed["miniIso"][first]["sha256"]
    assert rebuilt[second] == completed["miniIso"][second]

    published = metadata.read_bytes()
    paths[second].unlink()
    build(first, b"another incomplete build")
    assert metadata.read_bytes() == published
    assert template.read_bytes() == original
    assert signature_path.read_bytes() == signature


def test_signed_catalog_fixture_matches_the_served_catalog() -> None:
    fixture = REPO_ROOT / "Libertix.Tests" / "TestData"
    served = REPO_ROOT / "auto_tests" / "app" / "filepool"

    assert (fixture / "catalog.json").read_bytes() == (served / "catalog.json").read_bytes()
    assert (fixture / "catalog.json.sig").read_bytes() == (served / "catalog.json.sig").read_bytes()


def test_every_catalog_grub_icon_is_packaged_in_the_shared_theme() -> None:
    catalog = json.loads((REPO_ROOT / "release-config.json").read_text(encoding="utf-8"))[
        "distributions"
    ]

    assert {"mint", "zorin"} <= {entry["id"] for entry in catalog}
    for entry in catalog:
        assert (REPO_ROOT / "assets/grub-theme/icons" / f"{entry['grubIcon']}.png").is_file()
