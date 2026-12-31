#!/usr/bin/env python3
"""Generate a runtime catalog with hashes from built mini-ISO images."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import tempfile
from pathlib import Path

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_TEMPLATE = REPOSITORY_ROOT / "auto_tests" / "app" / "filepool" / "catalog.json"
DEFAULT_METADATA = REPOSITORY_ROOT / "auto_tests" / "runtime" / "filepool" / "catalog.json"
RUNTIME_ISO_NAMES = {
    "bios": "gaslux-installer-bios.iso",
    "uefi": "gaslux-installer-uefi.iso",
}


def load_catalog(path: Path) -> dict[str, object]:
    source = json.loads(path.read_text(encoding="utf-8"))
    if (
        not isinstance(source, dict)
        or set(source) != {"schemaVersion", "artifacts", "distributions"}
        or source.get("schemaVersion") != 1
        or not isinstance(source.get("artifacts"), dict)
        or not isinstance(source.get("distributions"), list)
        or not source["distributions"]
    ):
        raise ValueError("Catalog must contain schemaVersion, artifacts and distributions.")
    return source


def sha256(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def runtime_iso_inputs(
    state_path: Path, bios_iso: Path | None, uefi_iso: Path | None
) -> tuple[dict[str, Path], dict[str, str]]:
    try:
        saved_state = json.loads(state_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        saved_state = {}
    previous = {
        key: value
        for key, value in saved_state.items()
        if key in RUNTIME_ISO_NAMES and isinstance(value, str)
    } if isinstance(saved_state, dict) else {}

    supplied = {"bios": bios_iso, "uefi": uefi_iso}
    inputs = {}
    for firmware, name in RUNTIME_ISO_NAMES.items():
        artifact = supplied[firmware]
        if artifact is not None:
            inputs[firmware] = artifact
            continue
        saved = previous.get(firmware)
        candidates = [Path(saved)] if isinstance(saved, str) else []
        candidates.extend(path.parent / name for path in supplied.values() if path is not None)
        for candidate in candidates:
            if candidate.name == name and candidate.is_file():
                inputs[firmware] = candidate
                break
    return inputs, previous


def update_metadata(
    metadata_path: Path,
    bios_iso: Path | None,
    uefi_iso: Path | None,
    *,
    template_path: Path | None = None,
) -> None:
    catalog = load_catalog(template_path or metadata_path)
    from_signed_fixture = (
        template_path is not None and template_path.resolve() == DEFAULT_TEMPLATE
    )
    state_path = metadata_path.with_name(f".{metadata_path.name}.inputs")
    if from_signed_fixture:
        inputs, previous = runtime_iso_inputs(state_path, bios_iso, uefi_iso)
        bios_iso, uefi_iso = inputs.get("bios"), inputs.get("uefi")

    existing_catalog: dict[str, object] | None = None
    if not from_signed_fixture and template_path is not None and metadata_path.is_file():
        try:
            existing_catalog = load_catalog(metadata_path)
        except (OSError, ValueError, json.JSONDecodeError):
            existing_catalog = None

    artifacts = catalog.get("artifacts")
    if not isinstance(artifacts, dict) or not isinstance(artifacts.get("miniIso"), dict):
        raise ValueError("Catalog artifacts must define miniIso.bios and miniIso.uefi.")
    mini_iso = artifacts["miniIso"]
    assert isinstance(mini_iso, dict)

    updates = (("bios", bios_iso), ("uefi", uefi_iso))
    for key, artifact in updates:
        entry = mini_iso.get(key)
        if not isinstance(entry, dict):
            raise ValueError(f"Catalog miniIso.{key} metadata is missing.")
        expected_name = RUNTIME_ISO_NAMES[key] if from_signed_fixture else entry.get("fileName")
        if artifact is None:
            if existing_catalog is not None:
                existing_artifacts = existing_catalog.get("artifacts")
                existing_mini_iso = (
                    existing_artifacts.get("miniIso")
                    if isinstance(existing_artifacts, dict)
                    else None
                )
                existing_entry = (
                    existing_mini_iso.get(key) if isinstance(existing_mini_iso, dict) else None
                )
                if (
                    isinstance(existing_entry, dict)
                    and existing_entry.get("fileName") == expected_name
                ):
                    mini_iso[key] = existing_entry
            continue
        artifact = artifact.resolve(strict=True)
        if expected_name != artifact.name:
            raise ValueError(
                f"Catalog miniIso.{key} expects {expected_name}, not {artifact.name}."
            )
        entry["fileName"] = entry["url"] = artifact.name
        entry["sha256"] = sha256(artifact)
        entry["sizeBytes"] = artifact.stat().st_size

    if from_signed_fixture:
        # Keep the input state separate from the catalogue served by the runtime filepool.
        state = previous | {firmware: str(path.resolve()) for firmware, path in inputs.items()}
        if state != previous:
            write_json(state_path, state)
        if len(inputs) != len(RUNTIME_ISO_NAMES):
            return
    write_json(metadata_path, catalog)


def write_json(path: Path, data: dict[str, object]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    # Readers must see either the previous complete catalogue or the new one.
    with tempfile.NamedTemporaryFile(
        mode="w",
        encoding="utf-8",
        dir=path.parent,
        prefix=f".{path.name}.",
        suffix=".tmp",
        delete=False,
    ) as temporary:
        json.dump(data, temporary, ensure_ascii=False, indent=2)
        temporary.write("\n")
        temporary.flush()
        os.fsync(temporary.fileno())
        temporary_path = Path(temporary.name)
    try:
        os.replace(temporary_path, path)
    finally:
        temporary_path.unlink(missing_ok=True)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--metadata", type=Path, default=DEFAULT_METADATA)
    parser.add_argument("--template", type=Path, default=DEFAULT_TEMPLATE)
    parser.add_argument("--bios", type=Path)
    parser.add_argument("--uefi", type=Path)
    args = parser.parse_args()
    if args.bios is None and args.uefi is None:
        parser.error("at least one of --bios or --uefi is required")
    return args


def main() -> None:
    args = parse_args()
    update_metadata(
        args.metadata,
        args.bios,
        args.uefi,
        template_path=args.template,
    )


if __name__ == "__main__":
    main()
