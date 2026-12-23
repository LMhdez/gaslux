"""Tests for strict VM lifecycle receipt parsing (N08 negative controls)."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

TOOLS_DIR = Path(__file__).resolve().parents[1] / "tools"
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

from gaslux_nobara_vm_lifecycle import LifecycleReceiptError, parse_phase_receipt  # noqa: E402

ROOT_UUID = "12345678-1234-1234-1234-123456789abc"
BOOT_ID_1 = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
BOOT_ID_2 = "11111111-2222-3333-4444-555555555555"


def test_parse_phase_receipt_rejects_command_echo():
    echoed = (
        'echo "GASLUX_RECEIPT_FIRST_BOOT_OS_ID=nobara"\n'
        'echo "GASLUX_RECEIPT_FIRST_BOOT_RC=0"\n'
    )
    with pytest.raises(LifecycleReceiptError):
        parse_phase_receipt(echoed, phase="FIRST_BOOT")


def test_parse_phase_receipt_rejects_live_root_and_identical_boot_id():
    live_root_log = (
        "GASLUX_RECEIPT_FIRST_BOOT_OS_ID=nobara\n"
        "GASLUX_RECEIPT_FIRST_BOOT_ROOT_SRC=/dev/mapper/live-rw\n"
        "GASLUX_RECEIPT_FIRST_BOOT_ROOT_FSTYPE=ext4\n"
        f"GASLUX_RECEIPT_FIRST_BOOT_ROOT_UUID={ROOT_UUID}\n"
        f"GASLUX_RECEIPT_FIRST_BOOT_BOOT_ID={BOOT_ID_1}\n"
        "GASLUX_RECEIPT_FIRST_BOOT_RC=0\n"
    )
    with pytest.raises(LifecycleReceiptError, match="non-installed root"):
        parse_phase_receipt(live_root_log, phase="FIRST_BOOT")

    same_boot_id_log = (
        "GASLUX_RECEIPT_POST_UPDATE_REBOOT_OS_ID=nobara\n"
        "GASLUX_RECEIPT_POST_UPDATE_REBOOT_ROOT_SRC=/dev/vda4\n"
        "GASLUX_RECEIPT_POST_UPDATE_REBOOT_ROOT_FSTYPE=ext4\n"
        f"GASLUX_RECEIPT_POST_UPDATE_REBOOT_ROOT_UUID={ROOT_UUID}\n"
        f"GASLUX_RECEIPT_POST_UPDATE_REBOOT_BOOT_ID={BOOT_ID_1}\n"
        "GASLUX_RECEIPT_POST_UPDATE_REBOOT_RC=0\n"
    )
    with pytest.raises(LifecycleReceiptError, match="did not change across reboot"):
        parse_phase_receipt(
            same_boot_id_log,
            phase="POST_UPDATE_REBOOT",
            expected_root_uuid=ROOT_UUID,
            previous_boot_id=BOOT_ID_1,
        )


def test_parse_phase_receipt_accepts_valid_installed_boot_and_reboot():
    first_boot_log = (
        "GASLUX_RECEIPT_FIRST_BOOT_OS_ID=nobara\n"
        "GASLUX_RECEIPT_FIRST_BOOT_ROOT_SRC=/dev/vda4\n"
        "GASLUX_RECEIPT_FIRST_BOOT_ROOT_FSTYPE=ext4\n"
        f"GASLUX_RECEIPT_FIRST_BOOT_ROOT_UUID={ROOT_UUID}\n"
        f"GASLUX_RECEIPT_FIRST_BOOT_BOOT_ID={BOOT_ID_1}\n"
        "GASLUX_RECEIPT_FIRST_BOOT_RC=0\n"
    )
    r1 = parse_phase_receipt(first_boot_log, phase="FIRST_BOOT")
    assert r1["BOOT_ID"] == BOOT_ID_1

    reboot_log = (
        "GASLUX_RECEIPT_POST_UPDATE_REBOOT_OS_ID=nobara\n"
        "GASLUX_RECEIPT_POST_UPDATE_REBOOT_ROOT_SRC=/dev/vda4\n"
        "GASLUX_RECEIPT_POST_UPDATE_REBOOT_ROOT_FSTYPE=ext4\n"
        f"GASLUX_RECEIPT_POST_UPDATE_REBOOT_ROOT_UUID={ROOT_UUID}\n"
        f"GASLUX_RECEIPT_POST_UPDATE_REBOOT_BOOT_ID={BOOT_ID_2}\n"
        "GASLUX_RECEIPT_POST_UPDATE_REBOOT_RC=0\n"
    )
    r2 = parse_phase_receipt(
        reboot_log,
        phase="POST_UPDATE_REBOOT",
        expected_root_uuid=ROOT_UUID,
        previous_boot_id=BOOT_ID_1,
    )
    assert r2["BOOT_ID"] == BOOT_ID_2


def test_disposable_plan_and_state_pass_real_validators(tmp_path: Path):
    import json
    import os
    import shutil
    import subprocess

    from gaslux_nobara_vm_lifecycle import (
        ASSETS_LIVE,
        NOBARA_PINNED_SHA256,
        REPO_ROOT,
        build_disposable_plan_and_state,
    )

    gib = 1024**3
    plan, state = build_disposable_plan_and_state(
        iso_name="Nobara-44-Desktop-2026-12-11.iso",
        iso_sha256=NOBARA_PINNED_SHA256,
        disk_guid="11111111-2222-3333-4444-555555555555",
        disk_bytes=35 * gib,
        esp_off=2048 * 512,
        esp_sz=256 * 1024 * 1024,
        win_off=2097152 * 512,
        win_orig_sz=33 * gib,
        rec_off=71303168 * 512,
        rec_sz=64 * 1024 * 1024,
        stg_off=4194304 * 512,
        stg_sz=8 * gib,
        final_sz=32 * gib,
    )
    assert plan["locale"]["timezone"] == "Etc/UTC"
    assert plan["distribution"]["id"] == "nobara"
    assert plan["disk"]["installer"]["stagingSizeBytes"] == 8 * gib
    assert plan["disk"]["installer"]["finalSizeBytes"] == 32 * gib

    # Stage an isolated seed-like directory matching _create_seed_and_live_boot_media().
    staged = tmp_path / "live"
    (staged / "schemas").mkdir(parents=True)
    for item in ASSETS_LIVE.iterdir():
        if item.is_file():
            shutil.copy2(item, staged / item.name)
    for schema_name in ("installation-plan.schema.json", "installation-state.schema.json"):
        shutil.copy2(REPO_ROOT / "schemas" / schema_name, staged / "schemas" / schema_name)
    shutil.copy2(
        REPO_ROOT / "Scripts" / "config" / "Libertix.InstallationPolicy.json",
        staged / "Libertix.InstallationPolicy.json",
    )

    plan_file = tmp_path / "installation-plan.json"
    state_file = tmp_path / "installation-state.json"
    plan_file.write_text(json.dumps(plan, indent=2), encoding="utf-8")
    state_file.write_text(json.dumps(state, indent=2), encoding="utf-8")

    env = os.environ.copy()
    env["GASLUX_EXPERIMENTAL_NOBARA_BACKEND"] = "1"
    subprocess.run(
        [sys.executable, str(staged / "libertix-installation-plan.py"), "validate", str(plan_file)],
        check=True,
        env=env,
    )
    subprocess.run(
        [
            sys.executable,
            str(staged / "libertix-installation-state.py"),
            "validate",
            str(state_file),
        ],
        check=True,
    )

    # Negative: Nobara plan without experimental gate must fail closed.
    env_no_gate = os.environ.copy()
    env_no_gate.pop("GASLUX_EXPERIMENTAL_NOBARA_BACKEND", None)
    res_no_gate = subprocess.run(
        [sys.executable, str(staged / "libertix-installation-plan.py"), "validate", str(plan_file)],
        check=False,
        env=env_no_gate,
        capture_output=True,
        text=True,
    )
    assert res_no_gate.returncode != 0

    # Negative: Out-of-order completedSteps must fail closed.
    bad_state = dict(state)
    bad_state["completedSteps"] = ["windows.preflight-verified", "windows.recovery-armed"]
    bad_state_file = tmp_path / "bad-state.json"
    bad_state_file.write_text(json.dumps(bad_state, indent=2), encoding="utf-8")
    res_bad_state = subprocess.run(
        [
            sys.executable,
            str(staged / "libertix-installation-state.py"),
            "validate",
            str(bad_state_file),
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    assert res_bad_state.returncode != 0

    # Negative: Missing policy file in staged seed must fail closed.
    (staged / "Libertix.InstallationPolicy.json").unlink()
    res_no_policy = subprocess.run(
        [sys.executable, str(staged / "libertix-installation-plan.py"), "validate", str(plan_file)],
        check=False,
        env=env,
        capture_output=True,
        text=True,
    )
    assert res_no_policy.returncode != 0


def test_parse_phase_receipt_rejects_duplicate_keys():
    from gaslux_nobara_vm_lifecycle import LifecycleReceiptError, parse_phase_receipt

    dup_log = (
        "GASLUX_RECEIPT_INSTALL_RC=0\n"
        "GASLUX_RECEIPT_INSTALL_RC=1\n"
    )
    with pytest.raises(LifecycleReceiptError, match="duplicate receipt key"):
        parse_phase_receipt(dup_log, phase="INSTALL")


def test_preflight_runner_environment_rejects_missing_tool(monkeypatch, tmp_path: Path):
    from gaslux_nobara_vm_lifecycle import preflight_runner_environment

    monkeypatch.setattr("shutil.which", lambda _name: None)
    with pytest.raises(SystemExit, match="Missing required host tools"):
        preflight_runner_environment(tmp_path)

