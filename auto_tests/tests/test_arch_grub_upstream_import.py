"""Offline tests for Arch/GRUB maintenance helpers imported from nixopsec/libertix."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
ARCH_FAMILY = ROOT / "assets/live/libertix-arch-family.sh"
ARCH_TARGET = ROOT / "assets/live/configure-target-arch.sh"
GRUB_MAINT = ROOT / "assets/live/libertix-grub-maintenance.sh"


@pytest.mark.parametrize("script", [ARCH_FAMILY, ARCH_TARGET, GRUB_MAINT])
def test_imported_arch_scripts_pass_bash_syntax_check(script: Path) -> None:
    assert script.is_file()
    res = subprocess.run(["bash", "-n", str(script)], capture_output=True, text=True)
    assert res.returncode == 0, res.stderr


def test_configure_target_arch_rejects_invalid_grub_resolution_and_missing_disk() -> None:
    res_bad_res = subprocess.run(
        [
            "bash",
            "-c",
            'set -e; source "$1"; GRUB_RESOLUTION="invalid"; configure_arch_grub',
            "--",
            str(ARCH_TARGET),
        ],
        capture_output=True,
        text=True,
    )
    assert res_bad_res.returncode != 0
    assert "Invalid GRUB resolution" in res_bad_res.stderr

    res_bad_disk = subprocess.run(
        [
            "bash",
            "-c",
            'set -e; source "$1"; LIBERTIX_FIRMWARE_MODE=bios '
            "WINDOWS_PART=/dev/nonexistent_gaslux; record_bios_grub_device",
            "--",
            str(ARCH_TARGET),
        ],
        capture_output=True,
        text=True,
    )
    assert res_bad_disk.returncode != 0
    assert "Cannot resolve the Windows disk" in res_bad_disk.stderr


def test_grub_maintenance_syncs_generators_and_runs_menu_in_isolated_temp(tmp_path: Path) -> None:
    grub_d = tmp_path / "grub.d"
    gen_dir = tmp_path / "generators"
    grub_d.mkdir()
    gen_dir.mkdir()
    (grub_d / "10_linux").write_text("#!/bin/sh\necho linux\n", encoding="utf-8")
    (grub_d / "10_linux").chmod(0o755)
    (grub_d / "30_uefi-firmware").write_text("#!/bin/sh\necho uefi\n", encoding="utf-8")
    (grub_d / "30_uefi-firmware").chmod(0o755)

    marker = tmp_path / "update-grub.called"
    fake_update = tmp_path / "update-grub"
    fake_update.write_text(f"#!/bin/sh\necho called > '{marker}'\n", encoding="utf-8")
    fake_update.chmod(0o755)

    plan = tmp_path / "installation-plan.json"
    plan.write_text(json.dumps({"firmware": "uefi"}), encoding="utf-8")
    log_file = tmp_path / "logs/boot-maintenance.log"

    env = dict(
        os.environ,
        LIBERTIX_GRUB_GENERATOR_DIRECTORY=str(gen_dir),
        LIBERTIX_GRUB_SCRIPTS=str(grub_d),
        LIBERTIX_PLAN_PATH=str(plan),
        LIBERTIX_UPDATE_GRUB=str(fake_update),
        LIBERTIX_BOOT_MAINTENANCE_LOG=str(log_file),
    )
    res = subprocess.run(
        ["bash", str(GRUB_MAINT), "all"],
        env=env,
        capture_output=True,
        text=True,
    )
    assert res.returncode == 0, res.stdout + res.stderr
    assert marker.is_file()
    assert (gen_dir / "10_linux").is_file()
    assert (gen_dir / "30_uefi-firmware").is_file()
    # Original scripts in /etc/grub.d are made non-executable to avoid duplicate entries.
    assert ((grub_d / "10_linux").stat().st_mode & 0o111) == 0


def test_grub_maintenance_fails_closed_on_invalid_plan_firmware(tmp_path: Path) -> None:
    grub_d = tmp_path / "grub.d"
    gen_dir = tmp_path / "generators"
    grub_d.mkdir()
    (grub_d / "10_linux").write_text("#!/bin/sh\necho linux\n", encoding="utf-8")
    (grub_d / "10_linux").chmod(0o755)

    fake_update = tmp_path / "update-grub"
    fake_update.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    fake_update.chmod(0o755)

    plan = tmp_path / "installation-plan.json"
    plan.write_text(json.dumps({"firmware": "invalid"}), encoding="utf-8")
    log_file = tmp_path / "logs/boot-maintenance.log"

    env = dict(
        os.environ,
        LIBERTIX_GRUB_GENERATOR_DIRECTORY=str(gen_dir),
        LIBERTIX_GRUB_SCRIPTS=str(grub_d),
        LIBERTIX_PLAN_PATH=str(plan),
        LIBERTIX_UPDATE_GRUB=str(fake_update),
        LIBERTIX_BOOT_MAINTENANCE_LOG=str(log_file),
    )
    res = subprocess.run(
        ["bash", str(GRUB_MAINT), "all"],
        env=env,
        capture_output=True,
        text=True,
    )
    assert res.returncode != 0
    assert "firmware is invalid" in res.stdout + res.stderr
