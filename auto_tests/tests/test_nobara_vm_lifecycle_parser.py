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
