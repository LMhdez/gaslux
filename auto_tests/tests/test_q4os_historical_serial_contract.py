"""Synthetic serial classification, without a QEMU process or guest input."""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from q4os_historical_serial_contract import (  # noqa: E402
    WindowsDvdRefusal,
    inspect_serial_for_boot_prompt,
)


def test_windows_ovmf_cd_prompt_detected():
    raw = b"\x1b[01;01HPress any key to boot from CD or DVD......"
    assert inspect_serial_for_boot_prompt(raw) == "prompt"


@pytest.mark.parametrize(
    "raw",
    [
        b"BdsDxe: failed to start Boot0001",
        b"UEFI Interactive Shell v2.2",
        b"Press any key to boot from CD or DVD......UEFI Interactive Shell",
    ],
)
def test_efi_shell_or_boot_timeout_never_count_as_windows_install(raw):
    with pytest.raises(WindowsDvdRefusal):
        inspect_serial_for_boot_prompt(raw)


def test_no_prompt_is_pending():
    assert inspect_serial_for_boot_prompt(b"BdsDxe: loading Boot0001") == "pending"
