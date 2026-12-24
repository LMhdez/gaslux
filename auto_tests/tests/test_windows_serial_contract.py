"""Synthetic-only coverage of #217 serial and HMP parsing."""

import pytest
from auto_tests.tools import windows_serial_contract as serial


def test_fragmented_hmp_reply_requires_complete_prompt():
    parts = iter([b"QEMU monitor\r\n", b"(qemu)", b" "])
    assert serial.hmp_reply(lambda size: next(parts), banner=True).endswith(b"(qemu) ")
    parts = iter([b"progress (qemu) not a terminal prompt", b""])
    with pytest.raises(serial.SerialContractError):
        serial.hmp_reply(lambda size: next(parts), banner=False)


def test_hmp_error_and_size_are_refused():
    with pytest.raises(serial.SerialContractError):
        serial.check_hmp_command_reply(b"error: invalid\r\n(qemu) ")
    with pytest.raises(serial.SerialContractError):
        serial.hmp_reply(lambda size: b"x" * size, banner=False)


def test_firmware_markers_across_chunks_and_large_gap():
    marker = b'BdsDxe: starting Boot00AF "UEFI QEMU DVD-ROM'
    count, carry = serial.scan_firmware(marker[:17])
    assert count == 0
    count, carry = serial.scan_firmware(marker[17:] + b"x" * 500_000, carry)
    assert count == 1
    count, _ = serial.scan_firmware(marker, carry)
    assert count == 1


def test_delimited_serial_claims_and_oversized_suffix():
    token = b"GASLUX_WINDOWS_X64_BOOT_BUILD=19045"
    found, offset, carry, discarding = serial.scan_serial(token[:10])
    assert not found
    found, offset, carry, discarding = serial.scan_serial(
        token[10:] + b"\n", offset=offset, carry=carry, discarding=discarding
    )
    assert found == {token}
    found, offset, carry, discarding = serial.scan_serial(
        b"x" * 257, offset=offset, carry=carry, discarding=discarding
    )
    assert discarding
    found, _, _, _ = serial.scan_serial(
        token + b" ", offset=offset, carry=carry, discarding=discarding
    )
    assert not found


def test_serial_size_and_failure_claim():
    with pytest.raises(serial.SerialContractError):
        serial.scan_serial(b"x", offset=serial.MAX_SERIAL_BYTES)
    found, _, _, _ = serial.scan_serial(serial.FAILURE + b"=disk\n")
    assert found == {serial.FAILURE}
