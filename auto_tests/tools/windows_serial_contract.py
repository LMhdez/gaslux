"""Offline Windows serial/HMP parsing; input remains an untrusted claim.

Derived from #217 b46e375b12940bfb525068895f279b78b6908cd4. This module
opens no socket or device and cannot establish guest boot or send input.
"""

from __future__ import annotations

import re
from collections.abc import Callable

MAX_TOKEN_BYTES = 256
MAX_SERIAL_BYTES = 32 * 1024 * 1024
MAX_HMP_BYTES = 65536
FAILURE = b"GASLUX_WINDOWS_X64_FIRSTBOOT_FAIL"
TOKENS = frozenset(
    {
        b"GASLUX_WINDOWS_X64_BOOT_PRODUCTTYPE=1",
        b"GASLUX_WINDOWS_X64_GPT_ESP_COUNT=1",
        b"GASLUX_WINDOWS_X64_RECOVERY_GPT_COUNT=1",
        b"GASLUX_WINDOWS_X64_WINRE_ENABLED=1",
        b"GASLUX_WINDOWS_X64_BCD_ENUMERATED=1",
        b"GASLUX_WINDOWS_X64_BOOT_BUILD=19045",
        b"GASLUX_WINDOWS_X64_BOOT_BUILD=26300",
        b"GASLUX_WINDOWS_X64_REAL_CLIENT_FIRSTBOOT=win10_22h2_en_us_x64",
        b"GASLUX_WINDOWS_X64_REAL_CLIENT_FIRSTBOOT=win11_26h2_en_us_x64",
    }
)
DVD_START = re.compile(rb'BdsDxe: starting Boot[0-9A-Fa-f]{4} "UEFI QEMU DVD-ROM')
BOOT_MANAGER_START = re.compile(rb'BdsDxe: starting Boot[0-9A-Fa-f]{4} "Windows Boot Manager"')
FIRMWARE_CARRY = 96


class SerialContractError(ValueError):
    """Malformed or incomplete untrusted diagnostic input."""


def hmp_reply(read: Callable[[int], bytes], *, banner: bool) -> bytes:
    """Consume a bounded prompt-terminated reply; this is not boot evidence."""
    data = bytearray()
    while len(data) < MAX_HMP_BYTES:
        part = read(min(8192, MAX_HMP_BYTES - len(data)))
        if not isinstance(part, bytes) or not part:
            raise SerialContractError("HMP disconnected before complete reply")
        if len(part) > MAX_HMP_BYTES - len(data):
            raise SerialContractError("HMP reply exceeded limit")
        data.extend(part)
        if data.endswith(b"(qemu) ") and b"\n" in data:
            if banner and b"QEMU" not in data:
                raise SerialContractError("unexpected HMP banner")
            return bytes(data)
    raise SerialContractError("HMP reply exceeded limit")


def check_hmp_command_reply(reply: bytes) -> None:
    if not reply.endswith(b"(qemu) ") or b"\n" not in reply:
        raise SerialContractError("incomplete HMP reply")
    if any(error in reply.lower() for error in (b"unknown command", b"error:", b"could not")):
        raise SerialContractError("HMP command refused")


def scan_firmware(
    chunk: bytes, carry: bytes = b"", *, boot_manager: bool = False
) -> tuple[int, bytes]:
    if len(carry) > FIRMWARE_CARRY:
        raise SerialContractError("invalid firmware scanner state")
    data = carry + chunk
    pattern = BOOT_MANAGER_START if boot_manager else DVD_START
    count = sum(match.end() > len(carry) for match in pattern.finditer(data))
    return count, data[-FIRMWARE_CARRY:]


def scan_serial(
    chunk: bytes, *, offset: int = 0, carry: bytes = b"", discarding: bool = False
) -> tuple[set[bytes], int, bytes, bool]:
    """Scan delimited guest claims without opening or trusting a COM port."""
    if (
        type(offset) is not int
        or offset < 0
        or offset + len(chunk) > MAX_SERIAL_BYTES
        or len(carry) > MAX_TOKEN_BYTES
        or (discarding and carry)
    ):
        raise SerialContractError("invalid or oversized serial scanner state")
    end = offset + len(chunk)
    if discarding:
        delimiter = re.search(rb"\s+", chunk)
        if delimiter is None:
            return set(), end, b"", True
        chunk = chunk[delimiter.end() :]
    found: set[bytes] = set()
    data = carry + chunk
    pos = 0
    for delimiter in re.finditer(rb"\s+", data):
        token = data[pos : delimiter.start()]
        if token.startswith(FAILURE):
            found.add(FAILURE)
        elif token in TOKENS:
            found.add(token)
        pos = delimiter.end()
    carry = data[pos:]
    discarding = len(carry) > MAX_TOKEN_BYTES
    if discarding:
        if carry.startswith(FAILURE):
            found.add(FAILURE)
        carry = b""
    return found, end, carry, discarding
