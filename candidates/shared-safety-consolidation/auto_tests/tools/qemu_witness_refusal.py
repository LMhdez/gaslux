"""Offline #269 witness-claim parser; checksums are not authentication."""

from __future__ import annotations

import hashlib
import json
import re

_GUID = re.compile(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\Z")
_HEX = re.compile(r"[0-9a-f]{64}\Z")
_MAX_BYTES = 65536


class WitnessRefused(ValueError):
    """Untrusted witness is missing, malformed or inconsistent."""


def _unique(pairs: list[tuple[str, object]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise WitnessRefused("duplicate witness field")
        result[key] = value
    return result


def parse_artifact(payload: bytes, sidecar: bytes, name: str) -> dict:
    if (
        type(payload) is not bytes
        or not 0 < len(payload) <= _MAX_BYTES
        or type(sidecar) is not bytes
        or len(sidecar) > _MAX_BYTES
        or not isinstance(name, str)
        or not re.fullmatch(r"[a-zA-Z0-9_.-]+", name)
    ):
        raise WitnessRefused("invalid artifact")
    expected = f"{hashlib.sha256(payload).hexdigest()}  {name}\n".encode("ascii")
    if sidecar != expected:
        raise WitnessRefused("artifact digest mismatch")
    try:
        value = json.loads(payload, object_pairs_hook=_unique)
    except (ValueError, UnicodeDecodeError) as error:
        raise WitnessRefused("invalid artifact JSON") from error
    if type(value) is not dict:
        raise WitnessRefused("artifact is not an object")
    return value


def assess_claims(
    guest: dict,
    child: dict,
    *,
    expected_guest_guid: str | None,
    transaction_id: str | None = None,
    vm_id: str | None = None,
    nonce: str | None = None,
) -> dict:
    """Validate historical claim shape, then always refuse writer authority."""
    if type(guest) is not dict or type(child) is not dict:
        raise WitnessRefused("invalid witness")
    gpt = guest.get("guestGpt")
    if (
        type(gpt) is not dict
        or gpt.get("primaryAndBackupGptCrcVerified") is not True
        or gpt.get("diskWritePerformed") is not False
        or gpt.get("distinstExecutionAuthorized") is not False
        or guest.get("nativeInstallationExecuted") is not False
        or type(gpt.get("diskGuid")) is not str
        or _GUID.fullmatch(gpt["diskGuid"]) is None
    ):
        raise WitnessRefused("invalid guest claim")
    for key, expected in (
        ("childCreatedThenDiscardedWithoutWrite", True),
        ("distinstExecutionAuthorized", False),
        ("authenticatedNativeInstallHandoffVerified", False),
        ("productionInstallationAuthorized", False),
    ):
        if child.get(key) is not expected:
            raise WitnessRefused("invalid child claim")
    for key in ("snapshotOfGenuineWindowsParentSha256", "snapshotOfSixGptWindowsStageSha256"):
        if type(child.get(key)) is not str or _HEX.fullmatch(child[key]) is None:
            raise WitnessRefused("invalid parent digest claim")
    if type(transaction_id) is not str or re.fullmatch(r"[0-9a-f]{32}", transaction_id) is None:
        reason = "transaction missing or invalid"
    elif type(vm_id) is not str or len(vm_id) < 16:
        reason = "VM identity missing or invalid"
    elif type(nonce) is not str or len(nonce) < 32:
        reason = "freshness challenge missing or invalid"
    elif gpt["diskGuid"] != expected_guest_guid:
        reason = "guest disk GUID mismatch"
    else:
        reason = "missing independently authenticated host/guest/plan/transaction binding"
    return {
        "decision": "DENY_NO_WRITER",
        "reason": reason,
        "guestDiskGuidClaimed": gpt["diskGuid"],
        "hostGuestAuthenticatedBySafety": False,
        "writerCalled": False,
    }
