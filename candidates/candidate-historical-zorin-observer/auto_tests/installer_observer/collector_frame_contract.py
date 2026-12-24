"""Offline framing contracts from #341, #354 and #359.

All inputs and claimed identities are untrusted; matching bytes prove neither
guest execution nor origin. #341 expects the payload after the historical
newline-stripping reader; #354/#359 expect newline-terminated bytes. No socket,
guest launcher, transport-completeness proof or replay ledger exists.
"""

from __future__ import annotations

import re
import uuid
from dataclasses import dataclass

_HEX64 = re.compile(r"[0-9a-f]{64}\Z")
_HEX16 = re.compile(r"[0-9a-f]{16}\Z")
_LAB_SESSION = re.compile(r"[A-Za-z0-9_-]{8,80}\Z")
_UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\Z")
_KINDS = frozenset(("historical-341", "historical-354", "historical-359"))


class CollectorFrameRefused(ValueError):
    """Malformed or mismatched untrusted collector frame."""


def _require(condition: bool, code: str) -> None:
    if not condition:
        raise CollectorFrameRefused(code)


@dataclass(frozen=True)
class CollectorPins:
    kind: str
    session: str
    nonce: str
    collector_sha256: str
    transaction: str | None = None
    vm: str | None = None

    def __post_init__(self) -> None:
        _require(type(self.kind) is str and self.kind in _KINDS, "PROTOCOL_INVALID")
        _require(
            type(self.session) is str
            and bool(
                (_LAB_SESSION if self.kind == "historical-354" else _UUID).fullmatch(self.session)
            )
            and type(self.nonce) is str
            and bool(_HEX64.fullmatch(self.nonce))
            and type(self.collector_sha256) is str
            and bool(_HEX64.fullmatch(self.collector_sha256)),
            "PINS_INVALID",
        )
        if self.kind == "historical-359":
            _require(
                type(self.transaction) is str
                and bool(_UUID.fullmatch(self.transaction))
                and type(self.vm) is str
                and bool(_HEX16.fullmatch(self.vm)),
                "PINS_INVALID",
            )
        else:
            _require(self.transaction is None and self.vm is None, "PINS_INVALID")


def validate_frame(data: bytes, pins: CollectorPins) -> dict:
    """Validate a frame only; successful matching is explicitly not attestation."""
    _require(type(pins) is CollectorPins, "PINS_INVALID")
    maximum = 256 if pins.kind == "historical-341" else 512
    _require(type(data) is bytes and 0 < len(data) <= maximum, "FRAME_BOUNDS")
    if pins.kind == "historical-341":
        _require(b"\n" not in data and b"\r" not in data, "FRAME_DELIMITER")
    else:
        _require(data.endswith(b"\n") and data.count(b"\n") == 1, "FRAME_DELIMITER")
        data = data[:-1]
    try:
        text = data.decode("ascii", "strict")
    except UnicodeError as exc:
        raise CollectorFrameRefused("FRAME_ENCODING") from exc

    if pins.kind == "historical-359":
        fields = text.split(" ")
        _require(len(fields) == 8 and fields[0] == "GCR1", "FRAME_SCHEMA")
        _, nonce, session, transaction, vm, counter, collector, boot_id = fields
        _require(transaction == pins.transaction and vm == pins.vm, "WRONG_VM_SESSION")
        _require(counter == "1", "COUNTER_INVALID")
        try:
            _require(str(uuid.UUID(boot_id)) == boot_id, "BOOT_ID_INVALID")
        except ValueError as exc:
            raise CollectorFrameRefused("BOOT_ID_INVALID") from exc
    else:
        fields = text.split("|")
        prefix = "GASLUX_REPORT_V1" if pins.kind == "historical-341" else "GASLUX-COLLECTOR-LAB-1"
        _require(len(fields) == 6 and fields[0] == prefix, "FRAME_SCHEMA")
        if pins.kind == "historical-341":
            _, session, nonce, collector, boot_id, counter = fields
            _require(bool(_UUID.fullmatch(boot_id)), "BOOT_ID_INVALID")
            _require(counter == "1", "COUNTER_INVALID")
        else:
            _, session, nonce, collector, counter, boot_id = fields
            _require(bool(_LAB_SESSION.fullmatch(boot_id)), "BOOT_ID_INVALID")
            _require(
                bool(re.fullmatch(r"[1-9][0-9]{0,9}", counter)) and int(counter) <= 2147483647,
                "COUNTER_INVALID",
            )
    _require(session == pins.session, "WRONG_VM_SESSION")
    _require(nonce == pins.nonce, "NONCE_MISMATCH")
    _require(collector == pins.collector_sha256, "COLLECTOR_HASH_MISMATCH")
    return {
        "protocol": pins.kind,
        "frameValid": True,
        "origin": "CLAIMED_GUEST",
        "bootIdClaimed": boot_id,
        "collectorSha256Claimed": collector,
        "guestOriginIndependentlyAttested": False,
        "guestChannelAuthenticated": False,
        "transportFrameCompletenessVerified": False,
        "replayProtected": False,
        "inputAuthorized": False,
        "diskWritesAuthorized": False,
        "productionInstallationAuthorized": False,
        "classification": "NOT_ATTESTED",
        "status": "BLOCKED_TRUST_ROOT",
    }
