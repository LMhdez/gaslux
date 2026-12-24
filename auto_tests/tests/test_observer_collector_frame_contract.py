"""Historical response formats are claims, never guest attestation."""

import pytest

from auto_tests.installer_observer.collector_frame_contract import (
    CollectorFrameRefused,
    CollectorPins,
    validate_frame,
)

SESSION = "12345678-1234-1234-1234-123456789abc"
BOOT = "87654321-4321-4321-4321-cba987654321"
NONCE = "a" * 64
DIGEST = "b" * 64
TX = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
VM = "c" * 16


@pytest.fixture(params=("historical-341", "historical-354", "historical-359"))
def case(request):
    kind = request.param
    if kind == "historical-341":
        pins = CollectorPins(kind, SESSION, NONCE, DIGEST)
        frame = f"GASLUX_REPORT_V1|{SESSION}|{NONCE}|{DIGEST}|{BOOT}|1".encode()
    elif kind == "historical-354":
        pins = CollectorPins(kind, SESSION, NONCE, DIGEST)
        frame = f"GASLUX-COLLECTOR-LAB-1|{SESSION}|{NONCE}|{DIGEST}|1|{BOOT}\n".encode()
    else:
        pins = CollectorPins(kind, SESSION, NONCE, DIGEST, TX, VM)
        frame = f"GCR1 {NONCE} {SESSION} {TX} {VM} 1 {DIGEST} {BOOT}\n".encode()
    return pins, frame


def test_valid_frame_remains_untrusted_and_non_authoritative(case):
    pins, frame = case
    result = validate_frame(frame, pins)
    assert result["frameValid"] is True
    assert result["origin"] == "CLAIMED_GUEST"
    assert result["bootIdClaimed"] == BOOT
    assert result["status"] == "BLOCKED_TRUST_ROOT"
    for key in (
        "guestOriginIndependentlyAttested",
        "guestChannelAuthenticated",
        "transportFrameCompletenessVerified",
        "replayProtected",
        "inputAuthorized",
        "diskWritesAuthorized",
        "productionInstallationAuthorized",
    ):
        assert result[key] is False


@pytest.mark.parametrize("old,new", [(NONCE, "c" * 64), (DIGEST, "d" * 64), (SESSION, BOOT)])
def test_wrong_nonce_collector_or_session_refused(case, old, new):
    pins, frame = case
    with pytest.raises(CollectorFrameRefused):
        validate_frame(frame.replace(old.encode(), new.encode(), 1), pins)


def test_truncated_oversized_and_multiframe_refused(case):
    pins, frame = case
    for invalid in (b"", b"x" * 513, frame + b"\nextra\n", b"\xff"):
        with pytest.raises(CollectorFrameRefused):
            validate_frame(invalid, pins)


def test_359_requires_transaction_and_vm_match(case):
    pins, frame = case
    if pins.kind != "historical-359":
        return
    for old, new in ((TX, BOOT), (VM, "d" * 16)):
        with pytest.raises(CollectorFrameRefused):
            validate_frame(frame.replace(old.encode(), new.encode(), 1), pins)


def test_incomplete_pins_refused():
    with pytest.raises(CollectorFrameRefused):
        CollectorPins("historical-359", SESSION, NONCE, DIGEST)


def test_341_accepts_only_payload_after_historical_newline_stripping():
    pins = CollectorPins("historical-341", SESSION, NONCE, DIGEST)
    payload = f"GASLUX_REPORT_V1|{SESSION}|{NONCE}|{DIGEST}|{BOOT}|1".encode()
    assert validate_frame(payload, pins)["frameValid"]
    with pytest.raises(CollectorFrameRefused, match="FRAME_DELIMITER"):
        validate_frame(payload + b"\n", pins)
