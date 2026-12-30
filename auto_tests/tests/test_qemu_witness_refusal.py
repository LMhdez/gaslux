import hashlib
import json

import pytest
from auto_tests.tools import qemu_witness_refusal as witness

GUID = "12345678-1234-1234-1234-123456789abc"


def claims():
    return (
        {
            "guestGpt": {
                "primaryAndBackupGptCrcVerified": True,
                "diskWritePerformed": False,
                "distinstExecutionAuthorized": False,
                "diskGuid": GUID,
            },
            "nativeInstallationExecuted": False,
        },
        {
            "childCreatedThenDiscardedWithoutWrite": True,
            "distinstExecutionAuthorized": False,
            "authenticatedNativeInstallHandoffVerified": False,
            "productionInstallationAuthorized": False,
            "snapshotOfGenuineWindowsParentSha256": "a" * 64,
            "snapshotOfSixGptWindowsStageSha256": "b" * 64,
        },
    )


def test_self_checksummed_witness_remains_deny_only():
    guest, child = claims()
    payload = json.dumps(guest).encode()
    sidecar = f"{hashlib.sha256(payload).hexdigest()}  witness.json\n".encode()
    decoded = witness.parse_artifact(payload, sidecar, "witness.json")
    pins = {"transaction_id": "1" * 32, "vm_id": "authenticated-vm-001", "nonce": "x" * 40}
    result = witness.assess_claims(decoded, child, expected_guest_guid=GUID, **pins)
    assert result["decision"] == "DENY_NO_WRITER"
    assert result["hostGuestAuthenticatedBySafety"] is False
    assert result["writerCalled"] is False
    mismatch = witness.assess_claims(decoded, child, expected_guest_guid="wrong", **pins)
    assert mismatch["decision"] == "DENY_NO_WRITER"
    assert mismatch["reason"] == "guest disk GUID mismatch"
    stale = witness.assess_claims(decoded, child, expected_guest_guid=GUID)
    assert stale["reason"] == "transaction missing or invalid"


def test_tampering_duplicate_fields_and_authority_claim_are_refused():
    guest, child = claims()
    with pytest.raises(witness.WitnessRefused):
        witness.parse_artifact(b"{}", b"0" * 64, "witness.json")
    payload = b'{"a":1,"a":2}'
    sidecar = f"{hashlib.sha256(payload).hexdigest()}  witness.json\n".encode()
    with pytest.raises(witness.WitnessRefused):
        witness.parse_artifact(payload, sidecar, "witness.json")
    child["productionInstallationAuthorized"] = True
    with pytest.raises(witness.WitnessRefused):
        witness.assess_claims(guest, child, expected_guest_guid=GUID)
