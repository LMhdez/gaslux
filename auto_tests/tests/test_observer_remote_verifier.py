"""Adversarial tests for the local, fail-closed remote Observer response verifier."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import random
import sqlite3
from collections import UserDict
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import MappingProxyType

import pytest
import rfc8785
import yaml
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from PIL import Image

from auto_tests.installer_observer.evidence import Refusal
from auto_tests.installer_observer.remote_verifier import (
    InMemoryReplayGuard,
    RemoteResponseVerifier,
    SQLiteReplayGuard,
    TrustedController,
    TrustStore,
    VerificationRefused,
)
from auto_tests.installer_observer.screenshot import Screenshot

NOW = datetime(2026, 11, 20, 13, 0, tzinfo=UTC)
SESSION_ID = "11111111-1111-4111-8111-111111111111"
TRANSACTION_ID = "22222222-2222-4222-8222-222222222222"
REQUEST_ID = "33333333-3333-4333-8333-333333333333"
VM_UUID = "44444444-4444-4444-8444-444444444444"
KEY_ID = "observer-test-key-01"
ROOT = Path(__file__).resolve().parents[2]


def sha(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def trusted_material():
    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    policy = TrustedController(
        key_id=KEY_ID,
        public_key_raw=public_key,
        controller_id="test-controller",
        controller_artifact_sha256="a" * 64,
        policy_sha256="b" * 64,
        collector_id="test-collector",
        collector_artifact_sha256="c" * 64,
        vm_uuid=VM_UUID,
        qemu_executable_sha256="d" * 64,
        distribution_id="q4os",
        distribution_version="6.10-r2",
        iso_sha256="e" * 64,
        installer_id="calamares",
        attestation_verifier_id="test-attestation-verifier",
        attestation_trust_anchor_id="test-vtpm-root",
    )
    return private_key, TrustStore({KEY_ID: policy})


def nonce_for(byte_value):
    return base64.urlsafe_b64encode(bytes([byte_value]) * 32).decode("ascii").rstrip("=")


def make_request(operation="session.identify", *, sequence=0, nonce="A" * 43, request_id=None):
    return {
        "protocol": 1,
        "operation": operation,
        "session_id": None if operation == "session.identify" else SESSION_ID,
        "transaction_id": TRANSACTION_ID,
        "request_id": request_id
        or (REQUEST_ID if sequence == 0 else f"{sequence:08d}-3333-4333-8333-333333333333"),
        "nonce": nonce,
        "sequence": sequence,
        "timeout_ms": 5000,
        "max_response_bytes": 1048576,
    }


def make_result(operation="session.identify", *, frame=None):
    if operation == "session.identify":
        return {
            "kind": "session",
            "closed": False,
            "session_expires_at": (NOW + timedelta(minutes=5)).isoformat().replace("+00:00", "Z"),
        }
    if operation == "state.read":
        return {
            "kind": "state",
            "observed_at": (NOW - timedelta(seconds=1)).isoformat().replace("+00:00", "Z"),
            "snapshot": {"distribution": "q4os", "screen": "summary", "read_only": True},
        }
    if operation == "frame.read":
        image = frame if frame is not None else png_bytes()
        return {
            "kind": "frame",
            "media_type": "image/png",
            "encoding": "base64",
            "data": base64.b64encode(image).decode("ascii"),
            "sha256": sha(image),
        }
    return {"kind": "session", "closed": True, "session_expires_at": None}


def png_bytes() -> bytes:
    encoded = io.BytesIO()
    Image.new("RGB", (2, 2), "red").save(encoded, format="PNG")
    return encoded.getvalue()


def large_png_bytes(size: tuple[int, int]) -> bytes:
    encoded = io.BytesIO()
    pixels = random.Random(12345).randbytes(size[0] * size[1] * 3)
    Image.frombytes("RGB", size, pixels).save(encoded, format="PNG")
    return encoded.getvalue()


def make_response(private_key, request, *, operation=None, mutate=None, alternate_signing=False):
    operation = operation or request["operation"]
    result = make_result(operation)
    response = {
        "protocol": 1,
        "operation": operation,
        "status": "ok",
        "session_id": SESSION_ID,
        "transaction_id": request["transaction_id"],
        "request_id": request["request_id"],
        "request_sha256": sha(rfc8785.dumps(request)),
        "nonce": request["nonce"],
        "sequence": request["sequence"],
        "issued_at": NOW.isoformat().replace("+00:00", "Z"),
        "expires_at": (NOW + timedelta(seconds=20)).isoformat().replace("+00:00", "Z"),
        "controller": {
            "controller_id": "test-controller",
            "key_id": KEY_ID,
            "artifact_sha256": "a" * 64,
            "policy_sha256": "b" * 64,
        },
        "collector": {
            "collector_id": "test-collector",
            "artifact_sha256": "c" * 64,
        },
        "guest": {
            "vm_uuid": VM_UUID,
            "identity_assurance": "cryptographically-attested",
            "qemu_process": {"pid": 4102, "start_ticks": 99001, "executable_sha256": "d" * 64},
            "distribution": {
                "id": "q4os",
                "version": "6.10-r2",
                "iso_sha256": "e" * 64,
                "installer_id": "calamares",
            },
            "attestation": {
                "status": "verified",
                "evidence_sha256": "f" * 64,
                "verifier_id": "test-attestation-verifier",
                "trust_anchor_id": "test-vtpm-root",
            },
        },
        "result": result,
        "result_sha256": sha(rfc8785.dumps(result)),
    }
    if operation != "session.identify":
        response["session_id"] = request["session_id"]
    if mutate:
        mutate(response)
    unsigned = dict(response)
    signing_payload = unsigned
    if alternate_signing:
        signing_payload = json.dumps(unsigned, sort_keys=True, separators=(",", ":")).encode()
    else:
        signing_payload = rfc8785.dumps(unsigned)
    signature = private_key.sign(signing_payload)
    response["signature"] = {
        "algorithm": "Ed25519",
        "key_id": KEY_ID,
        "value": base64.urlsafe_b64encode(signature).decode("ascii").rstrip("="),
    }
    return response


def verifier(trust_store, replay=None):
    return RemoteResponseVerifier(trust_store, replay or InMemoryReplayGuard())


def assert_refused(code, callable_):
    with pytest.raises(VerificationRefused) as caught:
        callable_()
    assert caught.value.code == code


def verify_one(v, request, response, *, deadline=None):
    if isinstance(request, dict):
        request = rfc8785.dumps(request)
    if isinstance(response, dict):
        response = rfc8785.dumps(response)
    return v.verify(
        request,
        response,
        deadline=deadline or NOW + timedelta(seconds=4),
        now=NOW,
    )


@pytest.mark.parametrize("mapping_type", [dict, UserDict, MappingProxyType])
@pytest.mark.parametrize("guard_kind", ["memory", "sqlite"])
def test_preparsed_response_cannot_bypass_wire_validation(mapping_type, guard_kind, tmp_path):
    private, store = trusted_material()
    request = make_request()
    signed = rfc8785.dumps(make_response(private, request))
    duplicate = b'{"protocol":1,' + signed[1:]
    parsed = mapping_type(json.loads(duplicate))
    guard = (
        InMemoryReplayGuard()
        if guard_kind == "memory"
        else SQLiteReplayGuard(tmp_path / "wire.sqlite3")
    )
    v = verifier(store, guard)
    assert_refused(
        "response-wire-required",
        lambda: v.verify(
            rfc8785.dumps(request), parsed, deadline=NOW + timedelta(seconds=4), now=NOW
        ),
    )
    assert_refused("json-duplicate-property", lambda: verify_one(v, request, duplicate))
    verify_one(v, request, signed)
    assert_refused("replay", lambda: verify_one(v, request, signed))


def test_preparsed_oversized_body_is_not_accepted_as_verified():
    private, store = trusted_material()
    request = make_request()
    request["max_response_bytes"] = 4096
    signed = rfc8785.dumps(make_response(private, request))
    parsed = json.loads(signed + b" " * 4096)
    v = verifier(store)
    assert_refused(
        "response-wire-required",
        lambda: v.verify(
            rfc8785.dumps(request), parsed, deadline=NOW + timedelta(seconds=4), now=NOW
        ),
    )
    verify_one(v, request, signed)


@pytest.mark.parametrize("mapping_type", [dict, UserDict, MappingProxyType])
def test_preparsed_request_mapping_is_refused_without_consuming_nonce(mapping_type):
    private, store = trusted_material()
    request = make_request()
    response = make_response(private, request)
    guard = InMemoryReplayGuard()
    v = verifier(store, guard)
    assert_refused(
        "request-wire-required",
        lambda: v.verify(
            mapping_type(request),
            rfc8785.dumps(response),
            deadline=NOW + timedelta(seconds=4),
            now=NOW,
        ),
    )
    assert verify_one(v, request, response).status == "ok"


@pytest.mark.parametrize("response", [None, []])
def test_nonwire_response_types_are_refused(response):
    _, store = trusted_material()
    assert_refused(
        "response-wire-required",
        lambda: verify_one(verifier(store), make_request(), response),
    )


def test_response_text_must_be_valid_utf8():
    private, store = trusted_material()
    request = make_request()
    v = verifier(store)
    assert_refused("json-invalid", lambda: verify_one(v, request, "\ud800"))
    verify_one(v, request, make_response(private, request))


def test_valid_signed_response_verifies_separate_trust_dimensions():
    private, store = trusted_material()
    request = make_request()
    response = make_response(private, request)
    verified = verify_one(verifier(store), request, response)
    assert verified.controller_signature_verified is True
    assert verified.controller_artifact_hash_matches_pin is True
    assert verified.collector_artifact_hash_matches_pin is True
    assert verified.controller_declared_guest_attestation_status == "verified"
    assert verified.guest_attestation_assertion == "trusted-controller-asserted"
    # The verifier checks the signed controller assertion, not the TPM quote itself.
    assert verified.guest_attestation_verified_locally is False
    assert verified.distribution_id == "q4os"


@pytest.mark.parametrize("representation", ["bytes", "text"])
@pytest.mark.parametrize("budget", ["request", "verifier"])
def test_wire_response_budget_counts_whitespace_at_exact_boundary(representation, budget):
    private, store = trusted_material()
    request = make_request()
    request["max_response_bytes"] = 4096 if budget == "request" else 8192
    response = rfc8785.dumps(make_response(private, request))
    assert len(response) < 4096
    at_limit = response + b" " * (4096 - len(response))
    over_limit = at_limit + b" "
    if representation == "text":
        at_limit = at_limit.decode("utf-8")
        over_limit = over_limit.decode("utf-8")
    v = RemoteResponseVerifier(
        store, InMemoryReplayGuard(), max_response_bytes=4096 if budget == "verifier" else 8192
    )
    assert_refused("limit-exceeded", lambda: verify_one(v, request, over_limit))
    verify_one(v, request, at_limit)


@pytest.mark.parametrize("representation", ["bytes", "text"])
def test_request_budget_rejects_oversized_wire_body_before_json_parse(representation):
    _, store = trusted_material()
    request = make_request()
    request["max_response_bytes"] = 4096
    invalid_json = b" " * 4096 + b"{"
    if representation == "text":
        invalid_json = invalid_json.decode("utf-8")
    assert_refused("limit-exceeded", lambda: verify_one(verifier(store), request, invalid_json))


def test_request_wire_budget_counts_original_bytes_before_json_parse():
    private, store = trusted_material()
    request = make_request()
    response = rfc8785.dumps(make_response(private, request))
    oversized_invalid_json = b" " * (16 * 1024) + b"{"
    assert_refused(
        "limit-exceeded",
        lambda: verifier(store).verify(
            oversized_invalid_json,
            response,
            deadline=NOW + timedelta(seconds=4),
            now=NOW,
        ),
    )


def test_text_wire_budget_counts_utf8_bytes_not_characters():
    private, store = trusted_material()
    controller_id = "contrôleur"
    policy = replace(store.controllers[KEY_ID], controller_id=controller_id)
    v = verifier(TrustStore({KEY_ID: policy}))
    request = make_request()
    request["max_response_bytes"] = 4096

    def change_controller(response):
        response["controller"]["controller_id"] = controller_id

    response = rfc8785.dumps(make_response(private, request, mutate=change_controller))
    at_limit = response + b" " * (4096 - len(response))
    over_limit = (at_limit + b" ").decode("utf-8")
    assert len(over_limit) <= 4096 < len(over_limit.encode("utf-8"))
    assert_refused("limit-exceeded", lambda: verify_one(v, request, over_limit))
    verify_one(v, request, at_limit.decode("utf-8"))


@pytest.mark.parametrize("invalid", [True, "4096", 1023, 8388609])
def test_invalid_request_budget_is_rejected_by_schema(invalid):
    _, store = trusted_material()
    request = make_request()
    request["max_response_bytes"] = invalid
    assert_refused("schema-invalid", lambda: verify_one(verifier(store), request, {}))


def test_missing_trust_anchor_is_always_refused():
    private, store = trusted_material()
    request = make_request()
    response = make_response(private, request)
    assert_refused(
        "trust-anchor-missing",
        lambda: verify_one(RemoteResponseVerifier(None, InMemoryReplayGuard()), request, response),
    )
    other_controller = replace(store.controllers[KEY_ID], key_id="other-test-key")
    other_store = TrustStore({"other-test-key": other_controller})
    assert_refused(
        "untrusted-key",
        lambda: verify_one(verifier(other_store), request, response),
    )


def test_altered_signature_is_refused():
    private, store = trusted_material()
    request = make_request()
    response = make_response(private, request)
    response["signature"]["value"] = "A" * 86
    assert_refused("signature-invalid", lambda: verify_one(verifier(store), request, response))


def test_noncanonical_256_bit_nonce_is_refused():
    private, store = trusted_material()
    request = make_request(nonce="A" * 42 + "B")
    response = make_response(private, request)
    assert_refused(
        "nonce-invalid",
        lambda: verify_one(verifier(store), request, response),
    )


def test_nonce_replay_is_refused_after_first_acceptance():
    private, store = trusted_material()
    request = make_request()
    response = make_response(private, request)
    v = verifier(store)
    verify_one(v, request, response)
    assert_refused("replay", lambda: verify_one(v, request, response))


def test_expired_response_is_refused():
    private, store = trusted_material()
    request = make_request()

    def expire(response):
        response["issued_at"] = (NOW - timedelta(minutes=1)).isoformat().replace("+00:00", "Z")
        response["expires_at"] = (NOW - timedelta(seconds=1)).isoformat().replace("+00:00", "Z")

    response = make_response(private, request, mutate=expire)
    assert_refused("expired", lambda: verify_one(verifier(store), request, response))


def test_caller_deadline_is_enforced():
    private, store = trusted_material()
    request = make_request()
    response = make_response(private, request)
    assert_refused(
        "deadline-exceeded",
        lambda: verifier(store).verify(
            request, rfc8785.dumps(response), deadline=NOW - timedelta(seconds=1), now=NOW
        ),
    )


def test_deadline_equal_to_current_time_is_expired():
    private, store = trusted_material()
    request = make_request()
    response = make_response(private, request)
    assert_refused(
        "deadline-exceeded",
        lambda: verifier(store).verify(request, rfc8785.dumps(response), deadline=NOW, now=NOW),
    )


def test_transaction_mismatch_is_refused():
    private, store = trusted_material()
    request = make_request()

    def mismatch(payload):
        payload["transaction_id"] = "99999999-9999-4999-8999-999999999999"

    mismatch_response = make_response(private, request, mutate=mismatch)
    assert_refused(
        "request-binding-failed",
        lambda: verify_one(verifier(store), request, mismatch_response),
    )


def test_session_mismatch_is_refused_after_session_creation():
    private, store = trusted_material()
    v = verifier(store)
    identify = make_request()
    verify_one(v, identify, make_response(private, identify))
    request = make_request("state.read", sequence=1, nonce=nonce_for(1))

    def mismatch(payload):
        payload["session_id"] = "99999999-9999-4999-8999-999999999999"

    response = make_response(private, request, mutate=mismatch)
    assert_refused(
        "session-binding-failed",
        lambda: verify_one(v, request, response),
    )


@pytest.mark.parametrize("operation", ["state.read", "session.close"])
@pytest.mark.parametrize("guard_kind", ["memory", "sqlite"])
def test_session_cannot_change_authorized_controller_or_guest(operation, guard_kind, tmp_path):
    private_a, store_a = trusted_material()
    private_b, store_b = trusted_material()
    controller_b = replace(
        store_b.controllers[KEY_ID],
        key_id="controller-b-key",
        controller_id="controller-b",
        vm_uuid="55555555-5555-4555-8555-555555555555",
    )
    store = TrustStore({KEY_ID: store_a.controllers[KEY_ID], controller_b.key_id: controller_b})
    guard = InMemoryReplayGuard() if guard_kind == "memory" else SQLiteReplayGuard(tmp_path / "db")
    v = verifier(store, guard)
    identify = make_request()
    verify_one(v, identify, make_response(private_a, identify))
    if guard_kind == "sqlite":
        v = verifier(store, SQLiteReplayGuard(tmp_path / "db"))
    request = make_request(operation, sequence=1, nonce=nonce_for(1))

    def switch_identity(response):
        response["controller"]["key_id"] = controller_b.key_id
        response["controller"]["controller_id"] = controller_b.controller_id
        response["guest"]["vm_uuid"] = controller_b.vm_uuid

    response = make_response(private_b, request, mutate=switch_identity)
    response["signature"]["key_id"] = controller_b.key_id
    assert_refused("session-binding-failed", lambda: verify_one(v, request, response))
    verify_one(v, request, make_response(private_a, request))


@pytest.mark.parametrize("field", ["pid", "start_ticks"])
@pytest.mark.parametrize("guard_kind", ["memory", "sqlite"])
def test_session_cannot_change_qemu_process(field, guard_kind, tmp_path):
    private, store = trusted_material()
    guard = InMemoryReplayGuard() if guard_kind == "memory" else SQLiteReplayGuard(tmp_path / "db")
    v = verifier(store, guard)
    identify = make_request()
    verify_one(v, identify, make_response(private, identify))
    if guard_kind == "sqlite":
        v = verifier(store, SQLiteReplayGuard(tmp_path / "db"))
    request = make_request("state.read", sequence=1, nonce=nonce_for(1))

    def switch_process(response):
        response["guest"]["qemu_process"][field] += 1

    assert_refused(
        "session-binding-failed",
        lambda: verify_one(v, request, make_response(private, request, mutate=switch_process)),
    )
    verify_one(v, request, make_response(private, request))


@pytest.mark.parametrize("guard_kind", ["memory", "sqlite"])
def test_refusal_cannot_change_session_guest(guard_kind, tmp_path):
    private, store = trusted_material()
    guard = InMemoryReplayGuard() if guard_kind == "memory" else SQLiteReplayGuard(tmp_path / "db")
    v = verifier(store, guard)
    identify = make_request()
    verify_one(v, identify, make_response(private, identify))
    if guard_kind == "sqlite":
        v = verifier(store, SQLiteReplayGuard(tmp_path / "db"))
    request = make_request("state.read", sequence=1, nonce=nonce_for(1))

    def refuse_from_other_guest(response):
        response["status"] = "refused"
        response["guest"]["vm_uuid"] = "55555555-5555-4555-8555-555555555555"
        response["result"] = {"kind": "refusal", "code": "unauthorized", "message": "Denied"}
        response["result_sha256"] = sha(rfc8785.dumps(response["result"]))

    assert_refused(
        "session-binding-failed",
        lambda: verify_one(
            v, request, make_response(private, request, mutate=refuse_from_other_guest)
        ),
    )
    verify_one(v, request, make_response(private, request))


@pytest.mark.parametrize("guard_kind", ["memory", "sqlite"])
def test_session_cannot_change_pinned_policy(guard_kind, tmp_path):
    private, store = trusted_material()
    guard = InMemoryReplayGuard() if guard_kind == "memory" else SQLiteReplayGuard(tmp_path / "db")
    identify = make_request()
    verify_one(verifier(store, guard), identify, make_response(private, identify))
    changed = replace(store.controllers[KEY_ID], policy_sha256="9" * 64)
    if guard_kind == "sqlite":
        guard = SQLiteReplayGuard(tmp_path / "db")
    request = make_request("state.read", sequence=1, nonce=nonce_for(1))

    def switch_policy(response):
        response["controller"]["policy_sha256"] = changed.policy_sha256

    assert_refused(
        "session-binding-failed",
        lambda: verify_one(
            verifier(TrustStore({KEY_ID: changed}), guard),
            request,
            make_response(private, request, mutate=switch_policy),
        ),
    )
    verify_one(verifier(store, guard), request, make_response(private, request))


def test_caller_supplied_legacy_replay_guard_fails_closed():
    private, store = trusted_material()
    request = make_request()

    class LegacyGuard:
        def consume(
            self,
            *,
            operation,
            status,
            session_id,
            transaction_id,
            request_id,
            nonce,
            sequence,
            now,
            session_expires_at,
        ):
            pytest.fail("Legacy guard must not handle a bound session")

    class PermissiveGuard:
        def consume(self, **_kwargs):
            pytest.fail("Unverified guard must not handle a bound session")

    for guard in (LegacyGuard(), PermissiveGuard()):
        assert_refused(
            "replay-state-unavailable",
            lambda guard=guard: verify_one(
                verifier(store, guard), request, make_response(private, request)
            ),
        )


def test_sequence_must_advance_monotonically():
    private, store = trusted_material()
    v = verifier(store)
    identify = make_request()
    verify_one(v, identify, make_response(private, identify))
    request = make_request("state.read", sequence=1, nonce=nonce_for(1))
    response = make_response(private, request)
    verify_one(v, request, response)
    repeated_sequence = make_request(
        "state.read",
        sequence=1,
        nonce=nonce_for(2),
        request_id="99999999-3333-4333-8333-333333333333",
    )
    repeated_response = make_response(private, repeated_sequence)
    assert_refused(
        "replay",
        lambda: verify_one(v, repeated_sequence, repeated_response),
    )


def test_attestation_absent_is_refused_even_when_signature_is_valid():
    private, store = trusted_material()

    def remove_attestation(response):
        response["guest"]["identity_assurance"] = "host-observed"
        response["guest"]["attestation"] = {
            "status": "not-provided",
            "evidence_sha256": None,
            "verifier_id": None,
            "trust_anchor_id": None,
        }

    request = make_request()
    response = make_response(private, request, mutate=remove_attestation)
    assert_refused(
        "guest-attestation-required",
        lambda: verify_one(verifier(store), request, response),
    )


def test_attestation_verifier_and_anchor_must_be_pinned():
    private, store = trusted_material()

    def replace_verifier(response):
        response["guest"]["attestation"]["verifier_id"] = "untrusted-verifier"

    request = make_request()
    response = make_response(private, request, mutate=replace_verifier)
    assert_refused(
        "guest-attestation-failed",
        lambda: verify_one(verifier(store), request, response),
    )


@pytest.mark.parametrize(
    ("field", "value", "code"),
    [
        ("controller_id", "attacker-controller", "controller-integrity-failed"),
        ("artifact_sha256", "9" * 64, "controller-integrity-failed"),
    ],
)
def test_controller_identity_and_artifact_are_pinned(field, value, code):
    private, store = trusted_material()

    def tamper(response):
        response["controller"][field] = value

    request = make_request()
    response = make_response(private, request, mutate=tamper)
    assert_refused(code, lambda: verify_one(verifier(store), request, response))


def test_collector_identity_is_pinned():
    private, store = trusted_material()

    def tamper(response):
        response["collector"]["collector_id"] = "other-collector"

    request = make_request()
    response = make_response(private, request, mutate=tamper)
    assert_refused(
        "collector-integrity-failed",
        lambda: verify_one(verifier(store), request, response),
    )


def test_distribution_and_guest_identity_are_pinned():
    private, store = trusted_material()

    def tamper(response):
        response["guest"]["distribution"]["id"] = "bazzite"

    request = make_request()
    response = make_response(private, request, mutate=tamper)
    assert_refused(
        "distribution-identity-mismatch",
        lambda: verify_one(verifier(store), request, response),
    )


def test_result_digest_is_checked_independently_of_signature():
    private, store = trusted_material()

    def tamper(response):
        response["result"]["snapshot"]["screen"] = "installer"

    request = make_request("state.read", sequence=1, nonce=nonce_for(1))
    response = make_response(private, request, mutate=tamper)
    # The signature is valid for the mutated response, but the old result hash is not.
    assert_refused(
        "result-integrity-failed",
        lambda: verify_one(verifier(store), request, response),
    )


def test_rfc8785_is_required_not_python_json_sorting():
    private, store = trusted_material()

    def include_float(response):
        response["result"]["snapshot"]["measurement"] = 1.0
        response["result_sha256"] = sha(rfc8785.dumps(response["result"]))

    request = make_request("state.read", sequence=1, nonce=nonce_for(1))
    response = make_response(private, request, mutate=include_float, alternate_signing=True)
    assert_refused(
        "signature-invalid",
        lambda: verify_one(verifier(store), request, response),
    )


def test_framebuffer_content_hash_is_checked():
    private, store = trusted_material()

    def tamper_frame(response):
        response["result"]["data"] = base64.b64encode(b"\x89PNG\r\n\x1a\nchanged").decode()
        response["result_sha256"] = sha(rfc8785.dumps(response["result"]))

    request = make_request("frame.read", sequence=1, nonce=nonce_for(1))
    response = make_response(private, request, operation="frame.read", mutate=tamper_frame)
    assert_refused(
        "frame-integrity-failed",
        lambda: verify_one(verifier(store), request, response),
    )


def test_large_valid_frame_is_accepted_within_envelope_budget():
    private, store = trusted_material()
    v = verifier(store)
    identify = make_request()
    verify_one(v, identify, make_response(private, identify))
    frame = large_png_bytes((1024, 768))
    assert 2 * 1024 * 1024 < len(frame) < 8 * 1024 * 1024
    with pytest.raises(Refusal):
        Screenshot.decode(frame, (1024, 768))
    request = make_request("frame.read", sequence=1, nonce=nonce_for(1))
    request["max_response_bytes"] = 8 * 1024 * 1024

    def replace_frame(response):
        response["result"] = make_result("frame.read", frame=frame)
        response["result_sha256"] = sha(rfc8785.dumps(response["result"]))

    response = make_response(private, request, mutate=replace_frame)
    assert len(rfc8785.dumps(response)) < request["max_response_bytes"]
    verify_one(v, request, response)


@pytest.mark.parametrize("budget", ["request", "verifier", "maximum"])
def test_frame_over_envelope_budget_is_refused_without_consuming_session(budget):
    private, store = trusted_material()
    frame = large_png_bytes((1800, 1200) if budget == "maximum" else (1024, 768))
    v = RemoteResponseVerifier(
        store,
        InMemoryReplayGuard(),
        max_response_bytes=3 * 1024 * 1024 if budget == "verifier" else 8 * 1024 * 1024,
    )
    identify = make_request()
    verify_one(v, identify, make_response(private, identify))
    request = make_request("frame.read", sequence=1, nonce=nonce_for(1))
    request["max_response_bytes"] = 3 * 1024 * 1024 if budget == "request" else 8 * 1024 * 1024

    def replace_frame(response):
        response["result"] = make_result("frame.read", frame=frame)
        response["result_sha256"] = sha(rfc8785.dumps(response["result"]))

    response = make_response(private, request, mutate=replace_frame)
    limit = min(request["max_response_bytes"], v.max_response_bytes)
    assert len(rfc8785.dumps(response)) > limit
    assert_refused("limit-exceeded", lambda: verify_one(v, request, response))
    verify_one(v, request, make_response(private, request))


@pytest.mark.parametrize(
    "problem", ["signature-only", "truncated", "trailing", "bad-crc", "huge", "animated"]
)
def test_invalid_png_is_refused_even_when_signed_and_hashed(problem):
    private, store = trusted_material()
    v = verifier(store)
    identify = make_request()
    verify_one(v, identify, make_response(private, identify))
    request = make_request("frame.read", sequence=1, nonce=nonce_for(1))
    frame = png_bytes()
    if problem == "signature-only":
        frame = b"\x89PNG\r\n\x1a\n"
    elif problem == "truncated":
        frame = frame[:-1]
    elif problem == "trailing":
        frame += b"trailing"
    elif problem == "bad-crc":
        frame = frame[:29] + bytes([frame[29] ^ 1]) + frame[30:]
    elif problem == "huge":
        frame = frame[:16] + (100_000).to_bytes(4, "big") + frame[20:]
    else:
        buffer = io.BytesIO()
        Image.new("RGB", (2, 2), "red").save(
            buffer, format="PNG", save_all=True, append_images=[Image.new("RGB", (2, 2), "blue")]
        )
        frame = buffer.getvalue()

    def replace_frame(response):
        response["result"] = make_result("frame.read", frame=frame)
        response["result_sha256"] = sha(rfc8785.dumps(response["result"]))

    assert_refused(
        "frame-invalid",
        lambda: verify_one(v, request, make_response(private, request, mutate=replace_frame)),
    )
    verify_one(v, request, make_response(private, request))


def test_duplicate_json_properties_are_refused():
    private, store = trusted_material()
    request = b'{"protocol":1,"protocol":1}'
    response = make_response(private, make_request())
    assert_refused(
        "json-duplicate-property",
        lambda: verifier(store).verify(
            request, rfc8785.dumps(response), deadline=NOW + timedelta(seconds=4), now=NOW
        ),
    )


def test_durable_replay_guard_survives_verifier_reconstruction(tmp_path):
    private, store = trusted_material()
    guard = SQLiteReplayGuard(tmp_path / "replay.sqlite3")
    request = make_request()
    response = make_response(private, request)
    verify_one(verifier(store, guard), request, response)
    # Re-open the durable replay database in a fresh verifier instance.
    reopened = SQLiteReplayGuard(tmp_path / "replay.sqlite3")
    assert_refused("replay", lambda: verify_one(verifier(store, reopened), request, response))


def test_durable_replay_guard_refuses_symlink_database(tmp_path):
    target = tmp_path / "real.sqlite3"
    target.touch(mode=0o600)
    link = tmp_path / "link.sqlite3"
    link.symlink_to(target)
    with pytest.raises(ValueError, match="symlinks"):
        SQLiteReplayGuard(link)


def test_legacy_replay_database_without_binding_is_refused(tmp_path):
    path = tmp_path / "legacy.sqlite3"
    with sqlite3.connect(path) as connection:
        connection.execute(
            "CREATE TABLE sessions (session_id TEXT PRIMARY KEY, transaction_id TEXT NOT NULL, "
            "last_sequence INTEGER NOT NULL, expires_at TEXT NOT NULL, closed INTEGER NOT NULL)"
        )
        connection.execute("INSERT INTO sessions VALUES ('old', 'txn', 1, '2026-01-01', 0)")
    with pytest.raises(ValueError, match="binding"):
        SQLiteReplayGuard(path)
    with sqlite3.connect(path) as connection:
        assert connection.execute("SELECT session_id FROM sessions").fetchall() == [("old",)]
        assert "identity_binding" not in {
            row[1] for row in connection.execute("PRAGMA table_info(sessions)")
        }


def test_observer_workflow_gates_dev_push_and_pull_request():
    workflow = yaml.load(
        (ROOT / ".github/workflows/installer-observer-swtpm.yml").read_text(encoding="utf-8"),
        Loader=yaml.BaseLoader,
    )
    expected = {
        "auto_tests/installer_observer/remote_verifier.py",
        "auto_tests/installer_observer/screenshot.py",
        "auto_tests/tests/test_observer_remote_verifier.py",
        "auto_tests/requirements.txt",
        "auto_tests/requirements-dev.txt",
        ".github/workflows/installer-observer-swtpm.yml",
    }
    for event in ("push", "pull_request"):
        trigger = workflow["on"][event]
        assert "dev" in trigger["branches"]
        assert expected <= set(trigger["paths"])


def test_signed_broker_refusal_is_returned_as_refusal_not_success():
    private, store = trusted_material()
    request = make_request()

    def refuse(response):
        response["status"] = "refused"
        response["session_id"] = None
        response["result"] = {
            "kind": "refusal",
            "code": "unauthorized",
            "message": "Policy denied",
        }
        response["result_sha256"] = sha(rfc8785.dumps(response["result"]))

    response = make_response(private, request, mutate=refuse)
    verified = verify_one(verifier(store), request, response)
    assert verified.status == "refused"
    assert verified.refusal_code == "unauthorized"
