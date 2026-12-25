"""Q4OS UI-map contracts. No virtual machines, disk writers, network or screenshot fabrication."""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path

import jsonschema
import pytest
from referencing import Registry, Resource

ROOT = Path(__file__).resolve().parents[2]
DOCS = ROOT / "docs/distro-backends"
MAP_FILE = DOCS / "ui-maps/q4os.json"
EVIDENCE_FILE = DOCS / "evidence/q4os-manifest.json"
MAP_SCHEMA = ROOT / "schemas/distro-ui-map.schema.json"
EVIDENCE_SCHEMA = ROOT / "schemas/distro-ui-evidence.schema.json"
LAB_SOURCE = "6b6d5521dbd4c2c26712fb57cb6ae5b29e0c69bb"
ISO_SHA = "1df141eaa342bbfd0092791a60f1ae9cf5230e8ebb472f87fcb463203e3eb95d"


def read_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def documents() -> tuple[dict, dict]:
    return read_json(MAP_FILE), read_json(EVIDENCE_FILE)


def test_schema_contracts_current_instance(documents: tuple[dict, dict]) -> None:
    mapping, evidence = documents
    for instance, schema_path in [
        (mapping, MAP_SCHEMA),
        (evidence, EVIDENCE_SCHEMA),
    ]:
        schema = read_json(schema_path)
        jsonschema.Draft202012Validator.check_schema(schema)
        jsonschema.validate(instance, schema)
    assert mapping["lab"]["sourceCommit"] == LAB_SOURCE
    assert evidence["labSourceCommit"] == LAB_SOURCE
    assert mapping["iso"]["sha256"] == evidence["iso"]["sha256"] == ISO_SHA
    assert evidence["iso"]["upstreamGpgSignatureVerified"] is False
    assert mapping["lab"]["windowsDiskAttached"] is False
    assert mapping["lab"]["vmReplicasRequired"] == 2


def test_state_machine_order_and_coordinates(documents: tuple[dict, dict]) -> None:
    mapping, _ = documents
    states = mapping["states"]
    transitions = mapping["transitions"]
    assert len(states) == 11 and len(transitions) == 10
    ids = [s["id"] for s in states]
    assert len(ids) == len(set(ids))
    assert [s["order"] for s in states] == list(range(len(states)))
    for state in states:
        assert state["screenshot"].startswith("vnc-")
        assert state["qtAccessibilityId"] is None or state["qtAccessibilityId"]
        assert all(x["qtId"] is None or x["qtId"] for x in state["controls"])
    for i, transition in enumerate(transitions):
        assert transition["from"] == ids[i]
        assert transition["to"] == ids[i + 1]
        assert transition["configuredCommandTimeoutSeconds"] == 20
        assert transition["preconditions"] and transition["postconditions"]
        loc = transition["locator"]
        if transition["to"] == "calamares-users-filled":
            assert loc["type"] == "none" and loc["x"] is loc["y"] is loc["boundingBox"] is None
            assert len(transition["proofs"]) == 2
            continue
        assert loc["type"] == "sha-gated-vnc-coordinate"
        x, y = loc["x"], loc["y"]
        assert isinstance(x, int) and isinstance(y, int)
        assert 0 <= x < 1280 and 0 <= y < 800
        left, top, right, bottom = loc["boundingBox"]
        assert left <= x < right and top <= y < bottom
        if transition["status"] == "verified":
            assert len(transition["proofs"]) == 2
        else:
            assert len(transition["proofs"]) < 2


def test_only_original_images_can_support_a_verified_claim(
    documents: tuple[dict, dict],
) -> None:
    mapping, evidence = documents
    artifact_ids = set()
    for state in mapping["states"]:
        if len(state["proofs"]) == 2:
            assert {p["replica"] for p in state["proofs"]} == {1, 2}
            assert all(p["visualGatePassed"] for p in state["proofs"])
            assert all(p["screenshot"] == state["screenshot"] for p in state["proofs"])
            assert len({p["artifactId"] for p in state["proofs"]}) == 2
        elif state["proofs"]:
            assert evidence["status"] in {"partial", "blocked"}
    for transition in mapping["transitions"]:
        if transition["status"] == "verified":
            proofs = transition["proofs"]
            assert len(proofs) == 2
            assert {x["replica"] for x in proofs} == {1, 2}
            assert len({x["artifactId"] for x in proofs}) == 2
            assert all(x["visualGatesPassed"] and x["centralRegionChanged"] for x in proofs)
            for x in proofs:
                artifact_ids.add(x["artifactId"])
        else:
            assert len(transition["proofs"]) < 2
    if evidence["status"] == "two-vm-verified":
        assert len(artifact_ids) == 4
        assert evidence["stateCountVerifiedInTwoGuests"] == 11
        assert evidence["transitionCountVerifiedInTwoGuests"] == 10
        assert len(evidence["runs"]) == 2
        assert all(r["result"] == "success" for r in evidence["runs"])
        assert {r["artifactId"] for r in evidence["runs"] + evidence["summaryRuns"]} == artifact_ids
        assert len({r["replica"] for r in evidence["runs"]}) == 2
        assert all(
            len(run["screenshots"]) == 9 and len(run["transitions"]) == 8
            for run in evidence["runs"]
        )
        assert mapping["iso"]["sizeBytes"] == evidence["iso"]["sizeBytes"]


def test_no_destructive_promotion(documents: tuple[dict, dict]) -> None:
    mapping, evidence = documents
    assert mapping["stopBoundary"]["lastObservedState"] == "calamares-summary"
    assert mapping["stopBoundary"]["nextStateUnobserved"] == "calamares-install"
    assert mapping["stopBoundary"]["nativeCalamaresInstallExecuted"] is False
    assert mapping["stopBoundary"]["windowsDiskModified"] is False
    assert mapping["stopBoundary"]["accountInputAttempted"] is True
    assert "Summary" in mapping["stopBoundary"]["reason"]
    assert evidence["blockedAt"].startswith("calamares-summary")
    assert all(r["result"] != "success" or r["isoHashVerified"] for r in evidence["runs"])


def test_schema_rejects_invalid_sha_and_install_claim(documents: tuple[dict, dict]) -> None:
    mapping, _ = documents
    schema = read_json(MAP_SCHEMA)
    bogus = copy.deepcopy(mapping)
    bogus["iso"]["sha256"] = "fake-sha256"
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(bogus, schema)
    bogus = copy.deepcopy(mapping)
    bogus["stopBoundary"]["nativeCalamaresInstallExecuted"] = True
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(bogus, schema)
    bogus = copy.deepcopy(mapping)
    bogus["transitions"][0]["locator"]["type"] = "unguarded-click"
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(bogus, schema)


def test_exact_source_workflow_is_lab_only() -> None:
    workflow = (ROOT / ".github/workflows/q4os-ui-repro-2vm.yml").read_text(encoding="utf-8")
    for required in (
        LAB_SOURCE,
        ISO_SHA,
        "GASLUX_Q4OS_NATIVE_COW_VIEW_ONLY: 'yes'",
        "GASLUX_Q4OS_GRAPHICS_LAB_ONLY: '1'",
        "matrix:",
        "replica: [1, 2]",
        "permissions:",
        "contents: read",
        "vnc-users-page.png",
        "nativeCalamaresInstallExecuted",
        "official Q4OS",
    ):
        assert required in workflow


def test_preserve_original_experiment_and_bind_summary_replicas(documents):
    mapping, evidence = documents
    original = [mapping["states"][:9], mapping["transitions"][:8], evidence["runs"]]
    canonical = json.dumps(original, sort_keys=True, separators=(",", ":")).encode()
    # Canonical projection of #258 at a91e8b6.
    assert (
        hashlib.sha256(canonical).hexdigest()
        == "29c119e5007b43807167e5c4608269543db4a39f9b16ef5f2d58a62ebfdfae45"
    )
    for run, proof, duration in zip(
        evidence["summaryRuns"], mapping["transitions"][-1]["proofs"], [3279, 3328], strict=True
    ):
        assert run["runId"] == proof["runId"] == "44648406729"
        assert run["artifactId"] == proof["artifactId"]
        assert len(run["screenshots"]) == 11 and len(run["transitions"]) == 10
        assert proof["observedDurationMs"] == duration
        assert proof["beforeSha256"] == run["screenshots"][-2]["sha256"]
        assert proof["afterSha256"] == run["screenshots"][-1]["sha256"]


@pytest.mark.parametrize("reverse", [False, True])
def test_historical_and_current_evidence_schema_registry(reverse: bool) -> None:
    historical = read_json(DOCS / "evidence/q4os-258-manifest.json")
    current = read_json(EVIDENCE_FILE)
    schemas = [
        read_json(ROOT / "schemas/distro-ui-evidence-258.schema.json"),
        read_json(EVIDENCE_SCHEMA),
    ]
    assert schemas[0]["$id"] != schemas[1]["$id"]
    resources = [(schema["$id"], Resource.from_contents(schema)) for schema in schemas]
    registry = Registry().with_resources(reversed(resources) if reverse else resources)
    validators = [
        jsonschema.Draft202012Validator({"$ref": schema["$id"]}, registry=registry)
        for schema in schemas
    ]
    for validator in validators:
        validator.validate(historical)
    validators[1].validate(current)
    with pytest.raises(jsonschema.ValidationError):
        validators[0].validate(current)


@pytest.mark.parametrize(
    "problem",
    [
        "duplicate_failed_empty",
        "duplicate_replica",
        "failed_replica",
        "wrong_run",
        "missing_artifact",
        "wrong_archive_hash",
        "unverified_iso",
        "unaudited_policy",
        "missing_screenshots",
        "wrong_screenshot_state",
        "wrong_screenshot_hash",
        "unverified_screenshot",
        "missing_transitions",
        "wrong_transition",
        "unchanged_transition",
        "wrong_iso",
        "wrong_harness",
    ],
)
def test_extended_evidence_rejects_invalid_summary(problem: str) -> None:
    evidence = read_json(EVIDENCE_FILE)
    first, second = evidence["summaryRuns"]
    if problem == "duplicate_failed_empty":
        first["result"] = "failure"
        first["screenshots"] = []
        first["transitions"] = []
        evidence["summaryRuns"][1] = copy.deepcopy(first)
    elif problem == "duplicate_replica":
        second["replica"] = first["replica"]
    elif problem == "failed_replica":
        second["result"] = "failure"
    elif problem == "wrong_run":
        second["runId"] = "123"
    elif problem == "missing_artifact":
        second["artifactId"] = second["artifactUrl"] = None
    elif problem == "wrong_archive_hash":
        evidence["archives"][2]["archiveSha256"] = "0" * 64
    elif problem == "unverified_iso":
        first["isoHashVerified"] = False
    elif problem == "unaudited_policy":
        first["calamaresPolicyAudited"] = False
    elif problem == "missing_screenshots":
        first["screenshots"] = []
    elif problem == "wrong_screenshot_state":
        first["screenshots"][-1]["state"] = "unrelated-state"
    elif problem == "wrong_screenshot_hash":
        first["screenshots"][-1]["sha256"] = "0" * 64
    elif problem == "unverified_screenshot":
        first["screenshots"][-1]["visualGatePassed"] = False
    elif problem == "missing_transitions":
        first["transitions"] = []
    elif problem == "wrong_transition":
        first["transitions"][-1]["to"] = "unrelated-state"
    elif problem == "unchanged_transition":
        first["transitions"][-1]["centralRegionChanged"] = False
    elif problem == "wrong_iso":
        evidence["iso"]["sha256"] = "0" * 64
    elif problem == "wrong_harness":
        evidence["labSourceCommit"] = "0" * 40
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(evidence, read_json(EVIDENCE_SCHEMA))


@pytest.mark.parametrize(
    ("field", "value"),
    [("stateCountVerifiedInTwoGuests", 10), ("transitionCountVerifiedInTwoGuests", 9)],
)
@pytest.mark.parametrize("summary_count", [None, 0, 1])
def test_extended_counts_require_both_summary_replicas(
    field: str, value: int, summary_count: int | None
) -> None:
    historical = read_json(DOCS / "evidence/q4os-258-manifest.json")
    historical[field] = value
    if summary_count is not None:
        historical["summaryRuns"] = read_json(EVIDENCE_FILE)["summaryRuns"][:summary_count]
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(historical, read_json(EVIDENCE_SCHEMA))


def test_extended_evidence_accepts_reversed_replica_order() -> None:
    evidence = read_json(EVIDENCE_FILE)
    evidence["summaryRuns"].reverse()
    jsonschema.validate(evidence, read_json(EVIDENCE_SCHEMA))


@pytest.mark.parametrize(("states", "transitions"), [(11, 10), (10, 8), (9, 9)])
@pytest.mark.parametrize("field", ["iso", "labSourceCommit"])
def test_extended_counts_require_recorded_identity(
    states: int, transitions: int, field: str
) -> None:
    evidence = read_json(EVIDENCE_FILE)
    evidence["stateCountVerifiedInTwoGuests"] = states
    evidence["transitionCountVerifiedInTwoGuests"] = transitions
    if field == "iso":
        evidence["iso"]["sha256"] = "0" * 64
    else:
        evidence["labSourceCommit"] = "0" * 40
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(evidence, read_json(EVIDENCE_SCHEMA))
