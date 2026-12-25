"""Q4OS UI-map contracts. No virtual machines, disk writers, network or screenshot fabrication."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import jsonschema
import pytest
from referencing import Registry, Resource

ROOT = Path(__file__).resolve().parents[2]
DOCS = ROOT / "docs/distro-backends"
MAP_FILE = DOCS / "ui-maps/q4os.json"
EVIDENCE_FILE = DOCS / "evidence/q4os-258-manifest.json"
MAP_SCHEMA = ROOT / "schemas/distro-ui-map-258.schema.json"
EVIDENCE_SCHEMA = ROOT / "schemas/distro-ui-evidence-258.schema.json"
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
    assert len(states) == 9 and len(transitions) == 8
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
        assert len(artifact_ids) == 2
        assert evidence["stateCountVerifiedInTwoGuests"] == 9
        assert evidence["transitionCountVerifiedInTwoGuests"] == 8
        assert len(evidence["runs"]) == 2
        assert all(r["result"] == "success" for r in evidence["runs"])
        assert {r["artifactId"] for r in evidence["runs"]} == artifact_ids
        assert len({r["replica"] for r in evidence["runs"]}) == 2
        assert all(
            len(run["screenshots"]) == 9 and len(run["transitions"]) == 8
            for run in evidence["runs"]
        )
        assert mapping["iso"]["sizeBytes"] == evidence["iso"]["sizeBytes"]


def test_no_destructive_promotion(documents: tuple[dict, dict]) -> None:
    mapping, evidence = documents
    assert mapping["stopBoundary"]["lastObservedState"] == "calamares-users-unfilled"
    assert mapping["stopBoundary"]["nextStateUnobserved"] == "calamares-summary"
    assert mapping["stopBoundary"]["nativeCalamaresInstallExecuted"] is False
    assert mapping["stopBoundary"]["windowsDiskModified"] is False
    assert mapping["stopBoundary"]["accountInputAttempted"] is False
    assert "Summary" in mapping["stopBoundary"]["reason"]
    assert evidence["blockedAt"].startswith("calamares-users-unfilled")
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


def test_current_schema_accepts_both_evidence_generations(documents: tuple[dict, dict]) -> None:
    _, historical = documents
    current = read_json(DOCS / "evidence/q4os-manifest.json")
    schema = read_json(ROOT / "schemas/distro-ui-evidence.schema.json")
    for evidence in (historical, current):
        jsonschema.validate(evidence, schema)
        bogus = copy.deepcopy(evidence)
        bogus["iso"]["upstreamGpgSignatureVerified"] = True
        with pytest.raises(jsonschema.ValidationError):
            jsonschema.validate(bogus, schema)
        bogus = copy.deepcopy(evidence)
        bogus["iso"]["sha256"] = "not-a-hash"
        with pytest.raises(jsonschema.ValidationError):
            jsonschema.validate(bogus, schema)


@pytest.mark.parametrize("kind", ["map", "evidence"])
@pytest.mark.parametrize("reverse", [False, True])
def test_schema_registry_keeps_generations_distinct(
    documents: tuple[dict, dict], kind: str, reverse: bool
) -> None:
    mapping, historical_evidence = documents
    schemas = [
        read_json(ROOT / f"schemas/distro-ui-{kind}-258.schema.json"),
        read_json(ROOT / f"schemas/distro-ui-{kind}.schema.json"),
    ]
    assert schemas[0]["$id"] != schemas[1]["$id"]
    resources = [(schema["$id"], Resource.from_contents(schema)) for schema in schemas]
    registry = Registry().with_resources(reversed(resources) if reverse else resources)
    if kind == "map":
        historical = mapping
        extended = copy.deepcopy(mapping)
        extended["transitions"][0]["proofs"][0]["observedDurationMs"] = 1
    else:
        historical = historical_evidence
        extended = read_json(DOCS / "evidence/q4os-manifest.json")
    validators = [
        jsonschema.Draft202012Validator({"$ref": schema["$id"]}, registry=registry)
        for schema in schemas
    ]
    for validator in validators:
        validator.validate(historical)
    validators[1].validate(extended)
    with pytest.raises(jsonschema.ValidationError):
        validators[0].validate(extended)


@pytest.mark.parametrize("summary_count", [0, 1])
@pytest.mark.parametrize(
    ("field", "value"),
    [("stateCountVerifiedInTwoGuests", 10), ("transitionCountVerifiedInTwoGuests", 9)],
)
def test_extended_counts_require_two_summary_runs(
    documents: tuple[dict, dict], summary_count: int, field: str, value: int
) -> None:
    _, historical = documents
    schema = read_json(ROOT / "schemas/distro-ui-evidence.schema.json")
    current = read_json(DOCS / "evidence/q4os-manifest.json")
    bogus = copy.deepcopy(historical)
    bogus[field] = value
    bogus["summaryRuns"] = current["summaryRuns"][:summary_count]
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(bogus, schema)
    del bogus["summaryRuns"]
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(bogus, schema)


@pytest.mark.parametrize(
    "problem",
    [
        "duplicated_failed_empty",
        "duplicate_replica",
        "failed_replica",
        "no_artifact",
        "duplicate_artifact",
        "wrong_run",
        "missing_archive",
        "wrong_archive_hash",
        "unverified_iso",
        "unaudited_policy",
        "no_screenshots",
        "wrong_screenshot_state",
        "wrong_screenshot_path",
        "wrong_screenshot_hash",
        "unverified_screenshot",
        "no_transitions",
        "wrong_transition",
        "unchanged_transition",
    ],
)
def test_extended_claim_rejects_unproven_summary_runs(problem: str) -> None:
    evidence = read_json(DOCS / "evidence/q4os-manifest.json")
    schema = read_json(ROOT / "schemas/distro-ui-evidence.schema.json")
    first, second = evidence["summaryRuns"]
    if problem == "duplicated_failed_empty":
        first["result"] = "failure"
        first["screenshots"] = []
        first["transitions"] = []
        evidence["summaryRuns"][1] = copy.deepcopy(first)
    elif problem == "duplicate_replica":
        second["replica"] = first["replica"]
    elif problem == "failed_replica":
        second["result"] = "failure"
    elif problem == "no_artifact":
        second["artifactId"] = None
        second["artifactUrl"] = None
    elif problem == "duplicate_artifact":
        second["artifactId"] = first["artifactId"]
    elif problem == "wrong_run":
        second["runId"] = "123"
    elif problem == "missing_archive":
        evidence["archives"][2]["artifactId"] = 123
    elif problem == "wrong_archive_hash":
        evidence["archives"][2]["archiveSha256"] = "0" * 64
    elif problem == "unverified_iso":
        first["isoHashVerified"] = False
    elif problem == "unaudited_policy":
        first["calamaresPolicyAudited"] = False
    elif problem == "no_screenshots":
        first["screenshots"] = []
    elif problem == "wrong_screenshot_state":
        first["screenshots"][-1]["state"] = "unrelated-state"
    elif problem == "wrong_screenshot_path":
        first["screenshots"][-1]["path"] = "unrelated.png"
    elif problem == "wrong_screenshot_hash":
        first["screenshots"][-1]["sha256"] = "0" * 64
    elif problem == "unverified_screenshot":
        first["screenshots"][-1]["visualGatePassed"] = False
    elif problem == "no_transitions":
        first["transitions"] = []
    elif problem == "wrong_transition":
        first["transitions"][-1]["to"] = "unrelated-state"
    elif problem == "unchanged_transition":
        first["transitions"][-1]["centralRegionChanged"] = False
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(evidence, schema)


def test_extended_claim_accepts_either_replica_order() -> None:
    evidence = read_json(DOCS / "evidence/q4os-manifest.json")
    evidence["summaryRuns"].reverse()
    schema = read_json(ROOT / "schemas/distro-ui-evidence.schema.json")
    jsonschema.validate(evidence, schema)


@pytest.mark.parametrize("field", ["iso", "labSourceCommit"])
@pytest.mark.parametrize(("states", "transitions"), [(11, 10), (10, 8), (9, 9)])
def test_extended_claim_requires_historical_media_and_harness(
    field: str, states: int, transitions: int
) -> None:
    evidence = read_json(DOCS / "evidence/q4os-manifest.json")
    evidence["stateCountVerifiedInTwoGuests"] = states
    evidence["transitionCountVerifiedInTwoGuests"] = transitions
    if field == "iso":
        evidence["iso"]["sha256"] = "0" * 64
    else:
        evidence["labSourceCommit"] = "0" * 40
    schema = read_json(ROOT / "schemas/distro-ui-evidence.schema.json")
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(evidence, schema)


@pytest.mark.parametrize("field", ["iso", "labSourceCommit"])
def test_historical_counts_do_not_require_summary_identity(
    documents: tuple[dict, dict], field: str
) -> None:
    _, historical = documents
    evidence = copy.deepcopy(historical)
    if field == "iso":
        evidence["iso"]["sha256"] = "0" * 64
    else:
        evidence["labSourceCommit"] = "0" * 40
    schema = read_json(ROOT / "schemas/distro-ui-evidence.schema.json")
    jsonschema.validate(evidence, schema)


def test_current_map_schema_preserves_historical_guards(documents: tuple[dict, dict]) -> None:
    mapping, _ = documents
    schema = read_json(ROOT / "schemas/distro-ui-map.schema.json")
    jsonschema.validate(mapping, schema)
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
