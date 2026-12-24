"""Synthetic dictionary checks, without image inspection or QEMU."""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from q4os_historical_qcow2_contract import LabRefusal, verify_qcow2_contract  # noqa: E402


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("format", "raw"),
        ("virtual-size", 32 * 1024 * 1024),
        ("cluster-size", 4096),
        ("backing-filename", "foreign.img"),
        ("full-backing-filename", "foreign.img"),
    ],
)
def test_geometry_contract_rejects_incompatible_or_backed_claims(field, value):
    info = {
        "format": "qcow2",
        "virtual-size": 64 * 1024 * 1024,
        "cluster-size": 65536,
    }
    info[field] = value
    with pytest.raises(LabRefusal, match="QCOW2_GEOMETRY_OR_BACKING_INVALID"):
        verify_qcow2_contract(info)


def test_geometry_contract_accepts_matching_declared_fields():
    verify_qcow2_contract(
        {"format": "qcow2", "virtual-size": 64 * 1024 * 1024, "cluster-size": 65536}
    )
