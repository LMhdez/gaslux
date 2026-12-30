"""In-memory regressions for historical Pop synthetic evidence denials."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator

sys.path.insert(0, str(Path(__file__).resolve().parent / "tools"))
import popos_historical_deny as gate  # noqa: E402


def full_map(**changes):
    row = {
        "start": 0,
        "length": gate.SYNTHETIC_DISK_BYTES,
        "depth": 1,
        "data": False,
        "zero": True,
    }
    row.update(changes)
    return json.dumps([row])


class HistoricalTraceTests(unittest.TestCase):
    def test_synthetic_text_does_not_authenticate_writes(self):
        report = gate.classify_declared_trace(
            "virtio_blk_handle_write sector 3188736 nsectors 1\n"
            "virtio_blk_handle_write sector 5285888 nsectors 8\n"
        )
        self.assertEqual(report["declaredWritesByPartition"], {"5": 1, "6": 1})
        self.assertEqual(report["declaredBytes"], 9 * 512)
        for field in (
            "evidenceOriginAuthenticated",
            "actualWritesConfined",
            "qemuProcessBound",
            "virtioDeviceBound",
            "observationComplete",
            "distinstExecutionAuthorized",
            "productionInstallationAuthorized",
        ):
            self.assertIs(report[field], False, field)

    def test_ambiguous_protected_or_unsupported_events_refuse(self):
        valid = "virtio_blk_handle_write sector 3188736 nsectors 1"
        for value in (
            "",
            "vda " + valid,
            valid + "\n" + "vdb " + valid,
            valid + " " + valid,
            valid + "\n\n",
            valid + "\r",
            valid + "\x00",
            "virtio_blk_handle_write sector 64 nsectors 1",
            "virtio_blk_handle_write sector 5285887 nsectors 2",
            "virtio_blk_handle_write sector 3188736 nsectors 0",
            "virtio_blk_handle_write_zeroes sector 3188736 nsectors 1",
            "system.flash0 pflash_write",
        ):
            with self.subTest(value=value[:60]), self.assertRaises(gate.HistoricalEvidenceRefusal):
                gate.classify_declared_trace(value)

    def test_synthetic_range_end_is_exclusive(self):
        accepted = "virtio_blk_handle_write sector 64006143 nsectors 1"
        rejected = "virtio_blk_handle_write sector 64006144 nsectors 1"
        self.assertEqual(
            gate.classify_declared_trace(accepted)["declaredWritesByPartition"]["6"], 1
        )
        with self.assertRaises(gate.HistoricalEvidenceRefusal):
            gate.classify_declared_trace(rejected)


class HistoricalQcowMapTests(unittest.TestCase):
    def test_declared_backing_only_map_never_proves_recovery(self):
        report = gate.classify_declared_qcow_map(full_map(compressed=False, present=True))
        self.assertTrue(report["declaredMapHasNoChildExtents"])
        for field in (
            "evidenceOriginAuthenticated",
            "actualChildEmpty",
            "backingChainAuthenticated",
            "windowsInPlaceRollbackProven",
            "productionInstallationAuthorized",
        ):
            self.assertIs(report[field], False, field)

    def test_child_data_zero_and_present_extents_refuse(self):
        for changes in (
            {"depth": 0, "data": True, "zero": False},
            {"depth": 0, "data": False, "zero": True, "present": False},
            {"depth": 0, "data": False, "zero": False, "present": True},
            {"depth": 0, "data": False, "zero": False, "present": False},
        ):
            with self.subTest(changes=changes), self.assertRaises(gate.HistoricalEvidenceRefusal):
                gate.classify_declared_qcow_map(full_map(**changes))

    def test_incomplete_ambiguous_and_conflicting_maps_refuse(self):
        for value in (
            "[]",
            "not json",
            '[{"start":0,"start":0}]',
            full_map(length=gate.SYNTHETIC_DISK_BYTES - 512),
            full_map(start=512),
            full_map(depth=True),
            full_map(foreign=True),
            full_map(compressed=True, data=True, zero=False),
            full_map(data=True, zero=True),
            full_map(present=False, data=True, zero=False),
            full_map(start=0, length=gate.SYNTHETIC_DISK_BYTES - 1),
        ):
            with self.subTest(value=value[:80]), self.assertRaises(gate.HistoricalEvidenceRefusal):
                gate.classify_declared_qcow_map(value)

    def test_split_map_cannot_hide_a_zero_mask(self):
        rows = [
            {"start": 0, "length": 4096, "depth": 0, "data": False, "zero": True},
            {
                "start": 4096,
                "length": gate.SYNTHETIC_DISK_BYTES - 4096,
                "depth": 1,
                "data": False,
                "zero": True,
            },
        ]
        with self.assertRaises(gate.HistoricalEvidenceRefusal):
            gate.classify_declared_qcow_map(json.dumps(rows))


class HistoricalSchemaTests(unittest.TestCase):
    def test_both_report_kinds_reject_authority_and_unknown_fields(self):
        path = Path(__file__).resolve().parents[1] / "schemas" / "popos-historical-deny.schema.json"
        schema = json.loads(path.read_text(encoding="utf-8"))
        Draft202012Validator.check_schema(schema)
        validator = Draft202012Validator(schema)
        reports = (
            gate.classify_declared_trace("virtio_blk_handle_write sector 3188736 nsectors 1"),
            gate.classify_declared_qcow_map(full_map()),
        )
        for report in reports:
            self.assertTrue(validator.is_valid(report))
            for key, value in report.items():
                if value is False:
                    with self.subTest(key=key):
                        self.assertFalse(validator.is_valid({**report, key: True}))
            self.assertFalse(validator.is_valid({**report, "unexpectedAuthority": True}))
            incomplete = dict(report)
            del incomplete["observationComplete"]
            self.assertFalse(validator.is_valid(incomplete))
        self.assertFalse(validator.is_valid({**reports[0], "actualChildEmpty": False}))
        self.assertFalse(validator.is_valid({**reports[1], "actualWritesConfined": False}))


if __name__ == "__main__":
    unittest.main()
