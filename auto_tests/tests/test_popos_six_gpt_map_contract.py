"""Synthetic, no-media regressions for the historical F-04 map contract."""

import importlib.util
import json
import unittest
from pathlib import Path

PATH = Path(__file__).resolve().parents[1] / "tools" / "gaslux_popos_six_gpt_map_contract.py"
SPEC = importlib.util.spec_from_file_location("popos_six_gpt_map", PATH)
assert SPEC and SPEC.loader
contract = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(contract)


class MapContractTests(unittest.TestCase):
    def setUp(self):
        self.backing = {
            "start": 0,
            "length": contract.SIZE,
            "depth": 1,
            "data": False,
            "zero": False,
        }

    def test_untrusted_backing_map_never_proves_or_authorizes(self):
        row = {**self.backing, "zero": True, "present": True, "compressed": False, "offset": 0}
        result = contract.classify_synthetic_map(json.dumps([row]))
        self.assertEqual(result["classification"], "UNTRUSTED_MAP_NO_CHILD_EXTENT_CLAIM")
        for key in (
            "mapProvenanceAuthenticated",
            "childEmptyProven",
            "recoveryProven",
            "writerAuthorized",
        ):
            self.assertIs(result[key], False)
        first = {**self.backing, "length": 4096}
        second = {**self.backing, "start": 4096, "length": contract.SIZE - 4096}
        self.assertFalse(
            contract.classify_synthetic_map(json.dumps([first, second]))["childEmptyProven"]
        )

    def test_child_data_zero_present_and_ambiguous_extents_are_rejected(self):
        for flags in (
            {"data": True, "zero": False},
            {"data": False, "zero": True},
            {"data": False, "zero": False, "present": True},
            {"data": False, "zero": False},
        ):
            with self.subTest(flags=flags), self.assertRaises(contract.MapRefusal):
                contract.classify_synthetic_map(json.dumps([{**self.backing, **flags, "depth": 0}]))

    def test_truncated_overlapping_gapped_and_invalid_extents_refused(self):
        first = {**self.backing, "length": 4096}
        for rows in (
            [],
            [first],
            [first, {**self.backing, "start": 2048, "length": contract.SIZE - 2048}],
            [first, {**self.backing, "start": 8192, "length": contract.SIZE - 8192}],
            [{**self.backing, "length": True}],
            [{**self.backing, "start": -1}],
            [{**self.backing, "unknown": True}],
            [{**self.backing, "present": False, "data": True}],
            [{**self.backing, "compressed": True}],
        ):
            with self.subTest(rows=rows), self.assertRaises(contract.MapRefusal):
                contract.classify_synthetic_map(json.dumps(rows))

    def test_malformed_duplicate_and_oversized_input_refused(self):
        for raw in (
            "",
            "{}",
            '[{"start":0,"start":1}]',
            "[" * 10000,
            " " * (contract.MAX_MAP_CHARS + 1),
        ):
            with self.subTest(prefix=raw[:30]), self.assertRaises(contract.MapRefusal):
                contract.classify_synthetic_map(raw)


if __name__ == "__main__":
    unittest.main()
