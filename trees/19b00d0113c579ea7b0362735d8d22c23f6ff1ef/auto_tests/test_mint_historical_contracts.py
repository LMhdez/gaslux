"""Synthetic-only tests of selected historical Mint A/B contracts."""
from __future__ import annotations

import hashlib
import importlib.util
import unittest
from pathlib import Path

SPEC = importlib.util.spec_from_file_location(
    "mint_historical_contracts",
    Path(__file__).parent / "fixtures" / "mint_historical" / "contracts.py",
)
assert SPEC and SPEC.loader
contracts = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(contracts)

FULL = 137_460_187_136


class CapacityContractTests(unittest.TestCase):
    def test_historical_early_shortfall_and_late_upper_bound(self):
        early = contracts.capacity_only(
            phase="early", full_allocated_bytes=FULL, available_bytes=94_807_687_168
        )
        self.assertEqual(early["minimumFreeBytesRequired"], 867_710_795_776)
        self.assertEqual(early["capacityShortfallBytes"], 772_903_108_608)
        self.assertEqual(early["result"], "BLOCKED_CAPACITY")
        late = contracts.capacity_only(phase="late", full_allocated_bytes=FULL, available_bytes=0)
        self.assertEqual(late["minimumFreeBytesRequired"], 558_430_683_136)

    def test_quota_limits_capacity_and_missing_quota_is_not_proven(self):
        need = 6 * FULL + 40 * contracts.GIB
        unknown = contracts.capacity_only(
            phase="early", full_allocated_bytes=FULL, available_bytes=need
        )
        self.assertEqual(unknown["result"], "CAPACITY_ONLY")
        self.assertEqual(unknown["quotaStatus"], "not-observable")
        for field in ("inputProvenanceVerified", "checkpointReadyForReview",
                      "windowsGuestBootsAuthorized", "productionInstallAuthorized",
                      "releaseEligible", "compressionAssumedForCapacity"):
            self.assertFalse(unknown[field])
        bounded = contracts.capacity_only(
            phase="early", full_allocated_bytes=FULL, available_bytes=need + 1,
            quota_remaining_bytes=need - 1,
        )
        self.assertEqual(bounded["quotaStatus"], "caller-supplied")
        self.assertEqual(bounded["capacityShortfallBytes"], 1)
        self.assertEqual(bounded["result"], "BLOCKED_CAPACITY")

    def test_invalid_budget_inputs_are_rejected(self):
        for kwargs in (
            {"phase": "other", "full_allocated_bytes": FULL, "available_bytes": 1},
            {"phase": "early", "full_allocated_bytes": True, "available_bytes": 1},
            {"phase": "early", "full_allocated_bytes": FULL, "available_bytes": -1},
            {"phase": "early", "full_allocated_bytes": FULL, "available_bytes": 1,
             "quota_remaining_bytes": True},
        ):
            with self.subTest(kwargs=kwargs), self.assertRaises(contracts.ContractError):
                contracts.capacity_only(**kwargs)


class InventoryContractTests(unittest.TestCase):
    def test_all_four_phases_require_both_inventories_without_granting_authority(self):
        complete = {"fileInventories": {
            "esp": {"available": True, "fileSha256": {"/EFI/Boot/bootx64.efi": "a" * 64}},
            "recovery": {"available": True, "fileSha256": {"/Recovery/Winre.wim": "b" * 64}},
        }}
        for phase, labels in contracts.F03_SOURCES.items():
            with self.subTest(phase=phase):
                result = contracts.inventory_only(
                    phase=phase, sources={label: complete for label in labels}
                )
                self.assertTrue(result["inventoryComplete"])
                self.assertFalse(result["predecessorsAuthenticated"])
                self.assertFalse(result["nextGuestBootAuthorizedByThisGate"])
                self.assertFalse(result["productionInstallAuthorized"])
                self.assertFalse(result["releaseEligible"])

    def test_missing_unavailable_or_noncanonical_resources_are_not_complete(self):
        good = {"available": True, "fileSha256": {"/Recovery/Winre.wim": "a" * 64}}
        for bad in (None, {"available": False}, {"available": True, "fileSha256": {}},
                    {"available": True, "fileSha256": {"/EFI/../foreign": "b" * 64}},
                    {"available": True, "fileSha256": {"/EFI/file": "not-a-digest"}}):
            manifest = {"fileInventories": {"esp": bad, "recovery": good}}
            result = contracts.inventory_only(
                phase="after_windows_a", sources={"arm_a_after_windows": manifest}
            )
            self.assertFalse(result["inventoryComplete"])
            self.assertNotEqual(result["inventoryStatus"]["arm_a_after_windows:esp"], "complete")
            self.assertEqual(result["inventoryStatus"]["arm_a_after_windows:recovery"], "complete")

    def test_missing_or_foreign_source_set_is_rejected(self):
        for sources in ({}, {"arm_b_preboot": {}}, {"unexpected": {}}):
            with self.subTest(sources=sources), self.assertRaises(contracts.ContractError):
                contracts.inventory_only(phase="before_windows_a", sources=sources)


class OffsetContractTests(unittest.TestCase):
    def test_fixed_granularity_changed_windows_and_absolute_offsets(self):
        base = b"a" * contracts.CHUNK_BYTES + b"b" * contracts.CHUNK_BYTES
        changed = b"a" * contracts.CHUNK_BYTES + b"c" * contracts.CHUNK_BYTES
        report = contracts.analyze_partition_windows(
            lambda count, pos: base[pos : pos + count],
            lambda count, pos: changed[pos : pos + count],
            partition_bytes=len(base),
            disk_start_byte=2048 * 512,
            expected_before_sha256=hashlib.sha256(base).hexdigest(),
            expected_after_sha256=hashlib.sha256(changed).hexdigest(),
        )
        self.assertEqual(report["changedWindowCount"], 1)
        self.assertEqual(
            report["listedChangedWindows"][0]["partitionRelativeByteOffset"],
            contracts.CHUNK_BYTES,
        )
        self.assertEqual(
            report["listedChangedWindows"][0]["diskAbsoluteByteOffset"],
            2048 * 512 + contracts.CHUNK_BYTES,
        )
        self.assertFalse(report["writerAttributionProven"])
        self.assertFalse(report["byteExactOffsetsProven"])
        self.assertTrue(report["offsetMapComplete"])

    def test_incomplete_read_or_wrong_digest_never_passes(self):
        blob = b"a" * contracts.CHUNK_BYTES
        digest = hashlib.sha256(blob).hexdigest()
        for fault in ("partial", "bad_digest", "bad_size"):
            with self.subTest(fault=fault), self.assertRaisesRegex(
                contracts.ContractError, "BLOCKED_EVIDENCE"
            ):
                contracts.analyze_partition_windows(
                    lambda n, pos, fault=fault: blob[
                        pos : pos + n - (1 if fault == "partial" else 0)
                    ],
                    lambda n, pos: blob[pos : pos + n],
                    partition_bytes=len(blob) - (1 if fault == "bad_size" else 0),
                    disk_start_byte=0,
                    expected_before_sha256=digest,
                    expected_after_sha256=("f" * 64 if fault == "bad_digest" else digest),
                )


if __name__ == "__main__":
    unittest.main()
