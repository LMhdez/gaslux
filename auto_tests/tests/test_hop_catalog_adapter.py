"""Behavioral tests for Gaslux Hop catalog adapter."""

import unittest

from assets.live.gaslux_hop_catalog_adapter import validate_hop_catalog_entry


class HopCatalogAdapterTests(unittest.TestCase):
    def test_accepts_valid_entry_and_rejects_invalid(self):
        res = validate_hop_catalog_entry({'id': 'mint', 'sha256': 'A' * 64, 'min_disk_gib': 25})
        self.assertTrue(res['valid'])
        self.assertEqual(res['sha256'], 'a' * 64)
        with self.assertRaises(ValueError):
            validate_hop_catalog_entry({'id': 'mint', 'sha256': 'short', 'min_disk_gib': 25})
        with self.assertRaises(ValueError):
            validate_hop_catalog_entry({'id': 'mint', 'sha256': 'a' * 64, 'min_disk_gib': 10})

    def test_distribution_capabilities_consumes_hop_adapter(self):
        from pathlib import Path
        import sys
        sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'assets' / 'live'))
        from gaslux_distribution_capabilities import validate_catalog_entry_with_hop_adapter

        res = validate_catalog_entry_with_hop_adapter({'id': 'zorin', 'sha256': 'B' * 64, 'min_disk_gib': 30})
        self.assertTrue(res['valid'])
        self.assertEqual(res['sha256'], 'b' * 64)


if __name__ == '__main__':
    unittest.main()
