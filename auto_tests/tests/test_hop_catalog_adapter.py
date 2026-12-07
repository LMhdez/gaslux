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


if __name__ == '__main__':
    unittest.main()
