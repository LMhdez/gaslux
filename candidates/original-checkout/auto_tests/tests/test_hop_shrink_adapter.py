import unittest
from gaslux_hop_shrink_adapter import reclaimable_bytes


class TestReclaimableBytes(unittest.TestCase):
    def test_valid(self):
        geometry = {
            "currentBytes": 8192,
            "minimumBytes": 4096,
            "targetBytes": 6144,
            "alignmentBytes": 512,
        }
        self.assertEqual(reclaimable_bytes(geometry), 2048)

    def test_minimum_bytes_zero(self):
        geometry = {
            "currentBytes": 8192,
            "minimumBytes": 0,
            "targetBytes": 6144,
            "alignmentBytes": 512,
        }
        with self.assertRaises(ValueError):
            reclaimable_bytes(geometry)

    def test_target_bytes_6000(self):
        geometry = {
            "currentBytes": 8192,
            "minimumBytes": 4096,
            "targetBytes": 6000,
            "alignmentBytes": 512,
        }
        with self.assertRaises(ValueError):
            reclaimable_bytes(geometry)

    def test_alignment_bytes_768(self):
        geometry = {
            "currentBytes": 8192,
            "minimumBytes": 4096,
            "targetBytes": 6144,
            "alignmentBytes": 768,
        }
        with self.assertRaises(ValueError):
            reclaimable_bytes(geometry)

    def test_current_bytes_true(self):
        geometry = {
            "currentBytes": True,
            "minimumBytes": 4096,
            "targetBytes": 6144,
            "alignmentBytes": 512,
        }
        with self.assertRaises(ValueError):
            reclaimable_bytes(geometry)


if __name__ == "__main__":
    unittest.main()
