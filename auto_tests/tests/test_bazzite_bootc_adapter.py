"""Behavioral tests for Bazzite bootc atomic adapter."""

import unittest

from assets.live.gaslux_bazzite_bootc_adapter import validate_bazzite_bootc_plan


class BazziteBootcAdapterTests(unittest.TestCase):
    def test_accepts_uefi_gpt_with_sha256_digest_and_rejects_bios_mbr(self):
        plan = validate_bazzite_bootc_plan('uefi', 'gpt', 'sha256:' + 'b' * 64)
        self.assertEqual(plan['backend'], 'bootc-atomic')
        with self.assertRaises(ValueError):
            validate_bazzite_bootc_plan('bios', 'mbr', 'sha256:' + 'b' * 64)
        with self.assertRaises(ValueError):
            validate_bazzite_bootc_plan('uefi', 'gpt', 'latest')


if __name__ == '__main__':
    unittest.main()
