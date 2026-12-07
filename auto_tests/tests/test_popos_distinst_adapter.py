"""Behavioral tests for Pop!_OS distinst bootloader adapter."""

import unittest

from assets.live.gaslux_popos_distinst_adapter import select_popos_bootloader


class PoposDistinstAdapterTests(unittest.TestCase):
    def test_selects_systemd_boot_for_uefi_gpt_and_grub_for_bios_mbr(self):
        uefi = select_popos_bootloader('uefi', 'gpt', False)
        self.assertEqual(uefi['bootloader'], 'systemd-boot')
        self.assertTrue(uefi['esp_required'])
        bios = select_popos_bootloader('bios', 'mbr', False)
        self.assertEqual(bios['bootloader'], 'grub')
        self.assertFalse(bios['esp_required'])

    def test_rejects_secure_boot_and_mixed_layouts(self):
        with self.assertRaises(ValueError):
            select_popos_bootloader('uefi', 'gpt', True)
        with self.assertRaises(ValueError):
            select_popos_bootloader('uefi', 'mbr', False)


if __name__ == '__main__':
    unittest.main()
