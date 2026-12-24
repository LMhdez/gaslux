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

    def test_popos_preflight_uses_distinst_adapter(self):
        from pathlib import Path
        import sys
        sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'assets' / 'live'))
        from gaslux_lab_media_probe import ProbeRefusal
        from gaslux_popos_preflight import probe_popos

        with self.assertRaises(ProbeRefusal):
            probe_popos(
                iso_path='/tmp/missing.iso',
                iso_size=1024,
                iso_sha256='a' * 64,
                os_release_path='/tmp/missing-os-release',
                image_variant='generic',
                firmware='uefi',
                partition_style='gpt',
                secure_boot_enabled=True,
                bootloader='systemd-boot',
                full_disk_encryption=False,
                windows_shared_disk=False,
            )


if __name__ == '__main__':
    unittest.main()
