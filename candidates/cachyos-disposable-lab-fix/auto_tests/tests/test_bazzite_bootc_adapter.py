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

    def test_bazzite_preflight_uses_bootc_adapter(self):
        from pathlib import Path
        import sys
        sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'assets' / 'live'))
        from gaslux_bazzite_preflight import probe_bazzite
        from gaslux_lab_media_probe import ProbeRefusal

        with self.assertRaises(ProbeRefusal):
            probe_bazzite(
                iso_path='/tmp/missing.iso',
                iso_size=1024,
                iso_sha256='a' * 64,
                os_release_path='/tmp/missing-os-release',
                firmware='bios',
                partition_style='mbr',
                secure_boot_enabled=False,
                bootloader='grub',
                ram_mib=8192,
                target_disk_gib=60,
                target_root_fs='btrfs',
                installer_kind='fedora-atomic-native',
            )


if __name__ == '__main__':
    unittest.main()
