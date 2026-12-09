import unittest


class TestMintLiveAdapter(unittest.TestCase):
    def test_boot_paths_valid(self):
        from gaslux_mint_live_adapter import boot_paths
        self.assertEqual(boot_paths({"kernel": "casper/vmlinuz", "initrd": "casper/initrd.img"}), ("casper/vmlinuz", "casper/initrd.img"))
        self.assertEqual(boot_paths({"kernel": "casper/vmlinuz.efi", "initrd": "casper/initrd.lz"}), ("casper/vmlinuz.efi", "casper/initrd.lz"))

    def test_boot_paths_invalid_type(self):
        from gaslux_mint_live_adapter import boot_paths
        with self.assertRaises(ValueError):
            boot_paths("not-a-dict")
        with self.assertRaises(ValueError):
            boot_paths({"kernel": 123, "initrd": "casper/initrd.img"})

    def test_boot_paths_invalid_kernel(self):
        from gaslux_mint_live_adapter import boot_paths
        with self.assertRaises(ValueError):
            boot_paths({"kernel": "boot/vmlinuz", "initrd": "casper/initrd.img"})

    def test_boot_paths_invalid_initrd(self):
        from gaslux_mint_live_adapter import boot_paths
        with self.assertRaises(ValueError):
            boot_paths({"kernel": "casper/vmlinuz", "initrd": "casper/initrd.bad"})

    def test_match_mint_with_casper_metadata(self):
        from assets.live.gaslux_distribution_capabilities import match_mint_223_iso_descriptor
        candidate = {
            "id": "mint",
            "isoInstaller": "https://pub.linuxmint.io/stable/22.3/linuxmint-22.3-cinnamon-64bit.iso",
            "isoInstallerSha256": "a081ab202cfda17f6924128dbd2de8b63518ac0531bcfe3f1a1b88097c459bd4",
            "isoInstallerSizeBytes": 3091660800,
        }
        res = match_mint_223_iso_descriptor(candidate, casper_metadata={"kernel": "casper/vmlinuz", "initrd": "casper/initrd.img"})
        self.assertIn("casperBootPaths", res)
        self.assertEqual(res["casperBootPaths"], ("casper/vmlinuz", "casper/initrd.img"))
