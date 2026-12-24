import unittest
from gaslux_mint_live_adapter import boot_paths


class TestBootPaths(unittest.TestCase):
    def test_valid_vmlinuz_initrd_img(self):
        metadata = {"kernel": "casper/vmlinuz", "initrd": "casper/initrd.img"}
        self.assertEqual(boot_paths(metadata), ("casper/vmlinuz", "casper/initrd.img"))

    def test_valid_vmlinuz_efi_initrd_lz(self):
        metadata = {"kernel": "casper/vmlinuz.efi", "initrd": "casper/initrd.lz"}
        self.assertEqual(boot_paths(metadata), ("casper/vmlinuz.efi", "casper/initrd.lz"))

    def test_valid_vmlinuz_initrd_gz(self):
        metadata = {"kernel": "casper/vmlinuz", "initrd": "casper/initrd.gz"}
        self.assertEqual(boot_paths(metadata), ("casper/vmlinuz", "casper/initrd.gz"))

    def test_valid_vmlinuz_efi_initrd_zstd(self):
        metadata = {"kernel": "casper/vmlinuz.efi", "initrd": "casper/initrd.zstd"}
        self.assertEqual(boot_paths(metadata), ("casper/vmlinuz.efi", "casper/initrd.zstd"))

    def test_valid_vmlinuz_initrd_plain(self):
        metadata = {"kernel": "casper/vmlinuz", "initrd": "casper/initrd"}
        self.assertEqual(boot_paths(metadata), ("casper/vmlinuz", "casper/initrd"))

    def test_reject_non_dict(self):
        with self.assertRaises(ValueError):
            boot_paths(None)
        with self.assertRaises(ValueError):
            boot_paths([])
        with self.assertRaises(ValueError):
            boot_paths("not a dict")

    def test_reject_wrong_keys(self):
        with self.assertRaises(ValueError):
            boot_paths({"kernel": "casper/vmlinuz"})
        with self.assertRaises(ValueError):
            boot_paths({"initrd": "casper/initrd.img"})
        with self.assertRaises(ValueError):
            boot_paths({"kernel": "casper/vmlinuz", "initrd": "casper/initrd.img", "extra": "key"})

    def test_reject_non_str_values(self):
        with self.assertRaises(ValueError):
            boot_paths({"kernel": 123, "initrd": "casper/initrd.img"})
        with self.assertRaises(ValueError):
            boot_paths({"kernel": "casper/vmlinuz", "initrd": ["casper/initrd.img"]})
        with self.assertRaises(ValueError):
            boot_paths({"kernel": True, "initrd": "casper/initrd.img"})

    def test_reject_invalid_kernel(self):
        with self.assertRaises(ValueError):
            boot_paths({"kernel": "casper/vmlinuz.old", "initrd": "casper/initrd.img"})
        with self.assertRaises(ValueError):
            boot_paths({"kernel": "boot/vmlinuz", "initrd": "casper/initrd.img"})

    def test_reject_invalid_initrd(self):
        with self.assertRaises(ValueError):
            boot_paths({"kernel": "casper/vmlinuz", "initrd": "casper/initrd.xz"})
        with self.assertRaises(ValueError):
            boot_paths({"kernel": "casper/vmlinuz", "initrd": "boot/initrd.img"})


if __name__ == "__main__":
    unittest.main()
