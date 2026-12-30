import unittest
from gaslux_zorin_live_adapter import boot_paths


class TestZorinLiveAdapter(unittest.TestCase):
    def test_valid_kernel_initrd_paths(self):
        metadata = {"kernel": "casper/vmlinuz", "initrd": "casper/initrd"}
        result = boot_paths(metadata)
        self.assertEqual(result, ("casper/vmlinuz", "casper/initrd"))

    def test_valid_efi_kernel_initrd_paths(self):
        metadata = {"kernel": "casper/vmlinuz.efi", "initrd": "casper/initrd.img"}
        result = boot_paths(metadata)
        self.assertEqual(result, ("casper/vmlinuz.efi", "casper/initrd.img"))

    def test_valid_initrd_variants(self):
        for initrd in (
            "casper/initrd",
            "casper/initrd.img",
            "casper/initrd.lz",
            "casper/initrd.gz",
            "casper/initrd.zstd",
        ):
            with self.subTest(initrd=initrd):
                metadata = {"kernel": "casper/vmlinuz", "initrd": initrd}
                result = boot_paths(metadata)
                self.assertEqual(result, ("casper/vmlinuz", initrd))

    def test_invalid_kernel_raises(self):
        metadata = {"kernel": "boot/vmlinuz", "initrd": "casper/initrd"}
        with self.assertRaises(ValueError):
            boot_paths(metadata)

    def test_invalid_initrd_raises(self):
        metadata = {"kernel": "casper/vmlinuz", "initrd": "boot/initrd"}
        with self.assertRaises(ValueError):
            boot_paths(metadata)

    def test_missing_keys_raises(self):
        metadata = {"kernel": "casper/vmlinuz"}
        with self.assertRaises(ValueError):
            boot_paths(metadata)

    def test_extra_keys_raises(self):
        metadata = {"kernel": "casper/vmlinuz", "initrd": "casper/initrd", "extra": "value"}
        with self.assertRaises(ValueError):
            boot_paths(metadata)

    def test_non_dict_raises(self):
        with self.assertRaises(ValueError):
            boot_paths("not a dict")

    def test_non_string_values_raises(self):
        metadata = {"kernel": 123, "initrd": "casper/initrd"}
        with self.assertRaises(ValueError):
            boot_paths(metadata)


if __name__ == "__main__":
    unittest.main()
