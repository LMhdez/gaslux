import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "assets/live"))

from gaslux_mint_live_adapter import boot_paths  # noqa: E402


class _DictSubclass(dict):
    pass


class _StrSubclass(str):
    pass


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

    def test_reject_non_dict_and_subclass(self):
        for bad in (
            None,
            [],
            "not a dict",
            _DictSubclass(kernel="casper/vmlinuz", initrd="casper/initrd.img"),
        ):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                boot_paths(bad)

    def test_reject_wrong_keys(self):
        for bad in (
            {},
            {"kernel": "casper/vmlinuz"},
            {"initrd": "casper/initrd.img"},
            {"kernel": "casper/vmlinuz", "initrd": "casper/initrd.img", "extra": "key"},
        ):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                boot_paths(bad)

    def test_reject_non_str_values_and_subclass(self):
        for bad in (
            {"kernel": 123, "initrd": "casper/initrd.img"},
            {"kernel": "casper/vmlinuz", "initrd": ["casper/initrd.img"]},
            {"kernel": True, "initrd": "casper/initrd.img"},
            {"kernel": _StrSubclass("casper/vmlinuz"), "initrd": "casper/initrd.img"},
            {"kernel": "casper/vmlinuz", "initrd": _StrSubclass("casper/initrd.img")},
        ):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                boot_paths(bad)

    def test_reject_invalid_kernel(self):
        for bad_kernel in (
            "casper/vmlinuz.old",
            "boot/vmlinuz",
            "/casper/vmlinuz",
            "../casper/vmlinuz",
            "casper\\vmlinuz",
            "casper/vmlinuz ",
            "casper/vmlinuz\x00",
            "CASPER/VMLINUZ",
        ):
            with self.subTest(kernel=bad_kernel), self.assertRaises(ValueError):
                boot_paths({"kernel": bad_kernel, "initrd": "casper/initrd.img"})

    def test_reject_invalid_initrd(self):
        for bad_initrd in (
            "casper/initrd.xz",
            "boot/initrd.img",
            "/casper/initrd.img",
            "../casper/initrd.img",
            "casper\\initrd.img",
            "casper/initrd.img ",
            "casper/initrd.img\x00",
            "CASPER/INITRD.IMG",
        ):
            with self.subTest(initrd=bad_initrd), self.assertRaises(ValueError):
                boot_paths({"kernel": "casper/vmlinuz", "initrd": bad_initrd})


if __name__ == "__main__":
    unittest.main()
