import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "assets/live"))

from gaslux_zorin_live_adapter import boot_paths  # noqa: E402


class _DictSubclass(dict):
    pass


class _StrSubclass(str):
    pass


class TestZorinLiveAdapter(unittest.TestCase):
    def test_valid_kernel_initrd_paths(self):
        metadata = {"kernel": "casper/vmlinuz", "initrd": "casper/initrd"}
        result = boot_paths(metadata)
        self.assertEqual(result, ("casper/vmlinuz", "casper/initrd"))

    def test_valid_efi_kernel_initrd_paths(self):
        metadata = {"kernel": "casper/vmlinuz.efi", "initrd": "casper/initrd.img"}
        result = boot_paths(metadata)
        self.assertEqual(result, ("casper/vmlinuz.efi", "casper/initrd.img"))

    def test_valid_initrd_variants_for_both_kernels(self):
        for kernel in ("casper/vmlinuz", "casper/vmlinuz.efi"):
            for initrd in (
                "casper/initrd",
                "casper/initrd.img",
                "casper/initrd.lz",
                "casper/initrd.gz",
                "casper/initrd.zstd",
            ):
                with self.subTest(kernel=kernel, initrd=initrd):
                    metadata = {"kernel": kernel, "initrd": initrd}
                    result = boot_paths(metadata)
                    self.assertEqual(result, (kernel, initrd))

    def test_invalid_kernel_raises(self):
        for bad_kernel in (
            "boot/vmlinuz",
            "casper/vmlinuz.old",
            "/casper/vmlinuz",
            "../casper/vmlinuz",
            "casper\\vmlinuz",
            "casper/vmlinuz ",
            "casper/vmlinuz\x00",
            "CASPER/VMLINUZ",
        ):
            with self.subTest(kernel=bad_kernel), self.assertRaises(ValueError):
                boot_paths({"kernel": bad_kernel, "initrd": "casper/initrd"})

    def test_invalid_initrd_raises(self):
        for bad_initrd in (
            "boot/initrd",
            "casper/initrd.xz",
            "/casper/initrd.img",
            "../casper/initrd.img",
            "casper\\initrd.img",
            "casper/initrd.img ",
            "casper/initrd.img\x00",
            "CASPER/INITRD.IMG",
        ):
            with self.subTest(initrd=bad_initrd), self.assertRaises(ValueError):
                boot_paths({"kernel": "casper/vmlinuz", "initrd": bad_initrd})

    def test_missing_and_extra_keys_raises(self):
        for bad in (
            {},
            {"kernel": "casper/vmlinuz"},
            {"initrd": "casper/initrd"},
            {"kernel": "casper/vmlinuz", "initrd": "casper/initrd", "extra": "value"},
        ):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                boot_paths(bad)

    def test_non_dict_and_subclass_raises(self):
        for bad in (
            None,
            [],
            "not a dict",
            _DictSubclass(kernel="casper/vmlinuz", initrd="casper/initrd"),
        ):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                boot_paths(bad)

    def test_non_string_values_and_subclass_raises(self):
        for bad in (
            {"kernel": 123, "initrd": "casper/initrd"},
            {"kernel": "casper/vmlinuz", "initrd": ["casper/initrd"]},
            {"kernel": True, "initrd": "casper/initrd"},
            {"kernel": _StrSubclass("casper/vmlinuz"), "initrd": "casper/initrd"},
            {"kernel": "casper/vmlinuz", "initrd": _StrSubclass("casper/initrd")},
        ):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                boot_paths(bad)


if __name__ == "__main__":
    unittest.main()
