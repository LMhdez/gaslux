import unittest
from gaslux_cachyos_archiso_adapter import root_image_path


class TestCachyosArchisoAdapter(unittest.TestCase):
    base = {"label": "CACHY", "basedir": "arch", "rootImage": "arch/x86_64/airootfs.sfs"}

    def test_valid_sfs(self):
        config = dict(self.base, rootImage="arch/x86_64/airootfs.sfs")
        self.assertEqual(root_image_path(config), "arch/x86_64/airootfs.sfs")

    def test_valid_erofs(self):
        config = dict(self.base, rootImage="arch/x86_64/airootfs.erofs")
        self.assertEqual(root_image_path(config), "arch/x86_64/airootfs.erofs")

    def test_invalid_label(self):
        config = dict(self.base, label="bad label")
        with self.assertRaises(ValueError):
            root_image_path(config)

    def test_invalid_basedir(self):
        config = dict(self.base, basedir="../arch")
        with self.assertRaises(ValueError):
            root_image_path(config)

    def test_invalid_rootimage(self):
        config = dict(self.base, rootImage="../root.sfs")
        with self.assertRaises(ValueError):
            root_image_path(config)
