"""CachyOS Archiso adapter, signing metadata, and boot manager contract tests."""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT / "assets/live") not in sys.path:
    sys.path.insert(0, str(ROOT / "assets/live"))

from gaslux_cachyos_archiso_adapter import (  # noqa: E402
    OFFICIAL_ISO_GPG_FINGERPRINT,
    OFFICIAL_ISO_GPG_UID,
    UPSTREAM_BOOT_MANAGERS,
    root_image_path,
    validate_bootloader_choice,
    validate_upstream_iso_signing_record,
)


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

    def test_non_dict_and_non_str_raise_type_error(self):
        with self.assertRaises(TypeError):
            root_image_path(["not", "a", "dict"])
        for field in ("label", "basedir", "rootImage"):
            config = dict(self.base, **{field: 123})
            with self.assertRaises(TypeError):
                root_image_path(config)

    def test_missing_or_extra_keys_rejected(self):
        with self.assertRaises(ValueError):
            root_image_path({"label": "CACHY", "basedir": "arch"})
        with self.assertRaises(ValueError):
            root_image_path(dict(self.base, extra="nope"))

    def test_valid_upstream_signing_record_stays_unauthorized(self):
        record = {
            "isoFilename": "cachyos-desktop-linux-261123.iso",
            "isoSha256": "a" * 64,
            "gpgKeyFingerprint": OFFICIAL_ISO_GPG_FINGERPRINT,
            "gpgUid": OFFICIAL_ISO_GPG_UID,
            "goodSignature": True,
            "detachedSigPresent": True,
        }
        outcome = validate_upstream_iso_signing_record(record)
        self.assertTrue(outcome["gpgFingerprintMatchesOfficial"])
        self.assertTrue(outcome["sourceRecordSelfReported"])
        self.assertFalse(outcome["liveGpgExecutionVerified"])
        self.assertFalse(outcome["stableCatalogEligible"])
        self.assertFalse(outcome["installationAuthorized"])

    def test_wrong_gpg_key_or_unverified_sig_rejected(self):
        base = {
            "isoFilename": "cachyos-desktop-linux-261123.iso",
            "isoSha256": "a" * 64,
            "gpgKeyFingerprint": OFFICIAL_ISO_GPG_FINGERPRINT,
            "gpgUid": OFFICIAL_ISO_GPG_UID,
            "goodSignature": True,
            "detachedSigPresent": True,
        }
        for bad in (
            {"gpgKeyFingerprint": "0" * 40},
            {"gpgUid": "Attacker <evil@example.com>"},
            {"goodSignature": False},
            {"detachedSigPresent": False},
            {"isoFilename": "mint-22.3.iso"},
            {"isoSha256": "bad"},
        ):
            with self.assertRaises(ValueError):
                validate_upstream_iso_signing_record(dict(base, **bad))

    def test_bootloader_matrix_enforces_gaslux_contract(self):
        self.assertEqual(set(UPSTREAM_BOOT_MANAGERS), {"grub", "systemd-boot", "limine", "refind"})
        self.assertEqual(validate_bootloader_choice("uefi", "gpt", "grub"), "grub")
        self.assertEqual(validate_bootloader_choice("bios", "mbr", "grub"), "grub")
        for args in (
            ("uefi", "gpt", "systemd-boot"),
            ("uefi", "gpt", "limine"),
            ("uefi", "gpt", "refind"),
            ("bios", "mbr", "systemd-boot"),
            ("bios", "mbr", "limine"),
            ("uefi", "mbr", "grub"),
            ("bios", "gpt", "grub"),
            ("uefi", "gpt", "unknown"),
        ):
            with self.assertRaises(ValueError):
                validate_bootloader_choice(*args)
