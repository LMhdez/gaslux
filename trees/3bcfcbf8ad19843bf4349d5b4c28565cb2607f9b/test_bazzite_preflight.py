"""Comprehensive unit test suite for gaslux_bazzite_preflight using standard unittest."""

import hashlib
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "assets/live"))
<<<<<<< HEAD
from gaslux_bazzite_preflight import assess_bazzite_lifecycle, probe_bazzite  # noqa: E402
=======
from gaslux_bazzite_preflight import probe_bazzite, assess_bazzite_lifecycle  # noqa: E402
>>>>>>> a6c82af9d60162eba9d150edfa1ff13b937e85bb
from gaslux_lab_media_probe import ProbeRefusal  # noqa: E402


class TestBazzitePreflight(unittest.TestCase):
    def setUp(self):
        import tempfile

        self.tmp_dir = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self.tmp_dir.name)

        data = bytearray(40 * 2048)
        data[32768:32775] = b"\x01CD001\x01"
        data[34816:34823] = b"\xffCD001\x01"
        iso = self.tmp_path / "atomic.iso"
        iso.write_bytes(data)
        os_release = self.tmp_path / "os-release"
        os_release.write_text(
            'ID=fedora\nPRETTY_NAME="Fedora Linux 42 (Bazzite)"\nOSTREE_VERSION=42\n',
            encoding="utf-8",
        )
        self.media = {
            "iso_path": str(iso),
            "iso_size": iso.stat().st_size,
            "iso_sha256": hashlib.sha256(data).hexdigest(),
            "os_release_path": str(os_release),
            "firmware": "uefi",
            "partition_style": "gpt",
            "secure_boot_enabled": False,
            "bootloader": "grub",
            "ram_mib": 8192,
            "target_disk_gib": 64,
            "target_root_fs": "btrfs",
            "installer_kind": "fedora-atomic-native",
        }

    def tearDown(self):
        self.tmp_dir.cleanup()

    def test_probe_bazzite_success(self):
        result = probe_bazzite(**self.media)
        self.assertIsInstance(result, dict)
        self.assertEqual(result["osReleaseId"], "fedora")
        self.assertFalse(result["atomicDeploymentVerified"])
        self.assertFalse(result["nativeInstallerVerified"])
        self.assertFalse(result["manualKeyEnrollmentSupported"])

    def test_probe_bazzite_refusals(self):
        # Test invalid firmware/partition
        bad = dict(self.media, firmware="bios", partition_style="mbr")
        with self.assertRaises(ProbeRefusal):
            probe_bazzite(**bad)

        # Test secure boot enabled
        bad = dict(self.media, secure_boot_enabled=True)
        with self.assertRaises(ProbeRefusal):
            probe_bazzite(**bad)

        # Test insufficient RAM
        bad = dict(self.media, ram_mib=4096)
        with self.assertRaises(ProbeRefusal):
            probe_bazzite(**bad)

        # Test insufficient disk
        bad = dict(self.media, target_disk_gib=30)
        with self.assertRaises(ProbeRefusal):
            probe_bazzite(**bad)

        # Test unsupported root filesystem
        bad = dict(self.media, target_root_fs="ext4")
        with self.assertRaises(ProbeRefusal):
            probe_bazzite(**bad)

        # Test unsupported installer kind
        bad = dict(self.media, installer_kind="calamares")
        with self.assertRaises(ProbeRefusal):
            probe_bazzite(**bad)

    def test_assess_bazzite_lifecycle(self):
        evidence = {
            "source-authenticity": True,
            "windows-preflight": True,
            "install": True,
            "linux-first-boot": True,
            "windows-return": True,
            "linux-update-reboot": True,
            "uninstall-windows-integrity": True,
            "fault-injection-rollback": True,
        }
        res = assess_bazzite_lifecycle(evidence)
        self.assertEqual(res["backend"], "bazzite")
        self.assertFalse(res["releaseEligible"])
        self.assertFalse(res["installationAuthorized"])
        self.assertEqual(res["missingGates"], [])


if __name__ == "__main__":
    unittest.main()
