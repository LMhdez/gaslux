"""Pop!_OS preflight behavioral tests using stdlib unittest."""

from __future__ import annotations

import hashlib
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "assets/live"))

from gaslux_lab_media_probe import ProbeRefusal  # noqa: E402
from gaslux_popos_preflight import assess_popos_lifecycle, probe_popos  # noqa: E402


class TestPoposPreflightBehavior(unittest.TestCase):
    def setUp(self):
        self.contents = bytearray(40 * 2048)
        self.contents[32768:32775] = b"\x01CD001\x01"
        self.contents[34816:34823] = b"\xffCD001\x01"
        self.tmp_dir = self.path_factory()
        self.iso = self.tmp_dir / "pop.iso"
        self.iso.write_bytes(self.contents)
        self.os_release = self.tmp_dir / "os-release"
        self.os_release.write_text('ID=pop\nVERSION_ID="24.04"\n', encoding="utf-8")
        self.media = {
            "iso_path": str(self.iso),
            "iso_size": self.iso.stat().st_size,
            "iso_sha256": hashlib.sha256(self.contents).hexdigest(),
            "os_release_path": str(self.os_release),
            "image_variant": "generic",
            "firmware": "uefi",
            "partition_style": "gpt",
            "secure_boot_enabled": False,
            "bootloader": "systemd-boot",
            "full_disk_encryption": False,
            "windows_shared_disk": True,
        }

    def path_factory(self):
        import tempfile
        from pathlib import Path

        return Path(tempfile.mkdtemp())

    def test_supported_candidate_modes_uefi(self):
        outcome = probe_popos(**self.media)
        self.assertFalse(outcome["installationAuthorized"])
        self.assertFalse(outcome["isoToLiveIdentityBindingProven"])
        self.assertFalse(outcome["nativeInstallerAgentVerified"])
        self.assertEqual(outcome["backend"], "system76")
        self.assertEqual(outcome["imageVariant"], "generic")
        self.assertTrue(outcome["windowsSharedDisk"])
        self.assertFalse(outcome["fullDiskEncryptionRequested"])

    def test_supported_candidate_modes_bios(self):
        self.media.update(firmware="bios", partition_style="mbr", bootloader="grub")
        outcome = probe_popos(**self.media)
        self.assertFalse(outcome["installationAuthorized"])
        self.assertEqual(outcome["backend"], "system76")

    def test_unsafe_popos_candidates_rejected_secure_boot(self):
        self.media.update(secure_boot_enabled=True)
        with self.assertRaises(ProbeRefusal):
            probe_popos(**self.media)

    def test_unsafe_popos_candidates_rejected_variant(self):
        self.media.update(image_variant="unverified")
        with self.assertRaises(ProbeRefusal):
            probe_popos(**self.media)

    def test_unhashable_image_variants_are_refused(self):
        for variant in ([], {}):
            with self.subTest(variant=variant):
                self.media.update(image_variant=variant)
                with self.assertRaisesRegex(ProbeRefusal, "variant"):
                    probe_popos(**self.media)

    def test_unsafe_popos_candidates_rejected_mismatched_firmware_uefi_mbr(self):
        self.media.update(firmware="uefi", partition_style="mbr")
        with self.assertRaises(ProbeRefusal):
            probe_popos(**self.media)

    def test_unsafe_popos_candidates_rejected_mismatched_firmware_bios_gpt(self):
        self.media.update(firmware="bios", partition_style="gpt")
        with self.assertRaises(ProbeRefusal):
            probe_popos(**self.media)

    def test_unsafe_popos_candidates_rejected_bootloader(self):
        self.media.update(bootloader="grub")
        with self.assertRaises(ProbeRefusal):
            probe_popos(**self.media)

    def test_unsafe_popos_candidates_rejected_encryption(self):
        self.media.update(full_disk_encryption=True)
        with self.assertRaises(ProbeRefusal):
            probe_popos(**self.media)

    def test_unsafe_popos_candidates_rejected_sha(self):
        self.media.update(iso_sha256="0" * 64)
        with self.assertRaises(ProbeRefusal):
            probe_popos(**self.media)

    def test_unsafe_popos_candidates_rejected_windows_shared_disk_type(self):
        self.media.update(windows_shared_disk="false")
        with self.assertRaises(ProbeRefusal):
            probe_popos(**self.media)

    def test_untrusted_linux_identity_fails(self):
        self.os_release.write_text("ID=ubuntu\n", encoding="utf-8")
        with self.assertRaises(ProbeRefusal):
            probe_popos(**self.media)

    def test_non_shared_encryption_is_still_not_authorized(self):
        self.media["windows_shared_disk"] = False
        self.media["full_disk_encryption"] = True
        outcome = probe_popos(**self.media)
        self.assertFalse(outcome["installationAuthorized"])
        self.assertTrue(outcome["fullDiskEncryptionRequested"])
        self.assertFalse(outcome["windowsSharedDisk"])

    def test_assess_popos_lifecycle_truth_table(self):
        gates = (
            "source-authenticity",
            "windows-preflight",
            "install",
            "linux-first-boot",
            "windows-return",
            "linux-update-reboot",
            "uninstall-windows-integrity",
            "fault-injection-rollback",
        )
        for mask in range(1 << len(gates)):
            evidence = {gate: bool(mask & (1 << i)) for i, gate in enumerate(gates)}
            before = dict(evidence)
            result = assess_popos_lifecycle(evidence)
            self.assertEqual(evidence, before)
            self.assertEqual(
                result,
                {
                    "backend": "popos",
                    "missingGates": sorted(gate for gate in gates if not evidence[gate]),
                    "installationAuthorized": False,
                    "releaseEligible": False,
                },
            )
        for val in (None, 0, 1, "true", [], {}):
            result = assess_popos_lifecycle(dict.fromkeys(gates, val))
            self.assertEqual(result["missingGates"], sorted(gates))
            self.assertFalse(result["installationAuthorized"])
            self.assertFalse(result["releaseEligible"])
        self.assertEqual(assess_popos_lifecycle({})["missingGates"], sorted(gates))


if __name__ == "__main__":
    unittest.main()
