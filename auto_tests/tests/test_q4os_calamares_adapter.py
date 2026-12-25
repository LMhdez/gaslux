import unittest

from gaslux_q4os_calamares_adapter import (
    ProbeRefusal,
    root_uuid,
    validate_calamares_target_plan,
    validate_live_handoff_plan,
    validate_uninstall_rollback_evidence,
    validate_update_persistence_evidence,
)

_ROOT_UUID = "12345678-1234-1234-1234-123456789abc"
_SHA_A = "a" * 64
_SHA_B = "b" * 64


def _valid_handoff(**overrides):
    plan = {
        "sourceKind": "native-live-calamares",
        "osReleaseId": "debian",
        "debianVersionId": "13",
        "q4osVersion": "6.11-deb13u1",
        "isoSha256": _SHA_A,
        "firmware": "uefi",
        "partitionStyle": "gpt",
        "bootloader": "grub",
        "secureBootEnabled": False,
        "liveRootSquashfsPresent": True,
        "kernelEntry": "vmlinuz-6.12.122+deb13-amd64",
        "initrdEntry": "initrd.img-6.12.122+deb13-amd64",
        "isoFdBoundToQemu": False,
    }
    plan.update(overrides)
    return plan


def _valid_uefi_target(**overrides):
    plan = {
        "sourceKind": "native-live-calamares",
        "transactionId": "tx-q4os-20261225",
        "diskIdentity": "gpt-disk-guid:11111111-2222-3333-4444-555555555555",
        "firmware": "uefi",
        "partitionStyle": "gpt",
        "logicalSectorSize": 512,
        "secureBootEnabled": False,
        "eraseDisk": False,
        "interactivePartitioning": False,
        "formatWindowsEsp": False,
        "installEfiFallback": False,
        "grubInstallForce": False,
        "espWritePaths": ["EFI/q4os-tx-20261225/grubx64.efi"],
        "efiDebianOwnedByTransaction": False,
        "efibootmgrMutations": True,
        "nvramBackupVerified": True,
        "enabledHooks": ["/usr/sbin/debian_adjust3.sh"],
        "partitions": [
            {
                "role": "esp",
                "mountPoint": "/boot/efi",
                "startByte": 1048576,
                "sizeBytes": 104857600,
                "mutate": False,
            },
            {
                "role": "windows-data",
                "startByte": 105906176,
                "sizeBytes": 50 * 1024**3,
                "mutate": False,
            },
            {
                "role": "linux-root",
                "mountPoint": "/",
                "filesystem": "ext4",
                "uuid": _ROOT_UUID,
                "ownedByTransaction": True,
                "startByte": 60 * 1024**3,
                "sizeBytes": 25 * 1024**3,
            },
        ],
    }
    plan.update(overrides)
    return plan


def _valid_bios_target(**overrides):
    plan = {
        "sourceKind": "native-live-calamares",
        "transactionId": "tx-q4os-bios-001",
        "diskIdentity": "mbr-disk-sig:0x12345678",
        "firmware": "bios",
        "partitionStyle": "mbr",
        "logicalSectorSize": 512,
        "secureBootEnabled": False,
        "mbrFreePrimarySlots": 1,
        "usesExtendedLogicalChain": False,
        "eraseDisk": False,
        "interactivePartitioning": False,
        "formatWindowsEsp": False,
        "installEfiFallback": False,
        "grubInstallForce": False,
        "enabledHooks": [],
        "partitions": [
            {
                "role": "windows-data",
                "startByte": 1048576,
                "sizeBytes": 40 * 1024**3,
                "mutate": False,
            },
            {
                "role": "linux-root",
                "mountPoint": "/",
                "filesystem": "ext4",
                "uuid": _ROOT_UUID,
                "ownedByTransaction": True,
                "startByte": 50 * 1024**3,
                "sizeBytes": 25 * 1024**3,
            },
        ],
    }
    plan.update(overrides)
    return plan


class TestQ4OSCalamaresAdapter(unittest.TestCase):
    """Test suite for the q4os_calamares_adapter module."""

    def test_valid_root_returns_uuid(self):
        """Verify that a valid root partition returns its UUID."""
        partitions = [{"mountPoint": "/", "uuid": _ROOT_UUID}]
        self.assertEqual(root_uuid(partitions), _ROOT_UUID)

    def test_empty_list_raises_probe_refusal(self):
        with self.assertRaises(ProbeRefusal):
            root_uuid([])

    def test_duplicate_root_raises_probe_refusal(self):
        partitions = [
            {"mountPoint": "/", "uuid": _ROOT_UUID},
            {"mountPoint": "/", "uuid": "87654321-4321-4321-4321-cba987654321"},
        ]
        with self.assertRaises(ProbeRefusal):
            root_uuid(partitions)

    def test_invalid_uuid_raises_probe_refusal(self):
        with self.assertRaises(ProbeRefusal):
            root_uuid([{"mountPoint": "/", "uuid": "not-a-valid-uuid"}])

    def test_non_list_input_raises_probe_refusal(self):
        with self.assertRaises(ProbeRefusal):
            root_uuid("not-a-list")

    def test_valid_root_with_ordinary_non_root_entry(self):
        partitions = [
            {"mountPoint": "/boot/efi", "uuid": "ABCD-1234"},
            {"mountPoint": "/", "uuid": _ROOT_UUID},
        ]
        self.assertEqual(root_uuid(partitions), _ROOT_UUID)

    def test_valid_root_with_malformed_entry_raises_probe_refusal(self):
        valid_root = {"mountPoint": "/", "uuid": _ROOT_UUID}
        for bad_entry in (None, "bad", 123, []):
            with self.subTest(bad_entry=bad_entry), self.assertRaises(ProbeRefusal):
                root_uuid([valid_root, bad_entry])

    def test_non_string_or_missing_root_uuid_raises_probe_refusal(self):
        for bad_entry in (
            {"mountPoint": "/", "uuid": None},
            {"mountPoint": "/", "uuid": True},
            {"mountPoint": "/", "uuid": 42},
            {"mountPoint": "/"},
        ):
            with self.subTest(bad_entry=bad_entry), self.assertRaises(ProbeRefusal):
                root_uuid([bad_entry])

    def test_live_handoff_accepts_uefi_gpt_and_bios_mbr_without_authorizing_install(self):
        for fw, table in (("uefi", "gpt"), ("bios", "mbr")):
            result = validate_live_handoff_plan(_valid_handoff(firmware=fw, partitionStyle=table))
            self.assertEqual(result["mode"], f"{fw}/{table}")
            self.assertTrue(result["handoffReadyForLabOnly"])
            self.assertFalse(result["installationAuthorized"])
            self.assertFalse(result["productionStorageWritesAuthorized"])

    def test_live_handoff_rejects_invalid_inputs(self):
        bad_cases = [
            {"sourceKind": "windows-winsetup-folder"},
            {"osReleaseId": "q4os"},
            {"debianVersionId": "12"},
            {"q4osVersion": "../6.11"},
            {"isoSha256": "Z" * 64},
            {"firmware": "uefi", "partitionStyle": "mbr"},
            {"firmware": "bios", "partitionStyle": "gpt"},
            {"bootloader": "systemd-boot"},
            {"secureBootEnabled": True},
            {"secureBootEnabled": 0},
            {"liveRootSquashfsPresent": False},
            {"kernelEntry": "../vmlinuz"},
            {"initrdEntry": "bad-initrd"},
            {"isoFdBoundToQemu": "false"},
        ]
        for change in bad_cases:
            with self.subTest(change=change), self.assertRaises(ProbeRefusal):
                validate_live_handoff_plan(_valid_handoff(**change))

    def test_uefi_target_plan_valid_and_reports_unresolved_hooks(self):
        result = validate_calamares_target_plan(_valid_uefi_target())
        self.assertEqual(result["mode"], "uefi/gpt")
        self.assertEqual(result["unresolvedHookHazards"], ["/usr/sbin/debian_adjust3.sh"])
        self.assertTrue(result["planShapeValid"])
        self.assertFalse(result["installationAuthorized"])
        self.assertFalse(result["productionStorageWritesAuthorized"])

    def test_uefi_target_plan_rejects_efi_fallback_and_windows_esp_writes(self):
        bad_cases = [
            {"installEfiFallback": True},
            {"installEfiFallback": None},
            {"espWritePaths": ["EFI/BOOT/BOOTX64.EFI"]},
            {"espWritePaths": ["EFI/Microsoft/Boot/bootmgfw.efi"]},
            {"espWritePaths": ["EFI/debian/grubx64.efi"]},
            {"espWritePaths": []},
            {"grubInstallForce": True},
            {"nvramBackupVerified": False},
            {"formatWindowsEsp": True},
            {"eraseDisk": True},
            {"interactivePartitioning": True},
            {"diskIdentity": "/dev/sda"},
            {"diskIdentity": "/dev/nvme0n1p2"},
        ]
        for change in bad_cases:
            with self.subTest(change=change), self.assertRaises(ProbeRefusal):
                validate_calamares_target_plan(_valid_uefi_target(**change))

    def test_uefi_target_allows_efi_debian_only_when_transaction_owned(self):
        result = validate_calamares_target_plan(
            _valid_uefi_target(
                espWritePaths=["EFI/debian/grubx64.efi"],
                efiDebianOwnedByTransaction=True,
            )
        )
        self.assertTrue(result["planShapeValid"])
        self.assertFalse(result["installationAuthorized"])

    def test_bios_mbr_target_plan_and_sector_exact_addressing(self):
        result = validate_calamares_target_plan(_valid_bios_target())
        self.assertEqual(result["mode"], "bios/mbr")
        self.assertFalse(result["installationAuthorized"])

        # 512-byte sectors: limit is 2^32 * 512 = 2 TiB; refuse crossing it.
        limit_512 = (2**32) * 512
        with self.assertRaises(ProbeRefusal):
            validate_calamares_target_plan(
                _valid_bios_target(
                    logicalSectorSize=512,
                    partitions=[
                        {
                            "role": "linux-root",
                            "mountPoint": "/",
                            "filesystem": "ext4",
                            "uuid": _ROOT_UUID,
                            "ownedByTransaction": True,
                            "startByte": limit_512 - 4096,
                            "sizeBytes": 8192,
                        }
                    ],
                )
            )

        # 4096-byte sectors: same byte offset fits strictly inside 2^32 * 4096.
        ok_4k = validate_calamares_target_plan(
            _valid_bios_target(
                logicalSectorSize=4096,
                partitions=[
                    {
                        "role": "linux-root",
                        "mountPoint": "/",
                        "filesystem": "ext4",
                        "uuid": _ROOT_UUID,
                        "ownedByTransaction": True,
                        "startByte": limit_512 - 4096,
                        "sizeBytes": 8192,
                    }
                ],
            )
        )
        self.assertEqual(ok_4k["logicalSectorSize"], 4096)

    def test_bios_mbr_rejects_slot_exhaustion_extended_chain_and_overlap(self):
        bad_cases = [
            {"mbrFreePrimarySlots": 0},
            {"mbrFreePrimarySlots": 5},
            {"usesExtendedLogicalChain": True},
            {"installEfiFallback": True},
            {"grubInstallForce": True},
        ]
        for change in bad_cases:
            with self.subTest(change=change), self.assertRaises(ProbeRefusal):
                validate_calamares_target_plan(_valid_bios_target(**change))

        # Overlapping extents
        with self.assertRaises(ProbeRefusal):
            validate_calamares_target_plan(
                _valid_bios_target(
                    partitions=[
                        {
                            "role": "windows-data",
                            "startByte": 1048576,
                            "sizeBytes": 4096 * 10,
                            "mutate": False,
                        },
                        {
                            "role": "linux-root",
                            "mountPoint": "/",
                            "filesystem": "ext4",
                            "uuid": _ROOT_UUID,
                            "ownedByTransaction": True,
                            "startByte": 1048576 + 4096,
                            "sizeBytes": 4096 * 10,
                        },
                    ]
                )
            )

        # Protected Windows partition mutation refused
        with self.assertRaises(ProbeRefusal):
            validate_calamares_target_plan(
                _valid_bios_target(
                    partitions=[
                        {
                            "role": "winre",
                            "startByte": 1048576,
                            "sizeBytes": 4096 * 10,
                            "mutate": True,
                        },
                        {
                            "role": "linux-root",
                            "mountPoint": "/",
                            "filesystem": "ext4",
                            "uuid": _ROOT_UUID,
                            "ownedByTransaction": True,
                            "startByte": 1048576 + 4096 * 20,
                            "sizeBytes": 4096 * 10,
                        },
                    ]
                )
            )

    def test_update_persistence_evidence_contract(self):
        uefi_ok = validate_update_persistence_evidence(
            {
                "firmware": "uefi",
                "partitionStyle": "gpt",
                "packageManager": "apt",
                "updateGrubRan": True,
                "updateInitramfsRan": True,
                "postUpdateKernel": "vmlinuz-6.12.125+deb13-amd64",
                "postUpdateInitrd": "initrd.img-6.12.125+deb13-amd64",
                "rootUuidBefore": _ROOT_UUID,
                "rootUuidAfter": _ROOT_UUID,
                "windowsBootManagerSha256Before": _SHA_A,
                "windowsBootManagerSha256After": _SHA_A,
                "postUpdateLinuxRebootVerified": True,
                "postUpdateWindowsRebootVerified": True,
            }
        )
        self.assertTrue(uefi_ok["postUpdateRebootsVerified"])
        self.assertFalse(uefi_ok["releaseEligible"])

        # Changed Windows Boot Manager hash refused
        with self.assertRaises(ProbeRefusal):
            validate_update_persistence_evidence(
                {
                    "firmware": "uefi",
                    "partitionStyle": "gpt",
                    "packageManager": "apt",
                    "updateGrubRan": True,
                    "updateInitramfsRan": True,
                    "postUpdateKernel": "vmlinuz-6.12.125+deb13-amd64",
                    "postUpdateInitrd": "initrd.img-6.12.125+deb13-amd64",
                    "rootUuidBefore": _ROOT_UUID,
                    "rootUuidAfter": _ROOT_UUID,
                    "windowsBootManagerSha256Before": _SHA_A,
                    "windowsBootManagerSha256After": _SHA_B,
                }
            )

        # BIOS/MBR uses mbrBootCode hash
        bios_partial = validate_update_persistence_evidence(
            {
                "firmware": "bios",
                "partitionStyle": "mbr",
                "packageManager": "apt",
                "updateGrubRan": True,
                "updateInitramfsRan": True,
                "postUpdateKernel": "vmlinuz-6.12.125+deb13-amd64",
                "postUpdateInitrd": "initrd.img-6.12.125+deb13-amd64",
                "rootUuidBefore": _ROOT_UUID,
                "rootUuidAfter": _ROOT_UUID,
                "mbrBootCodeSha256Before": _SHA_A,
                "mbrBootCodeSha256After": _SHA_A,
                "postUpdateLinuxRebootVerified": "true",
                "postUpdateWindowsRebootVerified": True,
            }
        )
        self.assertFalse(bios_partial["postUpdateRebootsVerified"])

    def test_uninstall_rollback_evidence_contract(self):
        base = {
            "transactionId": "tx-q4os-rb-0001",
            "firmware": "uefi",
            "partitionStyle": "gpt",
            "ownedArtifacts": ["EFI/q4os-tx-rb-0001/grubx64.efi"],
            "unownedArtifactModified": False,
            "partitionGeometrySha256Before": _SHA_A,
            "partitionGeometrySha256After": _SHA_A,
            "bcdSha256Before": _SHA_A,
            "bcdSha256After": _SHA_A,
            "winreSha256Before": _SHA_A,
            "winreSha256After": _SHA_A,
            "espWindowsSha256Before": _SHA_A,
            "espWindowsSha256After": _SHA_A,
            "postRollbackWindowsBootVerified": True,
        }
        result = validate_uninstall_rollback_evidence(base)
        self.assertTrue(result["windowsBaselineRestored"])
        self.assertTrue(result["postRollbackWindowsBootVerified"])
        self.assertFalse(result["windowsInPlaceRollbackProven"])
        self.assertFalse(result["releaseEligible"])

        for bad in (
            {**base, "ownedArtifacts": ["EFI/Microsoft/Boot/bootmgfw.efi"]},
            {**base, "ownedArtifacts": ["EFI/BOOT/BOOTX64.EFI"]},
            {**base, "unownedArtifactModified": True},
            {**base, "winreSha256After": _SHA_B},
            {**base, "bcdSha256After": _SHA_B},
        ):
            with self.subTest(bad=bad), self.assertRaises(ProbeRefusal):
                validate_uninstall_rollback_evidence(bad)

        # BIOS/MBR rollback checks MBR hash
        bios_rb = {
            "transactionId": "tx-q4os-rb-0002",
            "firmware": "bios",
            "partitionStyle": "mbr",
            "ownedArtifacts": ["gaslux-q4os-root"],
            "unownedArtifactModified": False,
            "partitionGeometrySha256Before": _SHA_A,
            "partitionGeometrySha256After": _SHA_A,
            "bcdSha256Before": _SHA_A,
            "bcdSha256After": _SHA_A,
            "winreSha256Before": _SHA_A,
            "winreSha256After": _SHA_A,
            "mbrSha256Before": _SHA_A,
            "mbrSha256After": _SHA_A,
            "postRollbackWindowsBootVerified": False,
        }
        self.assertFalse(
            validate_uninstall_rollback_evidence(bios_rb)["postRollbackWindowsBootVerified"]
        )

    def test_a7_path_traversal_and_protected_esp_bypasses_refused(self):
        bypass_paths = [
            "EFI/foo/../Microsoft/Boot/bootmgfw.efi",
            "EFI//Microsoft/Boot/bootmgfw.efi",
            "EFI/./Microsoft/Boot/bootmgfw.efi",
            "Boot/BCD",
            "boot\\bcd",
            "EFI//debian/grubx64.efi",
            "/EFI/q4os/grubx64.efi",
            "EFI/q4os/grubx64.efi/",
            " EFI/q4os/grubx64.efi",
            "EFI/q4os\x00/grubx64.efi",
        ]
        base_rb = {
            "transactionId": "tx-q4os-rb-0003",
            "firmware": "uefi",
            "partitionStyle": "gpt",
            "ownedArtifacts": ["EFI/q4os-tx-rb-0003/grubx64.efi"],
            "unownedArtifactModified": False,
            "partitionGeometrySha256Before": _SHA_A,
            "partitionGeometrySha256After": _SHA_A,
            "bcdSha256Before": _SHA_A,
            "bcdSha256After": _SHA_A,
            "winreSha256Before": _SHA_A,
            "winreSha256After": _SHA_A,
            "espWindowsSha256Before": _SHA_A,
            "espWindowsSha256After": _SHA_A,
            "postRollbackWindowsBootVerified": True,
        }
        for bad_path in bypass_paths:
            with self.subTest(target_path=bad_path), self.assertRaises(ProbeRefusal):
                validate_calamares_target_plan(
                    _valid_uefi_target(espWritePaths=[bad_path], efiDebianOwnedByTransaction=True)
                )
            with self.subTest(rollback_path=bad_path), self.assertRaises(ProbeRefusal):
                validate_uninstall_rollback_evidence({**base_rb, "ownedArtifacts": [bad_path]})

    def test_a7_strict_booleans_and_required_safety_flags_enforced(self):
        required_false_uefi = (
            "secureBootEnabled",
            "eraseDisk",
            "interactivePartitioning",
            "formatWindowsEsp",
            "grubInstallForce",
            "installEfiFallback",
        )
        for key in required_false_uefi:
            plan_omitted = _valid_uefi_target()
            del plan_omitted[key]
            with self.subTest(omitted=key), self.assertRaises(ProbeRefusal):
                validate_calamares_target_plan(plan_omitted)
            for bad_val in (True, 0, 1, "false", None):
                with self.subTest(key=key, bad_val=bad_val), self.assertRaises(ProbeRefusal):
                    validate_calamares_target_plan(_valid_uefi_target(**{key: bad_val}))

        bios_omitted = _valid_bios_target()
        del bios_omitted["usesExtendedLogicalChain"]
        with self.assertRaises(ProbeRefusal):
            validate_calamares_target_plan(bios_omitted)

        # Partition mutate must be explicit bool False on protected Windows roles.
        for bad_mutate in (1, 0, "false", None, True):
            parts = [dict(p) for p in _valid_uefi_target()["partitions"]]
            parts[0]["mutate"] = bad_mutate
            with self.subTest(bad_mutate=bad_mutate), self.assertRaises(ProbeRefusal):
                validate_calamares_target_plan(_valid_uefi_target(partitions=parts))
        parts_missing = [dict(p) for p in _valid_uefi_target()["partitions"]]
        del parts_missing[0]["mutate"]
        with self.assertRaises(ProbeRefusal):
            validate_calamares_target_plan(_valid_uefi_target(partitions=parts_missing))

        # Omitted unownedArtifactModified in rollback refused.
        bad_rb = {
            "transactionId": "tx-q4os-rb-0004",
            "firmware": "uefi",
            "partitionStyle": "gpt",
            "ownedArtifacts": ["EFI/q4os-tx-rb-0004/grubx64.efi"],
            "partitionGeometrySha256Before": _SHA_A,
            "partitionGeometrySha256After": _SHA_A,
            "bcdSha256Before": _SHA_A,
            "bcdSha256After": _SHA_A,
            "winreSha256Before": _SHA_A,
            "winreSha256After": _SHA_A,
            "espWindowsSha256Before": _SHA_A,
            "espWindowsSha256After": _SHA_A,
        }
        with self.assertRaises(ProbeRefusal):
            validate_uninstall_rollback_evidence(bad_rb)

    def test_a7_disk_identity_allowlist_and_mbr_geometry_bounds(self):
        for bad_disk in (
            "/dev/mmcblk0",
            "/dev/loop0",
            "/dev/dm-0",
            "/dev/nbd0",
            "/dev/mapper/cryptroot",
            "/dev/sda",
            " gpt-disk-guid:11111111-2222-3333-4444-555555555555",
            "unknown:12345678",
        ):
            with self.subTest(disk=bad_disk), self.assertRaises(ProbeRefusal):
                validate_calamares_target_plan(_valid_uefi_target(diskIdentity=bad_disk))

        for good_disk in (
            "gpt-disk-guid:11111111-2222-3333-4444-555555555555",
            "mbr-disk-sig:0x12345678",
            "wwn:0x5000c500deadbeef",
            "serial:VM-DISK-0001",
        ):
            res = validate_calamares_target_plan(_valid_uefi_target(diskIdentity=good_disk))
            self.assertTrue(res["planShapeValid"])

        # startByte == 0 must be refused (overlaps MBR/GPT sector 0).
        with self.assertRaises(ProbeRefusal):
            validate_calamares_target_plan(
                _valid_bios_target(
                    partitions=[
                        {
                            "role": "linux-root",
                            "mountPoint": "/",
                            "filesystem": "ext4",
                            "uuid": _ROOT_UUID,
                            "ownedByTransaction": True,
                            "startByte": 0,
                            "sizeBytes": 4096 * 10,
                        }
                    ]
                )
            )

        # BIOS/MBR primary slot overflow: 2 existing + 3 free = 5 > 4.
        with self.assertRaises(ProbeRefusal):
            validate_calamares_target_plan(_valid_bios_target(mbrFreePrimarySlots=3))

        # Exact exclusive MBR end byte == 2^32 * 512 is allowed; +512 is refused.
        limit_512 = (2**32) * 512
        exact_ok = validate_calamares_target_plan(
            _valid_bios_target(
                logicalSectorSize=512,
                partitions=[
                    {
                        "role": "linux-root",
                        "mountPoint": "/",
                        "filesystem": "ext4",
                        "uuid": _ROOT_UUID,
                        "ownedByTransaction": True,
                        "startByte": limit_512 - 4096,
                        "sizeBytes": 4096,
                    }
                ],
            )
        )
        self.assertEqual(exact_ok["mode"], "bios/mbr")
        with self.assertRaises(ProbeRefusal):
            validate_calamares_target_plan(
                _valid_bios_target(
                    logicalSectorSize=512,
                    partitions=[
                        {
                            "role": "linux-root",
                            "mountPoint": "/",
                            "filesystem": "ext4",
                            "uuid": _ROOT_UUID,
                            "ownedByTransaction": True,
                            "startByte": limit_512 - 4096,
                            "sizeBytes": 4096 + 512,
                        }
                    ],
                )
            )

        # Subclass of str cannot bypass validation.
        class SneakyStr(str):
            pass

        with self.assertRaises(ProbeRefusal):
            validate_live_handoff_plan(
                _valid_handoff(sourceKind=SneakyStr("native-live-calamares"))
            )


if __name__ == "__main__":
    unittest.main()
