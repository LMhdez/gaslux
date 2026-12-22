"""Contract tests for Nobara 44 Calamares geometry and EFI/NVRAM delegation."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "assets/live"))
from gaslux_lab_media_probe import ProbeRefusal  # noqa: E402
from gaslux_nobara_calamares_adapter import (  # noqa: E402
    GASLUX_BOOT_LOADER,
    adapt_nobara_calamares_config,
    assert_no_calamares_nvram_writes,
    format_owned_efi_marker,
    grub_esp_stub_config,
    plan_nobara_efi_nvram_delegation,
    validate_nobara_geometry,
)

ROOT_UUID = "12345678-1234-1234-1234-123456789abc"
ESP_UUID = "ABCD-1234"
ESP_GUID = "11111111-2222-3333-4444-555555555555"
RUN_ID = "0123456789abcdef0123456789abcdef"

EFIBOOTMGR_SAMPLE = (
    f"Boot0001* Windows Boot Manager\tHD(1,GPT,{ESP_GUID},0x800,0x32000)"
    r"/File(\EFI\Microsoft\Boot\bootmgfw.efi)"
    "\n"
    f"Boot0002* Libertix\tHD(1,GPT,{ESP_GUID},0x800,0x32000)"
    r"/File(\EFI\Libertix\shimx64.efi)"
    "\n"
)


def _valid_partitions() -> list[dict]:
    return [
        {"mountPoint": "/", "uuid": ROOT_UUID, "fs": "ext4"},
        {"mountPoint": "/boot/efi", "uuid": ESP_UUID, "fs": "vfat"},
    ]


def test_single_root_ext4_geometry_reuses_provisioning_contract():
    plan = validate_nobara_geometry(_valid_partitions())
    assert plan["distributionId"] == "nobara"
    assert plan["backend"] == "nobara-calamares"
    assert plan["adminGroup"] == "wheel"
    assert plan["packageManager"] == "rpm"
    assert plan["initramfsCmd"] == ("dracut", "-f")
    assert plan["bootloaderRebuildCmd"] == ("grub2-mkconfig", "-o", "/boot/grub2/grub.cfg")
    assert plan["requiresSeparateBootPartition"] is False
    assert plan["grubPrefix"] == "/boot/grub2"
    assert plan["fstabEntries"] == (
        f"UUID={ROOT_UUID} / ext4 defaults 0 1",
        f"UUID={ESP_UUID} /boot/efi vfat umask=0077 0 2",
    )
    assert plan["efiStubConfig"] == (
        f"search --no-floppy --fs-uuid --set=root {ROOT_UUID}\n"
        "set prefix=($root)/boot/grub2\n"
        "configfile ($root)/boot/grub2/grub.cfg\n"
    )
    assert plan["calamaresDirectNvramWritesAllowed"] is False
    assert plan["writeAuthorized"] is False


@pytest.mark.parametrize(
    ("partitions", "kwargs"),
    [
        (
            [
                {"mountPoint": "/", "uuid": ROOT_UUID, "fs": "ext4"},
                {
                    "mountPoint": "/boot",
                    "uuid": "87654321-4321-4321-4321-cba987654321",
                    "fs": "ext4",
                },
                {"mountPoint": "/boot/efi", "uuid": ESP_UUID, "fs": "vfat"},
            ],
            {},
        ),
        (
            [
                {"mountPoint": "/", "uuid": ROOT_UUID, "fs": "ext4"},
                {
                    "mountPoint": "/",
                    "uuid": "87654321-4321-4321-4321-cba987654321",
                    "fs": "ext4",
                },
                {"mountPoint": "/boot/efi", "uuid": ESP_UUID, "fs": "vfat"},
            ],
            {},
        ),
        ([{"mountPoint": "/", "uuid": ROOT_UUID, "fs": "ext4"}], {}),
        (
            [
                {"mountPoint": "/", "uuid": ROOT_UUID, "fs": "btrfs"},
                {"mountPoint": "/boot/efi", "uuid": ESP_UUID, "fs": "vfat"},
            ],
            {},
        ),
        (
            [
                {"mountPoint": "/", "uuid": ROOT_UUID, "fs": "ext4"},
                {"mountPoint": "/boot/efi", "uuid": ESP_UUID, "fs": "ext4"},
            ],
            {},
        ),
        (
            [
                {"mountPoint": "/", "uuid": "bad", "fs": "ext4"},
                {"mountPoint": "/boot/efi", "uuid": ESP_UUID, "fs": "vfat"},
            ],
            {},
        ),
        (
            [
                {"mountPoint": "/", "uuid": ROOT_UUID, "fs": "ext4"},
                {"mountPoint": "/boot/efi", "uuid": "not-fat", "fs": "vfat"},
            ],
            {},
        ),
        (_valid_partitions(), {"secure_boot_enabled": True}),
        (_valid_partitions(), {"firmware_layout": "bios/mbr"}),
        (_valid_partitions(), {"firmware_layout": "uefi/mbr"}),
        (_valid_partitions(), {"disk_gib": 31}),
        (_valid_partitions(), {"ram_mib": 512}),
        (_valid_partitions(), {"os_release_id": "fedora"}),
        ([], {}),
    ],
)
def test_invalid_nobara_geometry_fails_closed(partitions, kwargs):
    with pytest.raises(ProbeRefusal):
        validate_nobara_geometry(partitions, **kwargs)


def test_calamares_overrides_preserve_nobara_unpack_and_delegate_efi():
    geometry = validate_nobara_geometry(_valid_partitions())
    overrides = adapt_nobara_calamares_config(geometry)
    assert overrides["skippedModules"] == ("partition", "nobaralvm")
    assert overrides["mountVerification"]["abortOnMountWarning"] is True
    assert overrides["unpackfs"]["source"] == "/run/rootfsbase"
    assert overrides["unpackfs"]["exclude"] == ("/usr/lib/nobara-desktops/",)
    assert overrides["bootloader"]["installEFIFallback"] is False
    assert overrides["bootloader"]["createEfiBootEntry"] is False
    assert overrides["bootloader"]["setBootNext"] is False
    assert overrides["bootloader"]["delegateToGasluxAdapter"] is True
    assert "/boot/efi/EFI/BOOT/BOOTX64.EFI" in overrides["bootloader"]["forbiddenStubPaths"]
    assert "/boot/efi/EFI/fedora/grub.cfg" in overrides["bootloader"]["forbiddenStubPaths"]
    assert overrides["shellprocess"]["lookupPartitionMount"] == "/"
    assert overrides["shellprocess"]["lookupPartitionUuid"] == ROOT_UUID
    assert overrides["shellprocess"]["stubContents"] == grub_esp_stub_config(ROOT_UUID)
    assert overrides["writeAuthorized"] is False


@pytest.mark.parametrize(
    "bad_script",
    [
        "efibootmgr -c -d /dev/sda -p 1 -L Nobara -l \\EFI\\fedora\\shimx64.efi",
        "efibootmgr -n 0003",
        "efibootmgr -o 0003,0001",
        "efibootmgr -b 0003 -B",
        "installEFIFallback: true",
        "installEFIFallback = true",
    ],
)
def test_direct_calamares_nvram_and_fallback_writes_are_rejected(bad_script):
    with pytest.raises(ProbeRefusal):
        assert_no_calamares_nvram_writes(bad_script)


def test_efi_nvram_delegation_reuses_bootentry_matcher():
    delegation = plan_nobara_efi_nvram_delegation(
        efibootmgr_verbose_output=EFIBOOTMGR_SAMPLE,
        recovery_run_id=RUN_ID,
        esp_partition_number=1,
        esp_partition_guid=ESP_GUID,
        root_uuid=ROOT_UUID,
    )
    assert delegation["windowsBootEntries"] == ("0001",)
    assert delegation["ownedGasluxBootEntries"] == ("0002",)
    assert delegation["windowsBootEntryPreserved"] is True
    assert delegation["delegatedToGasluxAdapter"] is True
    assert delegation["calamaresDirectNvramWritesAllowed"] is False
    assert delegation["fallbackEfiOverwriteAllowed"] is False
    assert delegation["ownerMarkerPreview"] == (
        f"{RUN_ID}\n0002\n1\n{ESP_GUID}\n{GASLUX_BOOT_LOADER}\n"
    )
    assert delegation["writeAuthorized"] is False


def test_efi_nvram_delegation_without_existing_owned_entry():
    windows_only = EFIBOOTMGR_SAMPLE.splitlines()[0] + "\n"
    delegation = plan_nobara_efi_nvram_delegation(
        efibootmgr_verbose_output=windows_only,
        recovery_run_id=RUN_ID,
        esp_partition_number=1,
        esp_partition_guid=ESP_GUID,
        root_uuid=ROOT_UUID,
    )
    assert delegation["windowsBootEntries"] == ("0001",)
    assert delegation["ownedGasluxBootEntries"] == ()
    assert delegation["ownerMarkerPreview"] is None
    assert "create_and_prioritize_owned_bootentry" in delegation["delegatedActions"]


def test_owner_marker_rejects_bad_inputs():
    with pytest.raises(ProbeRefusal):
        format_owned_efi_marker(
            recovery_run_id="short",
            bootnum="0002",
            esp_partition_number=1,
            esp_partition_guid=ESP_GUID,
        )
    with pytest.raises(ProbeRefusal):
        format_owned_efi_marker(
            recovery_run_id=RUN_ID,
            bootnum="0002",
            esp_partition_number=1,
            esp_partition_guid=ESP_GUID,
            loader_path=r"\EFI\fedora\shimx64.efi",
        )


def test_efi_bridge_script_defaults_to_plan_only_and_gates_apply():
    bridge = ROOT / "assets/live/gaslux-nobara-efi-adapter.sh"
    res = subprocess.run(
        [
            "bash",
            str(bridge),
            "--root-uuid",
            ROOT_UUID,
            "--recovery-run-id",
            RUN_ID,
            "--esp-num",
            "1",
            "--esp-guid",
            ESP_GUID,
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    assert res.stdout == grub_esp_stub_config(ROOT_UUID)

    refused = subprocess.run(
        [
            "bash",
            str(bridge),
            "--apply-lab-vm",
            "--root-uuid",
            ROOT_UUID,
            "--recovery-run-id",
            RUN_ID,
            "--esp-num",
            "1",
            "--esp-guid",
            ESP_GUID,
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert refused.returncode != 0
    assert "GASLUX_NOBARA_LAB_VM_WRITE_OPT_IN=1" in refused.stderr
