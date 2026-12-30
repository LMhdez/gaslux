"""Contract tests for Nobara 44 Calamares geometry and EFI/NVRAM delegation."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "assets/live"))
from gaslux_lab_media_probe import ProbeRefusal  # noqa: E402
from gaslux_nobara_calamares_adapter import (  # noqa: E402
    GASLUX_BOOT_LOADER,
    NOBARA_PINNED_ISO_FILES,
    assert_no_calamares_nvram_writes,
    format_owned_efi_marker,
    grub_esp_stub_config,
    plan_nobara_efi_nvram_delegation,
    plan_nobara_rollback,
    plan_nobara_update_persistence,
    validate_nobara_geometry,
    verify_nobara_calamares_iso_files,
    verify_nobara_premounted_target,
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


def test_nobara_efi_adapter_rejects_foreign_or_unowned_efi_dir_before_write(tmp_path):
    esp = tmp_path / "esp"
    efi_dir = esp / "EFI" / "Libertix"
    efi_dir.mkdir(parents=True)
    sentinel = efi_dir / "grub.cfg"
    sentinel.write_text("foreign-grub-cfg\n", encoding="utf-8")
    (efi_dir / ".libertix-owner").write_text("f" * 32 + "\n", encoding="utf-8")
    stage_dir = tmp_path / "stage"
    stage_dir.mkdir()
    (stage_dir / "shimx64.efi").write_bytes(b"MZ")
    (stage_dir / "grubx64.efi").write_bytes(b"MZ")

    adapter = ROOT / "assets" / "live" / "gaslux-nobara-efi-adapter.sh"
    res = subprocess.run(
        [
            "bash",
            str(adapter),
            "--apply-lab-vm",
            "--esp-mount", str(esp),
            "--root-uuid", ROOT_UUID,
            "--recovery-run-id", RUN_ID,
            "--esp-num", "1",
            "--esp-guid", ESP_GUID,
            "--efi-stage-dir", str(stage_dir),
        ],
        env={**os.environ, "GASLUX_NOBARA_LAB_VM_WRITE_OPT_IN": "1"},
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode != 0
    assert sentinel.read_text(encoding="utf-8") == "foreign-grub-cfg\n"
    assert not (efi_dir / "shimx64.efi").exists()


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

    rollback_refused = subprocess.run(
        [
            "bash",
            str(bridge),
            "--rollback-lab-vm",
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
    assert rollback_refused.returncode != 0
    assert "GASLUX_NOBARA_LAB_VM_WRITE_OPT_IN=1" in rollback_refused.stderr


def test_verify_pinned_calamares_iso_files_rejects_tampering_and_symlinks(tmp_path):
    rootfs = tmp_path / "squashfs"
    rootfs.mkdir()
    # Missing files fail closed.
    with pytest.raises(ProbeRefusal, match="Missing pinned Calamares file"):
        verify_nobara_calamares_iso_files(rootfs)

    # Mismatched SHA-256 fails closed.
    for rel_path in NOBARA_PINNED_ISO_FILES:
        target = rootfs / rel_path.lstrip("/")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("tampered", encoding="utf-8")
    with pytest.raises(ProbeRefusal, match="SHA-256 mismatch"):
        verify_nobara_calamares_iso_files(rootfs)

    # Symlink fails closed.
    first_rel = next(iter(NOBARA_PINNED_ISO_FILES))
    first_path = rootfs / first_rel.lstrip("/")
    first_path.unlink()
    first_path.symlink_to("/etc/passwd")
    with pytest.raises(ProbeRefusal, match="Symlink refused"):
        verify_nobara_calamares_iso_files(rootfs)


def test_premounted_target_and_override_rendering():
    geometry = validate_nobara_geometry(_valid_partitions())
    mounts = [
        {"mountPoint": "/", "fs": "ext4", "uuid": ROOT_UUID, "readOnly": False},
        {"mountPoint": "/boot/efi", "fs": "vfat", "uuid": ESP_UUID, "readOnly": False},
    ]
    res = verify_nobara_premounted_target(mounts, geometry)
    assert res["premountedVerified"] is True
    assert res["writeAuthorized"] is False

    # Reject read-only mount, separate /boot, or wrong UUID.
    with pytest.raises(ProbeRefusal, match="read-only"):
        verify_nobara_premounted_target(
            [{"mountPoint": "/", "fs": "ext4", "uuid": ROOT_UUID, "readOnly": True}, mounts[1]],
            geometry,
        )
    with pytest.raises(ProbeRefusal, match="Separate /boot"):
        verify_nobara_premounted_target(
            mounts + [{"mountPoint": "/boot", "fs": "ext4", "uuid": ROOT_UUID, "readOnly": False}],
            geometry,
        )
    with pytest.raises(ProbeRefusal, match="root UUID"):
        verify_nobara_premounted_target(
            [
                {"mountPoint": "/", "fs": "ext4", "uuid": "87654321-4321-4321-4321-cba987654321"},
                mounts[1],
            ],
            geometry,
        )


def test_update_persistence_and_rollback_enforce_ownership():
    marker = format_owned_efi_marker(
        recovery_run_id=RUN_ID,
        bootnum="0002",
        esp_partition_number=1,
        esp_partition_guid=ESP_GUID,
    )
    stub = grub_esp_stub_config(ROOT_UUID)
    grub_cfg = "insmod blscfg\nblscfg\n"

    persisted = plan_nobara_update_persistence(
        root_uuid=ROOT_UUID,
        recovery_run_id=RUN_ID,
        grub_cfg_text=grub_cfg,
        efi_stub_text=stub,
        owner_marker_text=marker,
        nvram_verbose_output=EFIBOOTMGR_SAMPLE,
        esp_partition_number=1,
        esp_partition_guid=ESP_GUID,
    )
    assert persisted["updatePersistenceVerified"] is True
    assert persisted["ownedBootNum"] == "0002"
    assert persisted["writeAuthorized"] is False

    # Reject drifted stub or foreign owner marker.
    with pytest.raises(ProbeRefusal, match="stub drifted"):
        plan_nobara_update_persistence(
            root_uuid=ROOT_UUID,
            recovery_run_id=RUN_ID,
            grub_cfg_text=grub_cfg,
            efi_stub_text="search --set=root wrong\n",
            owner_marker_text=marker,
            nvram_verbose_output=EFIBOOTMGR_SAMPLE,
            esp_partition_number=1,
            esp_partition_guid=ESP_GUID,
        )

    rollback = plan_nobara_rollback(
        efibootmgr_verbose_output=EFIBOOTMGR_SAMPLE,
        recovery_run_id=RUN_ID,
        esp_partition_number=1,
        esp_partition_guid=ESP_GUID,
        owner_marker_text=marker,
    )
    assert rollback["deleteOwnedBootNum"] == "0002"
    assert rollback["restoreWindowsBootNum"] == "0001"
    assert rollback["removeOwnedEfiDir"] == "EFI/Libertix"
    assert rollback["writeAuthorized"] is False

    # Reject rollback if recovery_run_id does not match marker or Windows entry is absent.
    with pytest.raises(ProbeRefusal, match="recovery_run_id mismatch"):
        plan_nobara_rollback(
            efibootmgr_verbose_output=EFIBOOTMGR_SAMPLE,
            recovery_run_id="f" * 32,
            esp_partition_number=1,
            esp_partition_guid=ESP_GUID,
            owner_marker_text=marker,
        )
    with pytest.raises(ProbeRefusal, match="Windows Boot Manager"):
        plan_nobara_rollback(
            efibootmgr_verbose_output=EFIBOOTMGR_SAMPLE.splitlines()[1] + "\n",
            recovery_run_id=RUN_ID,
            esp_partition_number=1,
            esp_partition_guid=ESP_GUID,
            owner_marker_text=marker,
        )


def test_nobara_efi_rollback_refuses_nvram_mutation_before_ownership_proof(tmp_path: Path) -> None:
    esp = tmp_path / "esp"
    efi_dir = esp / "EFI/Libertix"
    ms_dir = esp / "EFI/Microsoft/Boot"
    efi_dir.mkdir(parents=True)
    ms_dir.mkdir(parents=True)
    (ms_dir / "bootmgfw.efi").write_text("MZ_SYNTHETIC", encoding="utf-8")
    (efi_dir / ".libertix-owner").write_text(
        format_owned_efi_marker(
            recovery_run_id=RUN_ID,
            bootnum="0002",
            esp_partition_number=1,
            esp_partition_guid=ESP_GUID,
        ),
        encoding="utf-8",
    )

    calls_log = tmp_path / "efibootmgr.calls"
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    fake_efi = fake_bin / "efibootmgr"
    fake_efi.write_text(
        "#!/bin/bash\n"
        f"echo \"$*\" >> '{calls_log}'\n"
        "if [[ \"$1\" == \"-v\" ]]; then\n"
        "  printf 'Boot0002* Libertix\\tHD(1,GPT,"
        + ESP_GUID
        + ",0x800,0x32000)/\\\\EFI\\\\Libertix\\\\shimx64.efi\\n'\n"
        "  exit 0\n"
        "fi\n"
        "exit 99\n",
        encoding="utf-8",
    )
    fake_efi.chmod(0o755)

    env = os.environ.copy()
    env["PATH"] = f"{fake_bin}:{env.get('PATH', '')}"
    env["GASLUX_NOBARA_LAB_VM_WRITE_OPT_IN"] = "1"
    env["DISK"] = "/dev/null"
    env["WINDOWS_DISK"] = "/dev/null"

    # Case 1: wrong recovery_run_id with missing Windows Boot Manager entry
    res = subprocess.run(
        [
            "bash",
            str(ROOT / "assets/live/gaslux-nobara-efi-adapter.sh"),
            "--rollback-lab-vm",
            "--esp-mount",
            str(esp),
            "--root-uuid",
            ROOT_UUID,
            "--recovery-run-id",
            "f" * 32,
            "--esp-num",
            "1",
            "--esp-guid",
            ESP_GUID,
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode != 0
    calls = calls_log.read_text(encoding="utf-8").splitlines() if calls_log.exists() else []
    assert all(line.strip() == "-v" for line in calls), f"Unexpected NVRAM mutations: {calls}"

    # Case 2: bootnum in marker does not match an owned Libertix NVRAM entry
    calls_log.unlink(missing_ok=True)
    (efi_dir / ".libertix-owner").write_text(
        format_owned_efi_marker(
            recovery_run_id=RUN_ID,
            bootnum="0009",
            esp_partition_number=1,
            esp_partition_guid=ESP_GUID,
        ),
        encoding="utf-8",
    )
    res2 = subprocess.run(
        [
            "bash",
            str(ROOT / "assets/live/gaslux-nobara-efi-adapter.sh"),
            "--rollback-lab-vm",
            "--esp-mount",
            str(esp),
            "--root-uuid",
            ROOT_UUID,
            "--recovery-run-id",
            RUN_ID,
            "--esp-num",
            "1",
            "--esp-guid",
            ESP_GUID,
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert res2.returncode != 0
    calls2 = calls_log.read_text(encoding="utf-8").splitlines() if calls_log.exists() else []
    assert all(line.strip() == "-v" for line in calls2), f"Unexpected NVRAM mutations: {calls2}"

    # Direct ownership-only check (require_windows_entry=False) must still fail closed.
    libertix_only = (
        f"Boot0002* Libertix\tHD(1,GPT,{ESP_GUID},0x800,0x32000)"
        r"/File(\EFI\Libertix\shimx64.efi)"
        "\n"
    )
    valid_marker = format_owned_efi_marker(
        recovery_run_id=RUN_ID,
        bootnum="0002",
        esp_partition_number=1,
        esp_partition_guid=ESP_GUID,
    )
    with pytest.raises(ProbeRefusal, match="recovery_run_id mismatch"):
        plan_nobara_rollback(
            efibootmgr_verbose_output=libertix_only,
            recovery_run_id="f" * 32,
            esp_partition_number=1,
            esp_partition_guid=ESP_GUID,
            owner_marker_text=valid_marker,
            require_windows_entry=False,
        )
    unowned_marker = format_owned_efi_marker(
        recovery_run_id=RUN_ID,
        bootnum="0009",
        esp_partition_number=1,
        esp_partition_guid=ESP_GUID,
    )
    with pytest.raises(ProbeRefusal, match="Owned bootnum does not match"):
        plan_nobara_rollback(
            efibootmgr_verbose_output=libertix_only,
            recovery_run_id=RUN_ID,
            esp_partition_number=1,
            esp_partition_guid=ESP_GUID,
            owner_marker_text=unowned_marker,
            require_windows_entry=False,
        )


def test_nobara_efi_bridge_rejects_bad_esp_mount_and_disk_identity(tmp_path: Path) -> None:
    real_esp = tmp_path / "real-esp"
    real_esp.mkdir()
    symlink_esp = tmp_path / "sym-esp"
    symlink_esp.symlink_to(real_esp)

    calls_log = tmp_path / "efibootmgr.calls"
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    fake_efi = fake_bin / "efibootmgr"
    fake_efi.write_text(
        "#!/bin/bash\n"
        f"echo \"$*\" >> '{calls_log}'\n"
        "if [[ \"$1\" == \"-v\" ]]; then exit 0; fi\n"
        "exit 99\n",
        encoding="utf-8",
    )
    fake_efi.chmod(0o755)
    # Force findmnt to report a non-vfat filesystem for real_esp.
    fake_findmnt = fake_bin / "findmnt"
    fake_findmnt.write_text(
        "#!/bin/bash\n"
        "if [[ \"$*\" == *\"SOURCE\"* ]]; then echo /dev/loop99p1; exit 0; fi\n"
        "if [[ \"$*\" == *\"FSTYPE\"* ]]; then echo ext4; exit 0; fi\n"
        "if [[ \"$*\" == *\"OPTIONS\"* ]]; then echo rw,relatime; exit 0; fi\n"
        "exit 1\n",
        encoding="utf-8",
    )
    fake_findmnt.chmod(0o755)

    env = os.environ.copy()
    env["PATH"] = f"{fake_bin}:{env.get('PATH', '')}"
    env["GASLUX_NOBARA_LAB_VM_WRITE_OPT_IN"] = "1"
    env["DISK"] = "/dev/null"
    env["WINDOWS_DISK"] = "/dev/null"

    for mount_arg, expected_msg in (
        (symlink_esp, "non-symlink"),
        (real_esp, "vfat"),
    ):
        calls_log.unlink(missing_ok=True)
        res = subprocess.run(
            [
                "bash",
                str(ROOT / "assets/live/gaslux-nobara-efi-adapter.sh"),
                "--apply-lab-vm",
                "--esp-mount",
                str(mount_arg),
                "--root-uuid",
                ROOT_UUID,
                "--recovery-run-id",
                RUN_ID,
                "--esp-num",
                "1",
                "--esp-guid",
                ESP_GUID,
            ],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert res.returncode != 0
        assert expected_msg in (res.stdout + res.stderr)
        calls = calls_log.read_text(encoding="utf-8").splitlines() if calls_log.exists() else []
        assert all(line.strip() == "-v" for line in calls), f"Unexpected NVRAM mutations: {calls}"


def test_synthetic_bcd_guard_confined_to_nobara_fixture(tmp_path: Path) -> None:
    bcd = tmp_path / "BCD"
    bcd.write_text("REGF_REAL_WINDOWS_HIVE", encoding="utf-8")
    script = (
        f"source '{ROOT / 'assets/live/libertix-install-runtime-common.sh'}'\n"
        f"delete_live_bcd_entry_or_die '{bcd}'\n"
    )
    env = os.environ.copy()
    env["DISTRIBUTION_ID"] = "nobara"
    env["GASLUX_LAB_SYNTHETIC_ESP"] = "1"
    env["GASLUX_NOBARA_LAB_VM_WRITE_OPT_IN"] = "1"
    # Even with all flags set, non-SYNTHETIC_BCD content must NOT take the bypass.
    res = subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True, check=False)
    assert "skipping BCD hive edit" not in (res.stdout + res.stderr)

    # With non-nobara distro, even SYNTHETIC_BCD must NOT take the bypass.
    bcd.write_text("SYNTHETIC_BCD", encoding="utf-8")
    env["DISTRIBUTION_ID"] = "mint"
    res2 = subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True, check=False)
    assert "skipping BCD hive edit" not in (res2.stdout + res2.stderr)

    # Valid Nobara synthetic fixture takes the bypass cleanly.
    env["DISTRIBUTION_ID"] = "nobara"
    res3 = subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True, check=False)
    assert res3.returncode == 0
    assert "skipping BCD hive edit" in (res3.stdout + res3.stderr)


def test_nobara_early_admission_denies_without_rollback(tmp_path: Path) -> None:
    src = (ROOT / "assets/live/libertix-install-main.sh").read_text(encoding="utf-8")
    fn_start = src.index("assert_nobara_early_write_admission_or_exit() {")
    fn_end = src.index(
        "\nif [ \"$DISTRIBUTION_ID\" = \"nobara\" ]; then\n"
        "    assert_nobara_early_write_admission_or_exit",
        fn_start,
    )
    fn_text = src[fn_start:fn_end]

    init_start = src.index('NOBARA_ADMISSION_STATE="pending"')
    exit_start = src.index("on_exit() {")
    exit_end = src.index("\n}\n", exit_start) + 3
    traps_text = src[init_start:exit_end]

    sentinel = tmp_path / "rollback.called"
    fail_file = tmp_path / "fail.txt"

    def _run_gate(**overrides: str) -> subprocess.CompletedProcess[str]:
        env = os.environ.copy()
        env["DISTRIBUTION_ID"] = "nobara"
        env["GASLUX_EXPERIMENTAL_NOBARA_BACKEND"] = "1"
        env["GASLUX_NOBARA_LAB_VM_WRITE_OPT_IN"] = "1"
        env["LIBERTIX_FIRMWARE_MODE"] = "uefi"
        env["WINDOWS_DISK"] = "/dev/vda"
        env["DISK"] = "/dev/vda"
        env["LIVE_PART"] = "/dev/vda4"
        env["WINDOWS_PART"] = "/dev/vda2"
        env["WINDOWS_BOOT_PART"] = "/dev/vda1"
        env["LINUX_SIZE_GB"] = "32"
        env["NOBARA_LIB_DIR"] = str(ROOT / "assets/live")
        env["FAIL_FILE"] = str(fail_file)
        env["INSTALL_SUCCESS"] = "false"
        env["ROLLBACK_ATTEMPTED"] = "false"
        # Inherited authorized state must be ignored and reset to pending internally.
        env["NOBARA_ADMISSION_STATE"] = "authorized"
        env.update(overrides)
        script = (
            f"die() {{ echo CALLED_DIE >> '{sentinel}'; exit 99; }}\n"
            f"fail_and_exit() {{ echo CALLED_FAIL >> '{sentinel}'; exit 99; }}\n"
            f"rollback_windows_layout_best_effort() {{ echo CALLED_ROLLBACK >> '{sentinel}'; exit 99; }}\n"
            f"{traps_text}\n"
            "trap on_exit EXIT\n"
            f"{fn_text}\n"
            "assert_nobara_early_write_admission_or_exit\n"
        )
        return subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True, check=False)

    # Negative: missing opt-in must NOT trigger on_exit -> fail_and_exit / rollback
    r1 = _run_gate(GASLUX_NOBARA_LAB_VM_WRITE_OPT_IN="0")
    assert r1.returncode == 1 and "NOBARA_ADMISSION_DENIED" in r1.stderr
    assert not sentinel.exists()

    # Negative: missing experimental backend flag must NOT trigger rollback
    r2 = _run_gate(GASLUX_EXPERIMENTAL_NOBARA_BACKEND="0")
    assert r2.returncode == 1 and "NOBARA_ADMISSION_DENIED" in r2.stderr
    assert not sentinel.exists()

    # Negative: non-UEFI firmware must NOT trigger rollback
    r3 = _run_gate(LIBERTIX_FIRMWARE_MODE="bios")
    assert r3.returncode == 1 and "NOBARA_ADMISSION_DENIED" in r3.stderr
    assert not sentinel.exists()

    # Negative: non-GPT / unknown target disk must NOT trigger rollback
    r4 = _run_gate(WINDOWS_DISK="/dev/nonexistent_gaslux_disk")
    assert r4.returncode == 1 and "NOBARA_ADMISSION_DENIED" in r4.stderr
    assert not sentinel.exists()

    # Negative: unexpected early exit while Nobara admission is still pending (even with inherited env=authorized)
    pending_err = subprocess.run(
        [
            "bash",
            "-c",
            f"fail_and_exit() {{ echo CALLED_FAIL >> '{sentinel}'; exit 99; }}\n"
            f"{traps_text}\n"
            "trap on_exit EXIT\n"
            "exit 7\n",
        ],
        env={
            **os.environ,
            "DISTRIBUTION_ID": "nobara",
            "NOBARA_ADMISSION_STATE": "authorized",
            "INSTALL_SUCCESS": "false",
            "ROLLBACK_ATTEMPTED": "false",
            "FAIL_FILE": str(fail_file),
        },
        capture_output=True,
        text=True,
        check=False,
    )
    assert pending_err.returncode == 7
    assert not sentinel.exists()

    # Positive trap sanity: non-Nobara (legacy) unhandled exit MUST still reach fail_and_exit
    legacy_err = subprocess.run(
        [
            "bash",
            "-c",
            f"fail_and_exit() {{ echo CALLED_FAIL >> '{sentinel}'; exit 99; }}\n"
            f"{traps_text}\n"
            "trap on_exit EXIT\n"
            "exit 2\n",
        ],
        env={
            **os.environ,
            "DISTRIBUTION_ID": "mint",
            "INSTALL_SUCCESS": "false",
            "ROLLBACK_ATTEMPTED": "false",
            "FAIL_FILE": str(fail_file),
        },
        capture_output=True,
        text=True,
        check=False,
    )
    assert legacy_err.returncode == 99
    assert sentinel.exists() and "CALLED_FAIL" in sentinel.read_text(encoding="utf-8")


def test_nobara_efi_plan_binding_canonical_fields(tmp_path: Path) -> None:
    import json

    sys.path.insert(0, str(ROOT / "auto_tests/tools"))
    from gaslux_nobara_vm_lifecycle import build_disposable_plan_and_state

    disk_guid = "11111111-2222-3333-4444-555555555555"
    gib = 1024**3
    plan, _state = build_disposable_plan_and_state(
        iso_name="Nobara-44-Desktop-2026-12-11.iso",
        iso_sha256="a" * 64,
        disk_guid=disk_guid,
        disk_bytes=35 * gib,
        esp_off=1048576,
        esp_sz=256 * 1024 * 1024,
        win_off=257 * 1024 * 1024,
        win_orig_sz=33 * gib,
        rec_off=34 * gib,
        rec_sz=64 * 1024 * 1024,
        stg_off=2 * gib,
        stg_sz=8 * gib,
        final_sz=32 * gib,
        plan_id="a1" * 16,
        run_id=RUN_ID,
    )
    plan_file = tmp_path / "installation-plan.json"
    plan_file.write_text(json.dumps(plan), encoding="utf-8")

    sh_src = (ROOT / "assets/live/gaslux-nobara-efi-adapter.sh").read_text(encoding="utf-8")
    py_start = sh_src.index("python3 - <<'PY' || die \"Refusing EFI operation: ESP mount or disk identity")
    py_body_start = sh_src.index("import json\n", py_start)
    py_body_end = sh_src.index("\nPY\n", py_body_start)
    py_snippet = sh_src[py_body_start:py_body_end]

    base_env = {
        **os.environ,
        "PLAN_PATH": str(plan_file),
        "GASLUX_RUN_ID": RUN_ID,
        "GASLUX_ESP_NUM": "1",
        "GASLUX_ESP_START": str(1048576),
        "GASLUX_DISK_PTUUID": disk_guid,
    }
    ok = subprocess.run([sys.executable, "-c", py_snippet], env=base_env, capture_output=True, text=True, check=False)
    assert ok.returncode == 0, ok.stderr

    for bad_key, bad_val in (
        ("GASLUX_RUN_ID", "f" * 32),
        ("GASLUX_ESP_NUM", "2"),
        ("GASLUX_ESP_START", str(2097152)),
        ("GASLUX_DISK_PTUUID", "99999999-2222-3333-4444-555555555555"),
    ):
        res = subprocess.run(
            [sys.executable, "-c", py_snippet],
            env={**base_env, bad_key: bad_val},
            capture_output=True,
            text=True,
            check=False,
        )
        assert res.returncode != 0, f"Expected failure for {bad_key}={bad_val}"


def test_nobara_efi_bridge_requires_disk_and_canonical_parent(tmp_path: Path) -> None:
    real_parent = tmp_path / "real-parent"
    real_esp = real_parent / "esp"
    real_esp.mkdir(parents=True)
    sym_parent = tmp_path / "sym-parent"
    sym_parent.symlink_to(real_parent)
    esp_via_sym_parent = sym_parent / "esp"

    calls_log = tmp_path / "efibootmgr.calls"
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    fake_efi = fake_bin / "efibootmgr"
    fake_efi.write_text(
        "#!/bin/bash\n"
        f"echo \"$*\" >> '{calls_log}'\n"
        "if [[ \"$1\" == \"-v\" ]]; then exit 0; fi\n"
        "exit 99\n",
        encoding="utf-8",
    )
    fake_efi.chmod(0o755)

    # Case 1: symlinked parent path component rejected
    env = os.environ.copy()
    env["PATH"] = f"{fake_bin}:{env.get('PATH', '')}"
    env["GASLUX_NOBARA_LAB_VM_WRITE_OPT_IN"] = "1"
    env["DISK"] = "/dev/null"
    env["WINDOWS_DISK"] = "/dev/null"
    r1 = subprocess.run(
        [
            "bash",
            str(ROOT / "assets/live/gaslux-nobara-efi-adapter.sh"),
            "--apply-lab-vm",
            "--esp-mount",
            str(esp_via_sym_parent),
            "--root-uuid",
            ROOT_UUID,
            "--recovery-run-id",
            RUN_ID,
            "--esp-num",
            "1",
            "--esp-guid",
            ESP_GUID,
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert r1.returncode != 0
    assert "non-canonical parent" in (r1.stdout + r1.stderr)
    calls = calls_log.read_text(encoding="utf-8").splitlines() if calls_log.exists() else []
    assert all(line.strip() == "-v" for line in calls)

    # Case 2: missing pre-authorized DISK/WINDOWS_DISK rejected
    calls_log.unlink(missing_ok=True)
    env.pop("DISK", None)
    env.pop("WINDOWS_DISK", None)
    r2 = subprocess.run(
        [
            "bash",
            str(ROOT / "assets/live/gaslux-nobara-efi-adapter.sh"),
            "--apply-lab-vm",
            "--esp-mount",
            str(real_esp),
            "--root-uuid",
            ROOT_UUID,
            "--recovery-run-id",
            RUN_ID,
            "--esp-num",
            "1",
            "--esp-guid",
            ESP_GUID,
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert r2.returncode != 0
    assert "pre-authorized DISK" in (r2.stdout + r2.stderr)
    calls2 = calls_log.read_text(encoding="utf-8").splitlines() if calls_log.exists() else []
    assert all(line.strip() == "-v" for line in calls2)


def test_plan_nobara_rollback_rejects_incomplete_marker() -> None:
    libertix_only = (
        f"Boot0002* Libertix\tHD(1,GPT,{ESP_GUID},0x800,0x32000)"
        r"/File(\EFI\Libertix\shimx64.efi)"
        "\n"
    )
    with pytest.raises(ProbeRefusal):
        plan_nobara_rollback(
            efibootmgr_verbose_output=libertix_only,
            recovery_run_id=RUN_ID,
            esp_partition_number=1,
            esp_partition_guid=ESP_GUID,
            owner_marker_text=f"{RUN_ID}\n",
            require_windows_entry=False,
        )
