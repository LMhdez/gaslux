"""Fail-closed Nobara 44 Calamares geometry and EFI/NVRAM delegation adapter.

Adapts Nobara's native Calamares configuration and EFI stub generation to the
single-root ext4 + existing FAT ESP transactional geometry defined in
``gaslux_backend_provisioning.py`` and delegates UEFI/NVRAM management to
Gaslux's existing ``libertix-uefi-adapter.sh`` / ``libertix-uefi-bootentries.py``
mechanisms instead of letting Calamares mutate NVRAM or ``EFI/BOOT`` directly.

All functions in this module are pure and side-effect-free. Nothing here grants
disk-write authority or enables Nobara in the production catalog.
"""

from __future__ import annotations

import hashlib
import importlib.util
import re
import stat
import sys
from pathlib import Path

from gaslux_backend_provisioning import (
    ProvisioningContractError,
    plan_target_provisioning,
)
from gaslux_lab_media_probe import ProbeRefusal

_RUN_ID_RE = re.compile(r"^[0-9a-f]{32}\Z")
_GPT_GUID_RE = re.compile(r"^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\Z")
_BOOTNUM_RE = re.compile(r"^[0-9A-Fa-f]{4}\Z")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}\Z")
_NEVRA_RE = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9.+_-]*-"
    r"(?:[0-9]+:)?[A-Za-z0-9.+_~^]+-[A-Za-z0-9.+_~^]+\.[A-Za-z0-9_]+\Z"
)
_KERNEL_RELEASE_RE = re.compile(
    r"^(?:kernel(?:-[A-Za-z0-9_]+)?-)?"
    r"[0-9]+\.[0-9]+(?:\.[0-9]+)?-[A-Za-z0-9.+_~^]+\.(?:x86_64|aarch64|i686)\Z"
)
_BOOT_ORDER_RE = re.compile(r"(?m)^BootOrder:\s*([0-9A-Fa-f,\s]+?)\s*$")
_BOOT_NEXT_RE = re.compile(r"(?m)^BootNext:\s*([0-9A-Fa-f]{4})\s*\*?\s*$")
_EFIBOOTMGR_MUTATING_FLAG_RE = re.compile(
    r"(?:^|\s)efibootmgr\b[^\n;|&]*(?:\s|^)"
    r"(?:-[cnoBb]|--create|--bootnext|--bootorder|--bootnum|--delete-bootnum)\b"
)
_INSTALL_EFI_FALLBACK_RE = re.compile(
    r"installEFIFallback\s*[:=]\s*(?:true|1|yes)",
    re.IGNORECASE,
)

WINDOWS_BOOT_DESCRIPTION = "Windows Boot Manager"
WINDOWS_BOOT_LOADER = r"\EFI\Microsoft\Boot\bootmgfw.efi"
GASLUX_BOOT_DESCRIPTION = "Libertix"
GASLUX_BOOT_LOADER = r"\EFI\Libertix\shimx64.efi"
NOBARA_GRUB_PREFIX = "/boot/grub2"
NOBARA_GRUB_CFG_PATH = "/boot/grub2/grub.cfg"
GASLUX_OWNED_EFI_DIR = "EFI/Libertix"
GASLUX_OWNED_EFI_TEMP_DIR = "EFI/LibertixInstaller"
GASLUX_OWNED_EFI_GRUB_CFG = f"{GASLUX_OWNED_EFI_DIR}/grub.cfg"
GASLUX_OWNED_EFI_OWNER_FILE = f"{GASLUX_OWNED_EFI_DIR}/.libertix-owner"

# Verified against Nobara-44-Desktop-2026-12-11.iso (SHA-256 pinned in NOBARA.md).
NOBARA_PINNED_ISO_NAME = "Nobara-44-Desktop-2026-12-11.iso"
NOBARA_PINNED_ISO_SIZE_BYTES = 8328697856
NOBARA_PINNED_ISO_SHA256 = (
    "a52d86db184c71b3ad8e407ee26019b12af4866f00691668213ad8c13d7542af"
)
NOBARA_PINNED_ISO_URL = (
    f"https://nobara-images.nobaraproject.org/{NOBARA_PINNED_ISO_NAME}"
)
NOBARA_PINNED_CHECKSUM_URL = f"{NOBARA_PINNED_ISO_URL}.sha256sum"
NOBARA_PINNED_VOLUME_LABEL = "Nobara-44"
# Nobara publishes a .sha256sum file over HTTPS; no detached ISO .asc signature is published.
NOBARA_PINNED_DETACHED_ISO_SIG_AVAILABLE = False
NOBARA_REQUIRED_RPM_GPG_KEY_GLOBS = (
    "RPM-GPG-KEY-nobara-*",
    "RPM-GPG-KEY-fedora-44-*",
)
NOBARA_PINNED_ISO_FILES = {
    "/usr/share/calamares/settings.conf": (
        "fa127c212e186281acff9a33e3d45a59edecf1d5c092a813776945a2dc34c93c"
    ),
    "/usr/share/calamares/modules/partition.conf": (
        "b7f31ee72cc4ef1c75233ff59b6023d4db3cecbfe28ec1994aa173e55b2655e3"
    ),
    "/usr/share/calamares/modules/bootloader.conf": (
        "84fd24e3213c44c59ffdf50b07b9e4052385db3c2bba286ca518765aba96f429"
    ),
    "/usr/share/calamares/modules/shellprocess.conf": (
        "cd250b1723133cf77a43791d8493daa0beecb3005e2a9781ac3565de3e28be7b"
    ),
    "/usr/lib64/calamares/modules/bootloader/main.py": (
        "61c7bc30af0a525869df355180833bdae2399b2c3bb9dfc3f6a98f28cc96aa2e"
    ),
    "/usr/lib64/calamares/modules/fstab/main.py": (
        "4bfb79ef92ad03736e4659bd053358ddecb2232e581a5d7332f42b88980f52db"
    ),
}

_BOOTENTRIES_MODULE = None


def _load_uefi_bootentries_module():
    global _BOOTENTRIES_MODULE
    if _BOOTENTRIES_MODULE is not None:
        return _BOOTENTRIES_MODULE
    module_path = Path(__file__).resolve().with_name("libertix-uefi-bootentries.py")
    spec = importlib.util.spec_from_file_location(
        "libertix_uefi_bootentries", module_path
    )
    if spec is None or spec.loader is None:
        raise ProbeRefusal("Cannot load libertix-uefi-bootentries.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    _BOOTENTRIES_MODULE = module
    return module


def validate_nobara_geometry(
    partitions: list[dict],
    *,
    firmware_layout: str = "uefi/gpt",
    os_release_id: str = "nobara",
    secure_boot_enabled: bool = False,
    ram_mib: int = 4096,
    disk_gib: int = 64,
    shrink_geometry=None,
    secure_boot_observation=None,
    secure_boot_binding=None,
    secure_boot_host_report=None,
) -> dict:
    """Validate Calamares partition entries against Gaslux's Nobara contract.

    Reuses ``gaslux_backend_provisioning.plan_target_provisioning`` directly so
    there is a single source of truth for filesystem, firmware, Secure Boot,
    minimum resource, and ``fstab`` rules. Rejects any separate ``/boot``
    partition because Gaslux's transactional staging converts to a single ext4
    root partition plus the existing Windows FAT ESP at ``/boot/efi``.
    """
    if not isinstance(partitions, list) or not partitions:
        raise ProbeRefusal("partitions must be a non-empty list")

    root_entry: dict | None = None
    esp_entry: dict | None = None

    for entry in partitions:
        if not isinstance(entry, dict):
            raise ProbeRefusal("partition entry must be a dict")
        mount_point = entry.get("mountPoint")
        if mount_point == "/boot":
            raise ProbeRefusal(
                "Nobara transactional geometry forbids a separate /boot partition; "
                "/boot must reside inside the single ext4 root partition"
            )
        if mount_point == "/":
            if root_entry is not None:
                raise ProbeRefusal("duplicate root mountPoint")
            root_entry = entry
        elif mount_point == "/boot/efi":
            if esp_entry is not None:
                raise ProbeRefusal("duplicate /boot/efi mountPoint")
            esp_entry = entry
        elif mount_point is not None:
            raise ProbeRefusal(
                f"unsupported mountPoint for Nobara transaction: {mount_point!r}"
            )

    if root_entry is None:
        raise ProbeRefusal("missing root mountPoint '/'")
    if root_entry.get("fs") not in (None, "ext4"):
        raise ProbeRefusal("Nobara root partition must use ext4")

    if firmware_layout == "uefi/gpt":
        if esp_entry is None:
            raise ProbeRefusal("missing existing ESP mountPoint '/boot/efi'")
        if esp_entry.get("fs") not in (None, "vfat", "fat", "fat32"):
            raise ProbeRefusal("Nobara ESP partition must use FAT/vfat")
        esp_uuid = esp_entry.get("uuid")
    elif firmware_layout == "bios/mbr":
        if esp_entry is not None:
            raise ProbeRefusal("BIOS/MBR Nobara geometry must not declare an ESP")
        esp_uuid = "none"
    else:
        esp_uuid = "none" if esp_entry is None else esp_entry.get("uuid")

    try:
        plan = plan_target_provisioning(
            distribution_id="nobara",
            firmware_layout=firmware_layout,
            os_release_id=os_release_id,
            secure_boot_enabled=secure_boot_enabled,
            ram_mib=ram_mib,
            disk_gib=disk_gib,
            root_uuid=root_entry.get("uuid"),
            esp_uuid=esp_uuid,
            shrink_geometry=shrink_geometry,
            secure_boot_observation=secure_boot_observation,
            secure_boot_binding=secure_boot_binding,
            secure_boot_host_report=secure_boot_host_report,
        )
    except (ProvisioningContractError, ValueError) as exc:
        raise ProbeRefusal(str(exc)) from exc

    return {
        **plan,
        "requiresSeparateBootPartition": False,
        "grubPrefix": NOBARA_GRUB_PREFIX,
        "grubCfgPath": NOBARA_GRUB_CFG_PATH,
        "ownedEfiDir": GASLUX_OWNED_EFI_DIR,
        "ownedEfiGrubCfg": GASLUX_OWNED_EFI_GRUB_CFG,
        "ownedEfiOwnerFile": GASLUX_OWNED_EFI_OWNER_FILE,
        "firmwareLayout": firmware_layout,
        "efiStubConfig": (
            grub_esp_stub_config(plan["rootUuid"]) if firmware_layout == "uefi/gpt" else None
        ),
        "biosGrubInstallTarget": "i386-pc" if firmware_layout == "bios/mbr" else None,
        "calamaresDirectNvramWritesAllowed": False,
        "writeAuthorized": False,
    }


def grub_esp_stub_config(root_uuid: str) -> str:
    """Return the EFI GRUB stub targeting the single ext4 root UUID."""
    if (
        not isinstance(root_uuid, str)
        or re.fullmatch(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}", root_uuid)
        is None
    ):
        raise ProbeRefusal("invalid root UUID for GRUB stub")
    return (
        f"search --no-floppy --fs-uuid --set=root {root_uuid}\n"
        f"set prefix=($root){NOBARA_GRUB_PREFIX}\n"
        f"configfile ($root){NOBARA_GRUB_CFG_PATH}\n"
    )


def assert_no_calamares_nvram_writes(script_text: str) -> None:
    """Fail closed if a native Calamares script/config attempts NVRAM or fallback writes."""
    if not isinstance(script_text, str):
        raise ProbeRefusal("script_text must be a string")
    if _EFIBOOTMGR_MUTATING_FLAG_RE.search(script_text):
        raise ProbeRefusal(
            "Calamares script attempts direct efibootmgr mutation; "
            "EFI/NVRAM updates must be delegated to Gaslux"
        )
    if _INSTALL_EFI_FALLBACK_RE.search(script_text):
        raise ProbeRefusal(
            "Calamares config enables installEFIFallback; Gaslux forbids overwriting EFI/BOOT"
        )


def format_owned_efi_marker(
    *,
    recovery_run_id: str,
    bootnum: str,
    esp_partition_number: int,
    esp_partition_guid: str,
    loader_path: str = GASLUX_BOOT_LOADER,
) -> str:
    """Format the 5-line ``.libertix-owner`` file matching ``libertix-uefi-adapter.sh``."""
    if not isinstance(recovery_run_id, str) or not _RUN_ID_RE.fullmatch(
        recovery_run_id
    ):
        raise ProbeRefusal("recovery_run_id must be 32 lowercase hex characters")
    if not isinstance(bootnum, str) or not _BOOTNUM_RE.fullmatch(bootnum):
        raise ProbeRefusal("bootnum must be a 4-digit hex UEFI boot number")
    if type(esp_partition_number) is not int or esp_partition_number <= 0:
        raise ProbeRefusal("esp_partition_number must be a positive integer")
    if not isinstance(esp_partition_guid, str):
        raise ProbeRefusal("esp_partition_guid must be a string")
    guid = esp_partition_guid.lower()
    if not _GPT_GUID_RE.fullmatch(guid):
        raise ProbeRefusal("esp_partition_guid must use canonical GPT GUID format")
    if loader_path != GASLUX_BOOT_LOADER:
        raise ProbeRefusal("loader_path must match Gaslux's owned EFI loader path")
    return f"{recovery_run_id}\n{bootnum.upper()}\n{esp_partition_number}\n{guid}\n{loader_path}\n"


def plan_nobara_efi_nvram_delegation(
    *,
    efibootmgr_verbose_output: str,
    recovery_run_id: str,
    esp_partition_number: int,
    esp_partition_guid: str,
    root_uuid: str,
    calamares_script_text: str = "",
) -> dict:
    """Inspect existing NVRAM state and build a delegated Gaslux EFI/NVRAM plan.

    Reuses ``libertix-uefi-bootentries.py`` to match exact GPT ESP partition
    number, GUID, description, and loader path. Blocks any direct Calamares
    ``efibootmgr`` mutation or ``installEFIFallback`` request.
    """
    if not isinstance(recovery_run_id, str) or not _RUN_ID_RE.fullmatch(
        recovery_run_id
    ):
        raise ProbeRefusal("recovery_run_id must be 32 lowercase hex characters")
    if type(esp_partition_number) is not int or esp_partition_number <= 0:
        raise ProbeRefusal("esp_partition_number must be a positive integer")
    if not isinstance(esp_partition_guid, str):
        raise ProbeRefusal("esp_partition_guid must be a string")
    guid = esp_partition_guid.lower()
    if not _GPT_GUID_RE.fullmatch(guid):
        raise ProbeRefusal("esp_partition_guid must use canonical GPT GUID format")
    if not isinstance(efibootmgr_verbose_output, str):
        raise ProbeRefusal("efibootmgr_verbose_output must be a string")

    assert_no_calamares_nvram_writes(calamares_script_text)
    stub_cfg = grub_esp_stub_config(root_uuid)

    bootentries = _load_uefi_bootentries_module()
    windows_entries = bootentries.find_matching_boot_numbers(
        efibootmgr_verbose_output,
        description=WINDOWS_BOOT_DESCRIPTION,
        loader_path=WINDOWS_BOOT_LOADER,
        partition_number=esp_partition_number,
        partition_guid=guid,
    )
    owned_entries = bootentries.find_matching_boot_numbers(
        efibootmgr_verbose_output,
        description=GASLUX_BOOT_DESCRIPTION,
        loader_path=GASLUX_BOOT_LOADER,
        partition_number=esp_partition_number,
        partition_guid=guid,
    )

    actions = [
        "verify_owned_efi_dir_marker",
        "stage_owned_efi_grub_cfg",
        "ensure_windows_bootentry_for_current_esp",
        "set_owned_bootentry_first"
        if owned_entries
        else "create_and_prioritize_owned_bootentry",
        "write_owned_efi_marker",
        "clear_bootnext",
    ]
    marker_preview = (
        format_owned_efi_marker(
            recovery_run_id=recovery_run_id,
            bootnum=owned_entries[0],
            esp_partition_number=esp_partition_number,
            esp_partition_guid=guid,
        )
        if owned_entries
        else None
    )

    return {
        "distributionId": "nobara",
        "recoveryRunId": recovery_run_id,
        "espPartitionNumber": esp_partition_number,
        "espPartitionGuid": guid,
        "windowsBootEntries": tuple(windows_entries),
        "ownedGasluxBootEntries": tuple(owned_entries),
        "ownedEfiDir": GASLUX_OWNED_EFI_DIR,
        "ownedEfiGrubCfg": GASLUX_OWNED_EFI_GRUB_CFG,
        "efiStubConfig": stub_cfg,
        "ownerMarkerPreview": marker_preview,
        "delegatedActions": tuple(actions),
        "delegatedToGasluxAdapter": True,
        "calamaresDirectNvramWritesAllowed": False,
        "fallbackEfiOverwriteAllowed": False,
        "windowsBootEntryPreserved": bool(windows_entries),
        "writeAuthorized": False,
    }


def _safe_regular_file(root: Path, rel_path: str) -> Path:
    if not isinstance(rel_path, str) or not rel_path:
        raise ProbeRefusal("Invalid relative path")
    parts = Path(rel_path.lstrip("/")).parts
    if not parts or ".." in parts or "." in parts:
        raise ProbeRefusal(f"Unsafe path traversal: {rel_path!r}")
    cur = root
    for part in parts:
        cur = cur / part
        try:
            mode = cur.lstat().st_mode
        except OSError as exc:
            raise ProbeRefusal(f"Missing pinned Calamares file: {rel_path}") from exc
        if stat.S_ISLNK(mode):
            raise ProbeRefusal(f"Symlink refused in pinned Calamares path: {rel_path}")
    if not cur.is_file() or cur.stat().st_size == 0:
        raise ProbeRefusal(f"Pinned Calamares file missing or empty: {rel_path}")
    return cur


def verify_nobara_calamares_iso_files(rootfs: Path) -> dict:
    """Verify all pinned Nobara 44 Calamares config/module files against SHA-256."""
    if (
        not isinstance(rootfs, Path)
        or not rootfs.is_absolute()
        or rootfs.is_symlink()
        or not rootfs.is_dir()
    ):
        raise ProbeRefusal("rootfs must be an absolute non-symlink directory")
    verified: dict[str, str] = {}
    for rel_path, expected_sha in NOBARA_PINNED_ISO_FILES.items():
        target = _safe_regular_file(rootfs, rel_path)
        actual = hashlib.sha256(target.read_bytes()).hexdigest()
        if actual != expected_sha:
            raise ProbeRefusal(
                f"Calamares file SHA-256 mismatch for {rel_path}: "
                f"expected {expected_sha}, got {actual}"
            )
        verified[rel_path] = actual
    return {
        "distributionId": "nobara",
        "isoSha256": NOBARA_PINNED_ISO_SHA256,
        "verifiedFiles": verified,
        "writeAuthorized": False,
    }


def verify_nobara_premounted_target(mounts: list[dict], geometry_plan: dict) -> dict:
    """Fail closed unless Gaslux-prepared / and /boot/efi are mounted read-write."""
    if (
        not isinstance(geometry_plan, dict)
        or geometry_plan.get("distributionId") != "nobara"
    ):
        raise ProbeRefusal("geometry_plan must come from validate_nobara_geometry")
    if not isinstance(mounts, list) or not mounts:
        raise ProbeRefusal("mounts must be a non-empty list")

    seen: dict[str, dict] = {}
    for entry in mounts:
        if not isinstance(entry, dict):
            raise ProbeRefusal("mount entry must be a dict")
        mp = entry.get("mountPoint")
        if mp == "/boot":
            raise ProbeRefusal(
                "Separate /boot mount is forbidden for Nobara single-root geometry"
            )
        if mp not in {"/", "/boot/efi"}:
            raise ProbeRefusal(f"Unexpected target mountPoint: {mp!r}")
        if mp in seen:
            raise ProbeRefusal(f"Duplicate target mountPoint: {mp!r}")
        if entry.get("readOnly") is True:
            raise ProbeRefusal(f"Target mountPoint is read-only: {mp}")
        seen[mp] = entry

    firmware_layout = geometry_plan.get("firmwareLayout", "uefi/gpt")
    if firmware_layout == "bios/mbr":
        if "/boot/efi" in seen:
            raise ProbeRefusal("BIOS/MBR Nobara target must not mount '/boot/efi'")
        if "/" not in seen:
            raise ProbeRefusal("'/' must be premounted before BIOS/MBR Nobara unpackfs")
        root_m = seen["/"]
        if root_m.get("fs") != "ext4" or root_m.get("uuid") != geometry_plan["rootUuid"]:
            raise ProbeRefusal("Premounted '/' does not match validated ext4 root UUID")
        return {
            "distributionId": "nobara",
            "firmwareLayout": firmware_layout,
            "premountedVerified": True,
            "rootUuid": geometry_plan["rootUuid"],
            "espUuid": None,
            "writeAuthorized": False,
        }
    if "/" not in seen or "/boot/efi" not in seen:
        raise ProbeRefusal(
            "Both '/' and '/boot/efi' must be premounted before Calamares unpackfs"
        )

    root_m = seen["/"]
    esp_m = seen["/boot/efi"]
    if root_m.get("fs") != "ext4" or root_m.get("uuid") != geometry_plan["rootUuid"]:
        raise ProbeRefusal("Premounted '/' does not match validated ext4 root UUID")
    if (
        esp_m.get("fs") not in {"vfat", "fat", "fat32"}
        or esp_m.get("uuid") != geometry_plan["espUuid"]
    ):
        raise ProbeRefusal(
            "Premounted '/boot/efi' does not match validated FAT ESP UUID"
        )

    return {
        "distributionId": "nobara",
        "firmwareLayout": firmware_layout,
        "premountedVerified": True,
        "rootUuid": geometry_plan["rootUuid"],
        "espUuid": geometry_plan["espUuid"],
        "writeAuthorized": False,
    }


def _parse_and_verify_owner_marker(
    owner_marker_text: str,
    *,
    recovery_run_id: str,
    esp_partition_number: int,
    esp_partition_guid: str,
) -> str:
    if not isinstance(owner_marker_text, str):
        raise ProbeRefusal("owner_marker_text must be a string")
    lines = [line.rstrip("\r") for line in owner_marker_text.splitlines()]
    if len(lines) < 5:
        raise ProbeRefusal("Incomplete .libertix-owner marker")
    run_id, bootnum, esp_num_str, guid, loader = lines[:5]
    if run_id != recovery_run_id or not _RUN_ID_RE.fullmatch(run_id):
        raise ProbeRefusal("Owner marker recovery_run_id mismatch")
    if not _BOOTNUM_RE.fullmatch(bootnum):
        raise ProbeRefusal("Owner marker bootnum invalid")
    if esp_num_str != str(esp_partition_number):
        raise ProbeRefusal("Owner marker ESP partition number mismatch")
    if guid.lower() != esp_partition_guid.lower():
        raise ProbeRefusal("Owner marker ESP partition GUID mismatch")
    if loader != GASLUX_BOOT_LOADER:
        raise ProbeRefusal("Owner marker loader path mismatch")
    return bootnum.upper()


def plan_nobara_bios_update_persistence(
    *,
    root_uuid: str,
    grub_cfg_text: str,
    mbr_boot_code_restored: bool,
    windows_integrity_preserved: bool,
) -> dict:
    """Verify BIOS/MBR Nobara kernel updates keep GRUB config and Windows intact."""
    if not isinstance(root_uuid, str) or re.fullmatch(
        r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}", root_uuid
    ) is None:
        raise ProbeRefusal("invalid root UUID for BIOS update persistence")
    if not isinstance(grub_cfg_text, str) or (
        "blscfg" not in grub_cfg_text and "linux" not in grub_cfg_text
    ):
        raise ProbeRefusal("/boot/grub2/grub.cfg missing valid kernel/BLS boot configuration")
    if type(mbr_boot_code_restored) is not bool or type(windows_integrity_preserved) is not bool:
        raise ProbeRefusal("BIOS update persistence inputs must be booleans")
    if not mbr_boot_code_restored:
        raise ProbeRefusal("BIOS/MBR GRUB boot code was not preserved after update")
    if not windows_integrity_preserved:
        raise ProbeRefusal("Windows boot/recovery integrity was not preserved after update")
    return {
        "distributionId": "nobara",
        "firmwareLayout": "bios/mbr",
        "rootUuid": root_uuid,
        "grubCfgPath": NOBARA_GRUB_CFG_PATH,
        "mbrBootCodePreserved": True,
        "windowsIntegrityPreserved": True,
        "writeAuthorized": False,
    }


def verify_nobara_bios_full_uninstall(
    *,
    root_partition_still_exists: bool,
    durable_mbr_restore_verified: bool,
    partition_layout_preserved: bool,
    windows_bootmgr_sha256_before: str,
    windows_bootmgr_sha256_after: str,
    windows_bcd_sha256_before: str,
    windows_bcd_sha256_after: str,
) -> dict:
    """Verify complete BIOS/MBR uninstall leaves Windows bootable and MBR-restored."""
    for label, value in (
        ("root_partition_still_exists", root_partition_still_exists),
        ("durable_mbr_restore_verified", durable_mbr_restore_verified),
        ("partition_layout_preserved", partition_layout_preserved),
    ):
        if type(value) is not bool:
            raise ProbeRefusal(f"{label} must be a boolean")
    if root_partition_still_exists:
        raise ProbeRefusal("Nobara root partition still exists after BIOS/MBR uninstall")
    if not durable_mbr_restore_verified:
        raise ProbeRefusal("Durable pre-GRUB MBR restore was not verified after uninstall")
    if not partition_layout_preserved:
        raise ProbeRefusal("MBR partition layout changed during BIOS/MBR uninstall")
    for label, before, after in (
        ("bootmgr", windows_bootmgr_sha256_before, windows_bootmgr_sha256_after),
        ("BCD", windows_bcd_sha256_before, windows_bcd_sha256_after),
    ):
        if not isinstance(before, str) or not isinstance(after, str) or re.fullmatch(
            r"[0-9a-f]{64}", before
        ) is None or re.fullmatch(r"[0-9a-f]{64}", after) is None:
            raise ProbeRefusal(f"Windows {label} SHA-256 must be lowercase 64-hex")
        if before != after:
            raise ProbeRefusal(f"Windows {label} changed during BIOS/MBR uninstall")
    return {
        "distributionId": "nobara",
        "firmwareLayout": "bios/mbr",
        "fullUninstallVerified": True,
        "writeAuthorized": False,
    }


def plan_nobara_update_persistence(
    *,
    root_uuid: str,
    recovery_run_id: str,
    grub_cfg_text: str,
    efi_stub_text: str,
    owner_marker_text: str,
    nvram_verbose_output: str,
    esp_partition_number: int,
    esp_partition_guid: str,
) -> dict:
    """Verify Nobara kernel/GRUB update persistence without NVRAM hijacking."""
    expected_stub = grub_esp_stub_config(root_uuid)
    if efi_stub_text != expected_stub:
        raise ProbeRefusal(
            "EFI/Libertix/grub.cfg stub drifted from transaction root UUID"
        )
    if not isinstance(grub_cfg_text, str) or (
        "blscfg" not in grub_cfg_text and "linux" not in grub_cfg_text
    ):
        raise ProbeRefusal(
            "/boot/grub2/grub.cfg missing valid kernel/BLS boot configuration"
        )
    if "EFI/fedora/grub.cfg" in grub_cfg_text:
        raise ProbeRefusal("Unexpected reference to unowned EFI/fedora/grub.cfg")

    bootnum = _parse_and_verify_owner_marker(
        owner_marker_text,
        recovery_run_id=recovery_run_id,
        esp_partition_number=esp_partition_number,
        esp_partition_guid=esp_partition_guid,
    )
    delegation = plan_nobara_efi_nvram_delegation(
        efibootmgr_verbose_output=nvram_verbose_output,
        recovery_run_id=recovery_run_id,
        esp_partition_number=esp_partition_number,
        esp_partition_guid=esp_partition_guid,
        root_uuid=root_uuid,
    )
    if bootnum not in delegation["ownedGasluxBootEntries"]:
        raise ProbeRefusal("Owned Gaslux NVRAM entry missing after update")
    if not delegation["windowsBootEntryPreserved"]:
        raise ProbeRefusal("Windows Boot Manager entry missing after update")

    return {
        "distributionId": "nobara",
        "updatePersistenceVerified": True,
        "ownedBootNum": bootnum,
        "windowsBootEntries": delegation["windowsBootEntries"],
        "writeAuthorized": False,
    }


def plan_nobara_rollback(
    *,
    efibootmgr_verbose_output: str,
    recovery_run_id: str,
    esp_partition_number: int,
    esp_partition_guid: str,
    owner_marker_text: str,
    require_windows_entry: bool = True,
) -> dict:
    """Build a fail-closed uninstall/rollback plan bound to transaction ownership."""
    bootnum = _parse_and_verify_owner_marker(
        owner_marker_text,
        recovery_run_id=recovery_run_id,
        esp_partition_number=esp_partition_number,
        esp_partition_guid=esp_partition_guid,
    )
    bootentries = _load_uefi_bootentries_module()
    owned_entries = bootentries.find_matching_boot_numbers(
        efibootmgr_verbose_output,
        description=GASLUX_BOOT_DESCRIPTION,
        loader_path=GASLUX_BOOT_LOADER,
        partition_number=esp_partition_number,
        partition_guid=esp_partition_guid.lower(),
    )
    if bootnum not in owned_entries:
        raise ProbeRefusal("Owned bootnum does not match an owned Libertix NVRAM entry")
    windows_entries = bootentries.find_matching_boot_numbers(
        efibootmgr_verbose_output,
        description=WINDOWS_BOOT_DESCRIPTION,
        loader_path=WINDOWS_BOOT_LOADER,
        partition_number=esp_partition_number,
        partition_guid=esp_partition_guid.lower(),
    )
    if require_windows_entry and not windows_entries:
        raise ProbeRefusal(
            "Refusing rollback when Windows Boot Manager entry is missing"
        )
    return {
        "distributionId": "nobara",
        "recoveryRunId": recovery_run_id,
        "deleteOwnedBootNum": bootnum,
        "restoreWindowsBootNum": windows_entries[0] if windows_entries else None,
        "removeOwnedEfiDir": GASLUX_OWNED_EFI_DIR,
        "delegatedActions": (
            "verify_owner_marker",
            "delete_owned_bootnum",
            "remove_owned_efi_dir",
            "restore_windows_bootorder",
            "verify_windows_integrity",
        ),
        "writeAuthorized": False,
    }


def _parse_boot_order(
    efibootmgr_verbose_output: str,
    *,
    require_present: bool = False,
) -> list[str]:
    if type(efibootmgr_verbose_output) is not str:
        raise ProbeRefusal("efibootmgr_verbose_output must be a string")
    if type(require_present) is not bool:
        raise ProbeRefusal("require_present must be a bool")
    match = _BOOT_ORDER_RE.search(efibootmgr_verbose_output)
    if match is None:
        if require_present:
            raise ProbeRefusal("BootOrder line missing from efibootmgr output")
        return []
    result: list[str] = []
    for raw_token in match.group(1).split(","):
        token = raw_token.strip().upper()
        if not token:
            continue
        if not _BOOTNUM_RE.fullmatch(token):
            raise ProbeRefusal(f"Invalid BootOrder entry: {token!r}")
        if token not in result:
            result.append(token)
    if require_present and not result:
        raise ProbeRefusal("BootOrder line is empty in efibootmgr output")
    return result


def _parse_boot_next(efibootmgr_verbose_output: str) -> str | None:
    if type(efibootmgr_verbose_output) is not str:
        raise ProbeRefusal("efibootmgr_verbose_output must be a string")
    match = _BOOT_NEXT_RE.search(efibootmgr_verbose_output)
    if match is None:
        return None
    return match.group(1).upper()


def compute_restored_boot_order(
    current_order: list[str],
    *,
    remove_bootnums: set[str],
    windows_bootnum: str,
) -> tuple[str, ...]:
    """Strip owned Gaslux boot entries and place Windows Boot Manager first."""
    if type(current_order) is not list or not current_order:
        raise ProbeRefusal(
            "current_order must be a non-empty list of UEFI boot numbers"
        )
    if type(remove_bootnums) is not set:
        raise ProbeRefusal("remove_bootnums must be a set")
    if type(windows_bootnum) is not str or not _BOOTNUM_RE.fullmatch(windows_bootnum):
        raise ProbeRefusal("windows_bootnum must be a 4-digit hex UEFI boot number")
    win = windows_bootnum.upper()
    removed: set[str] = set()
    for raw_rm in remove_bootnums:
        if type(raw_rm) is not str or not _BOOTNUM_RE.fullmatch(raw_rm):
            raise ProbeRefusal(f"Invalid bootnum in remove_bootnums: {raw_rm!r}")
        removed.add(raw_rm.upper())
    if win in removed:
        raise ProbeRefusal("Refusing to remove Windows Boot Manager from BootOrder")
    restored: list[str] = [win]
    for raw in current_order:
        if type(raw) is not str or not _BOOTNUM_RE.fullmatch(raw):
            raise ProbeRefusal(f"Invalid BootOrder entry: {raw!r}")
        token = raw.upper()
        if token in removed or token == win or token in restored:
            continue
        restored.append(token)
    return tuple(restored)


def verify_nobara_iso_provenance(
    *,
    iso_name: str,
    iso_url: str,
    size_bytes: int,
    sha256: str,
    checksum_url: str | None = None,
) -> dict:
    """Validate pinned Nobara 44 ISO provenance metadata strictly."""
    if iso_name != NOBARA_PINNED_ISO_NAME:
        raise ProbeRefusal(
            f"Unpinned Nobara ISO name: expected {NOBARA_PINNED_ISO_NAME!r}, got {iso_name!r}"
        )
    if not isinstance(iso_url, str) or not iso_url.startswith("https://"):
        raise ProbeRefusal("Nobara ISO URL must use HTTPS")
    if iso_url != NOBARA_PINNED_ISO_URL:
        raise ProbeRefusal(
            f"Unpinned Nobara ISO URL: expected {NOBARA_PINNED_ISO_URL!r}, got {iso_url!r}"
        )
    if type(size_bytes) is not int or size_bytes != NOBARA_PINNED_ISO_SIZE_BYTES:
        raise ProbeRefusal(
            f"Nobara ISO size mismatch: expected {NOBARA_PINNED_ISO_SIZE_BYTES}, got {size_bytes!r}"
        )
    if (
        not isinstance(sha256, str)
        or not _SHA256_RE.fullmatch(sha256.lower())
        or sha256.lower() != NOBARA_PINNED_ISO_SHA256
    ):
        raise ProbeRefusal("Nobara ISO SHA-256 does not match pinned release metadata")
    effective_checksum_url = (
        NOBARA_PINNED_CHECKSUM_URL if checksum_url is None else checksum_url
    )
    if effective_checksum_url != NOBARA_PINNED_CHECKSUM_URL:
        raise ProbeRefusal(
            f"Unpinned Nobara checksum URL: expected {NOBARA_PINNED_CHECKSUM_URL!r}, "
            f"got {effective_checksum_url!r}"
        )
    return {
        "distributionId": "nobara",
        "isoName": iso_name,
        "isoUrl": iso_url,
        "sizeBytes": size_bytes,
        "sha256": sha256.lower(),
        "checksumUrl": effective_checksum_url,
        "volumeLabel": NOBARA_PINNED_VOLUME_LABEL,
        "detachedIsoSignatureAvailable": NOBARA_PINNED_DETACHED_ISO_SIG_AVAILABLE,
        "provenanceVerified": True,
        "writeAuthorized": False,
    }


def _resolve_within_dir(base_dir: Path, candidate: Path) -> Path:
    base_real = base_dir.resolve(strict=True)
    if candidate.is_symlink():
        target = candidate.resolve(strict=True)
        try:
            target.relative_to(base_real)
        except ValueError as exc:
            raise ProbeRefusal(f"Symlink escapes {base_dir}: {candidate.name}") from exc
        return target
    return candidate


def _strip_ini_comment(raw_line: str) -> str:
    stripped = raw_line.strip()
    if not stripped or stripped[0] in "#;":
        return ""
    return re.split(r"[#;]", stripped, maxsplit=1)[0].strip()


def _dnf_main_gpgcheck_enabled(rootfs: Path) -> bool:
    dnf_conf = rootfs / "etc" / "dnf" / "dnf.conf"
    if not dnf_conf.exists() or dnf_conf.is_symlink() or not dnf_conf.is_file():
        return False
    in_main = False
    enabled = False
    for raw_line in dnf_conf.read_text(encoding="utf-8", errors="replace").splitlines():
        line = _strip_ini_comment(raw_line)
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            in_main = line[1:-1].strip().lower() == "main"
            continue
        if in_main and "=" in line:
            key, val = (part.strip().lower() for part in line.split("=", 1))
            if key == "gpgcheck":
                enabled = val in {"1", "true", "yes"}
    return enabled


def verify_nobara_rpm_gpg_policy(rootfs: Path) -> dict:
    """Verify RPM GPG keys and enabled repo gpgcheck policy in a Nobara rootfs."""
    if (
        not isinstance(rootfs, Path)
        or not rootfs.is_absolute()
        or rootfs.is_symlink()
        or not rootfs.is_dir()
    ):
        raise ProbeRefusal("rootfs must be an absolute non-symlink directory")

    gpg_dir = rootfs / "etc" / "pki" / "rpm-gpg"
    if not gpg_dir.exists() or gpg_dir.is_symlink() or not gpg_dir.is_dir():
        raise ProbeRefusal("Missing or symlinked /etc/pki/rpm-gpg directory")

    found_keys: dict[str, list[str]] = {}
    for pattern in NOBARA_REQUIRED_RPM_GPG_KEY_GLOBS:
        matches: list[str] = []
        for entry in sorted(gpg_dir.glob(pattern)):
            resolved = _resolve_within_dir(gpg_dir, entry)
            if not resolved.is_file() or resolved.stat().st_size == 0:
                continue
            matches.append(entry.name)
        if not matches:
            raise ProbeRefusal(f"Missing required RPM GPG key matching {pattern}")
        found_keys[pattern] = matches

    repos_dir = rootfs / "etc" / "yum.repos.d"
    if not repos_dir.exists() or repos_dir.is_symlink() or not repos_dir.is_dir():
        raise ProbeRefusal("Missing or symlinked /etc/yum.repos.d directory")

    main_gpgcheck = _dnf_main_gpgcheck_enabled(rootfs)
    enabled_repos: list[str] = []
    for repo_file in sorted(repos_dir.glob("*.repo")):
        if repo_file.is_symlink() or not repo_file.is_file():
            raise ProbeRefusal(f"Invalid or symlinked repo file: {repo_file.name}")
        section: str | None = None
        sections: dict[str, dict[str, str]] = {}
        for raw_line in repo_file.read_text(
            encoding="utf-8", errors="replace"
        ).splitlines():
            line = _strip_ini_comment(raw_line)
            if not line:
                continue
            if line.startswith("[") and line.endswith("]"):
                section = line[1:-1].strip()
                sections[section] = {}
                continue
            if section is not None and "=" in line:
                key, val = (part.strip() for part in line.split("=", 1))
                sections[section][key.lower()] = val.lower()
        for sec_name, kv in sections.items():
            enabled = kv.get("enabled", "1")
            if enabled not in {"1", "true", "yes"}:
                continue
            enabled_repos.append(f"{repo_file.name}:{sec_name}")
            if "gpgcheck" in kv:
                if kv["gpgcheck"] not in {"1", "true", "yes"}:
                    raise ProbeRefusal(
                        f"Enabled repository disables RPM GPG checking: "
                        f"{repo_file.name} [{sec_name}] gpgcheck={kv['gpgcheck']}"
                    )
            elif not main_gpgcheck:
                raise ProbeRefusal(
                    f"Enabled repository omits gpgcheck=1 without [main] default: "
                    f"{repo_file.name} [{sec_name}]"
                )

    if not enabled_repos:
        raise ProbeRefusal("No enabled RPM repositories found under /etc/yum.repos.d")

    return {
        "distributionId": "nobara",
        "gpgKeys": found_keys,
        "enabledRepositories": tuple(enabled_repos),
        "rpmGpgPolicyVerified": True,
        "writeAuthorized": False,
    }


def _validate_nevra(value: str, label: str) -> str:
    if type(value) is not str:
        raise ProbeRefusal(f"{label} must be a string")
    cleaned = value.strip()
    if not cleaned or cleaned.lower() in {"unknown", "none", "n/a"}:
        raise ProbeRefusal(f"{label} is missing or unknown: {value!r}")
    if not _NEVRA_RE.fullmatch(cleaned):
        raise ProbeRefusal(f"{label} is not a valid RPM NEVRA: {cleaned!r}")
    return cleaned


def _validate_kernel_release(value: str, label: str) -> str:
    if type(value) is not str:
        raise ProbeRefusal(f"{label} must be a string")
    cleaned = value.strip()
    if not cleaned or cleaned.lower() in {"unknown", "none", "n/a"}:
        raise ProbeRefusal(f"{label} is missing or unknown: {value!r}")
    if not _KERNEL_RELEASE_RE.fullmatch(cleaned):
        raise ProbeRefusal(f"{label} is not a valid kernel release/NEVRA: {cleaned!r}")
    return cleaned


def verify_nobara_package_update_delta(
    *,
    update_status: str,
    pkg_before: str = "",
    pkg_after: str = "",
    kernel_before: str = "",
    kernel_after: str = "",
    updated_packages: list[tuple[str, str, str]] | None = None,
    gpg_verified: bool | None = None,
    repo_offline: bool = False,
) -> dict:
    """Fail closed unless a real, signed Nobara RPM/kernel version change occurred.

    Explicitly rejects ``PASS_NO_VERSION_CHANGE``, ``SKIPPED_OFFLINE``,
    ``FAIL``, unverified/unknown GPG state, and identical before/after NEVRAs.
    """
    if type(repo_offline) is not bool:
        raise ProbeRefusal("repo_offline must be a bool")
    if repo_offline:
        raise ProbeRefusal(
            "Package update ran offline; cannot verify a real upstream update"
        )
    if type(update_status) is not str or update_status != "PASS_VERSION_CHANGED":
        raise ProbeRefusal(
            f"Package update did not prove a real version change (status={update_status!r})"
        )
    if gpg_verified is not True:
        raise ProbeRefusal(
            "Package update refused without explicit RPM GPG verification"
        )

    changed_packages: list[dict[str, str]] = []
    if updated_packages is not None:
        if type(updated_packages) is not list:
            raise ProbeRefusal(
                "updated_packages must be a list of (name, before, after) tuples"
            )
        for item in updated_packages:
            if type(item) is not tuple or len(item) != 3:
                raise ProbeRefusal(
                    "Each updated_packages item must be (name, before, after)"
                )
            name, before_v, after_v = item
            if type(name) is not str or not name.strip():
                raise ProbeRefusal(f"Invalid updated package name: {name!r}")
            b = _validate_nevra(before_v, f"{name} before NEVRA")
            a = _validate_nevra(after_v, f"{name} after NEVRA")
            if b == a:
                raise ProbeRefusal(f"Package {name!r} reported unchanged NEVRA: {b}")
            changed_packages.append({"name": name.strip(), "before": b, "after": a})

    single_pkg_changed = False
    if pkg_before or pkg_after:
        b_single = _validate_nevra(pkg_before, "pkg_before")
        a_single = _validate_nevra(pkg_after, "pkg_after")
        single_pkg_changed = b_single != a_single

    kernel_changed = False
    if kernel_before or kernel_after:
        kb = _validate_kernel_release(kernel_before, "kernel_before")
        ka = _validate_kernel_release(kernel_after, "kernel_after")
        kernel_changed = kb != ka

    if not changed_packages and not single_pkg_changed and not kernel_changed:
        raise ProbeRefusal(
            "No RPM NEVRA or kernel version change observed; refusing false-pass update"
        )

    return {
        "distributionId": "nobara",
        "status": "PASS_VERSION_CHANGED",
        "packageVersionChanged": bool(changed_packages or single_pkg_changed),
        "kernelVersionChanged": kernel_changed,
        "changedPackageCount": (
            len(changed_packages) if changed_packages else int(single_pkg_changed)
        ),
        "changedPackages": tuple(changed_packages),
        "gpgVerified": True,
        "writeAuthorized": False,
    }


def plan_nobara_full_uninstall(
    *,
    efibootmgr_verbose_output: str,
    recovery_run_id: str,
    esp_partition_number: int,
    esp_partition_guid: str,
    owner_marker_text: str,
    root_owner_marker_text: str,
    root_partition_number: int,
    windows_partition_number: int,
    recovery_partition_number: int,
    root_partition_mounted: bool,
    root_partition_extent_matches_plan: bool,
    windows_boot_manager_present: bool,
    windows_bcd_present: bool,
    require_windows_entry: bool = True,
) -> dict:
    """Build a fail-closed full uninstall plan covering ESP, NVRAM, and root partition."""
    if type(require_windows_entry) is not bool:
        raise ProbeRefusal("require_windows_entry must be a bool")
    rollback = plan_nobara_rollback(
        efibootmgr_verbose_output=efibootmgr_verbose_output,
        recovery_run_id=recovery_run_id,
        esp_partition_number=esp_partition_number,
        esp_partition_guid=esp_partition_guid,
        owner_marker_text=owner_marker_text,
        require_windows_entry=require_windows_entry,
    )
    if type(root_owner_marker_text) is not str:
        raise ProbeRefusal("root_owner_marker_text must be a string")
    if root_owner_marker_text.strip() != recovery_run_id:
        raise ProbeRefusal(
            "Root partition .gaslux-stage-owner mismatch; refusing partition removal"
        )
    for label, num in (
        ("root_partition_number", root_partition_number),
        ("windows_partition_number", windows_partition_number),
        ("recovery_partition_number", recovery_partition_number),
    ):
        if type(num) is not int or num <= 0:
            raise ProbeRefusal(f"{label} must be a positive integer")
    protected = {
        esp_partition_number,
        windows_partition_number,
        recovery_partition_number,
    }
    if root_partition_number in protected:
        raise ProbeRefusal(
            f"Refusing to uninstall protected partition {root_partition_number}"
        )
    if type(root_partition_mounted) is not bool or root_partition_mounted is not False:
        raise ProbeRefusal("Refusing to remove a mounted Nobara root partition")
    if (
        type(root_partition_extent_matches_plan) is not bool
        or root_partition_extent_matches_plan is not True
    ):
        raise ProbeRefusal(
            "Nobara root partition extent does not match installation plan"
        )
    if (
        type(windows_boot_manager_present) is not bool
        or windows_boot_manager_present is not True
    ):
        raise ProbeRefusal("Windows Boot Manager binary missing on ESP")
    if type(windows_bcd_present) is not bool or windows_bcd_present is not True:
        raise ProbeRefusal("Windows BCD store missing on ESP")

    win_bootnum = rollback["restoreWindowsBootNum"]
    current_order = _parse_boot_order(
        efibootmgr_verbose_output,
        require_present=win_bootnum is not None,
    )
    boot_next = _parse_boot_next(efibootmgr_verbose_output)
    restored_order = (
        compute_restored_boot_order(
            current_order,
            remove_bootnums={rollback["deleteOwnedBootNum"]},
            windows_bootnum=win_bootnum,
        )
        if win_bootnum is not None
        else ()
    )

    return {
        "distributionId": "nobara",
        "recoveryRunId": recovery_run_id,
        "deleteOwnedBootNum": rollback["deleteOwnedBootNum"],
        "clearBootNext": boot_next is not None,
        "previousBootNext": boot_next,
        "restoreWindowsBootNum": win_bootnum,
        "restoredBootOrder": restored_order,
        "removeOwnedEfiDir": GASLUX_OWNED_EFI_DIR,
        "removeTempEfiDir": GASLUX_OWNED_EFI_TEMP_DIR,
        "removeRootPartitionNumber": root_partition_number,
        "preservePartitions": (
            esp_partition_number,
            windows_partition_number,
            recovery_partition_number,
        ),
        "delegatedActions": (
            "verify_esp_and_root_ownership",
            "verify_windows_bootmgfw_and_bcd",
            "delete_owned_bootnum",
            "clear_bootnext",
            "restore_windows_bootorder",
            "remove_owned_efi_dir",
            "remove_temp_efi_dir",
            "remove_owned_root_partition",
            "verify_full_uninstall_post_state",
        ),
        "writeAuthorized": False,
    }


def verify_nobara_esp_nvram_rollback(
    *,
    efibootmgr_verbose_output: str,
    deleted_owned_bootnum: str,
    esp_partition_number: int,
    esp_partition_guid: str,
    owned_efi_dir_exists: bool,
    temp_efi_dir_exists: bool,
    windows_bootmgfw_sha256_before: str,
    windows_bootmgfw_sha256_after: str,
    windows_bcd_sha256_before: str,
    windows_bcd_sha256_after: str,
) -> dict:
    """Verify post-rollback ESP/NVRAM state without asserting root-partition removal."""
    if type(deleted_owned_bootnum) is not str or not _BOOTNUM_RE.fullmatch(
        deleted_owned_bootnum
    ):
        raise ProbeRefusal(
            "deleted_owned_bootnum must be a 4-digit hex UEFI boot number"
        )
    deleted = deleted_owned_bootnum.upper()
    if type(esp_partition_number) is not int or esp_partition_number <= 0:
        raise ProbeRefusal("esp_partition_number must be a positive integer")
    if type(esp_partition_guid) is not str or not _GPT_GUID_RE.fullmatch(
        esp_partition_guid.lower()
    ):
        raise ProbeRefusal("esp_partition_guid must use canonical GPT GUID format")
    if type(owned_efi_dir_exists) is not bool or owned_efi_dir_exists is not False:
        raise ProbeRefusal("EFI/Libertix directory still exists after uninstall")
    if type(temp_efi_dir_exists) is not bool or temp_efi_dir_exists is not False:
        raise ProbeRefusal(
            "EFI/LibertixInstaller directory still exists after uninstall"
        )

    bootentries = _load_uefi_bootentries_module()
    remaining_owned = bootentries.find_matching_boot_numbers(
        efibootmgr_verbose_output,
        description=GASLUX_BOOT_DESCRIPTION,
        loader_path=GASLUX_BOOT_LOADER,
        partition_number=esp_partition_number,
        partition_guid=esp_partition_guid.lower(),
    )
    if deleted in remaining_owned or remaining_owned:
        raise ProbeRefusal(
            f"Owned Libertix NVRAM entry still present after uninstall: {remaining_owned}"
        )
    if _parse_boot_next(efibootmgr_verbose_output) is not None:
        raise ProbeRefusal("Stale UEFI BootNext remains set after uninstall")

    windows_entries = bootentries.find_matching_boot_numbers(
        efibootmgr_verbose_output,
        description=WINDOWS_BOOT_DESCRIPTION,
        loader_path=WINDOWS_BOOT_LOADER,
        partition_number=esp_partition_number,
        partition_guid=esp_partition_guid.lower(),
    )
    if not windows_entries:
        raise ProbeRefusal("Windows Boot Manager NVRAM entry missing after uninstall")

    boot_order = _parse_boot_order(efibootmgr_verbose_output, require_present=True)
    if deleted in boot_order:
        raise ProbeRefusal(f"Deleted owned bootnum {deleted} still listed in BootOrder")
    if boot_order[0] not in windows_entries:
        raise ProbeRefusal(
            "Windows Boot Manager is not first in BootOrder after uninstall"
        )

    for label, before, after in (
        ("bootmgfw.efi", windows_bootmgfw_sha256_before, windows_bootmgfw_sha256_after),
        ("BCD", windows_bcd_sha256_before, windows_bcd_sha256_after),
    ):
        if type(before) is not str or not _SHA256_RE.fullmatch(before.lower()):
            raise ProbeRefusal(f"Invalid pre-uninstall SHA-256 for {label}")
        if type(after) is not str or not _SHA256_RE.fullmatch(after.lower()):
            raise ProbeRefusal(f"Invalid post-uninstall SHA-256 for {label}")
        if before.lower() != after.lower():
            raise ProbeRefusal(f"Windows {label} changed during Nobara uninstall")

    return {
        "distributionId": "nobara",
        "espNvramRollbackVerified": True,
        "deletedOwnedBootNum": deleted,
        "windowsBootManagerFirst": True,
        "windowsBootNum": boot_order[0],
        "bootNextCleared": True,
        "bootOrderRestored": tuple(boot_order),
        "windowsBootmgfwPreserved": True,
        "windowsBcdPreserved": True,
        "writeAuthorized": False,
    }


def verify_nobara_full_uninstall(
    *,
    efibootmgr_verbose_output: str,
    deleted_owned_bootnum: str,
    esp_partition_number: int,
    esp_partition_guid: str,
    owned_efi_dir_exists: bool,
    temp_efi_dir_exists: bool,
    root_partition_still_exists: bool,
    windows_bootmgfw_sha256_before: str,
    windows_bootmgfw_sha256_after: str,
    windows_bcd_sha256_before: str,
    windows_bcd_sha256_after: str,
    esp_partition_extent_preserved: bool,
    windows_partition_extent_preserved: bool,
    winre_partition_extent_preserved: bool,
) -> dict:
    """Verify complete post-uninstall ESP, NVRAM, partition, and Windows preservation state."""
    esp_result = verify_nobara_esp_nvram_rollback(
        efibootmgr_verbose_output=efibootmgr_verbose_output,
        deleted_owned_bootnum=deleted_owned_bootnum,
        esp_partition_number=esp_partition_number,
        esp_partition_guid=esp_partition_guid,
        owned_efi_dir_exists=owned_efi_dir_exists,
        temp_efi_dir_exists=temp_efi_dir_exists,
        windows_bootmgfw_sha256_before=windows_bootmgfw_sha256_before,
        windows_bootmgfw_sha256_after=windows_bootmgfw_sha256_after,
        windows_bcd_sha256_before=windows_bcd_sha256_before,
        windows_bcd_sha256_after=windows_bcd_sha256_after,
    )
    if (
        type(root_partition_still_exists) is not bool
        or root_partition_still_exists is not False
    ):
        raise ProbeRefusal("Nobara root partition still exists after uninstall")
    if (
        type(esp_partition_extent_preserved) is not bool
        or esp_partition_extent_preserved is not True
    ):
        raise ProbeRefusal("ESP partition extent changed during uninstall")
    if (
        type(windows_partition_extent_preserved) is not bool
        or windows_partition_extent_preserved is not True
    ):
        raise ProbeRefusal("Windows partition extent changed during uninstall")
    if (
        type(winre_partition_extent_preserved) is not bool
        or winre_partition_extent_preserved is not True
    ):
        raise ProbeRefusal("WinRE partition extent changed during uninstall")

    return {
        **esp_result,
        "fullUninstallVerified": True,
        "winreExtentPreserved": True,
        "writeAuthorized": False,
    }
