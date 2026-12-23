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

_RUN_ID_RE = re.compile(r"^[0-9a-f]{32}$")
_GPT_GUID_RE = re.compile(r"^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$")
_BOOTNUM_RE = re.compile(r"^[0-9A-Fa-f]{4}$")
_EFIBOOTMGR_MUTATING_FLAG_RE = re.compile(
    r"(?:^|\s)efibootmgr\b[^\n;|&]*(?:\s|^)(?:-[cnoBb]|--create|--bootnext|--bootorder|--bootnum|--delete-bootnum)\b"
)
_INSTALL_EFI_FALLBACK_RE = re.compile(r"installEFIFallback\s*[:=]\s*(?:true|1|yes)", re.IGNORECASE)

WINDOWS_BOOT_DESCRIPTION = "Windows Boot Manager"
WINDOWS_BOOT_LOADER = r"\EFI\Microsoft\Boot\bootmgfw.efi"
GASLUX_BOOT_DESCRIPTION = "Libertix"
GASLUX_BOOT_LOADER = r"\EFI\Libertix\shimx64.efi"
NOBARA_GRUB_PREFIX = "/boot/grub2"
NOBARA_GRUB_CFG_PATH = "/boot/grub2/grub.cfg"
GASLUX_OWNED_EFI_DIR = "EFI/Libertix"
GASLUX_OWNED_EFI_GRUB_CFG = f"{GASLUX_OWNED_EFI_DIR}/grub.cfg"
GASLUX_OWNED_EFI_OWNER_FILE = f"{GASLUX_OWNED_EFI_DIR}/.libertix-owner"

# Verified against Nobara-44-Desktop-2026-12-11.iso (SHA-256 pinned in NOBARA.md).
NOBARA_PINNED_ISO_SHA256 = "a52d86db184c71b3ad8e407ee26019b12af4866f00691668213ad8c13d7542af"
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
    spec = importlib.util.spec_from_file_location("libertix_uefi_bootentries", module_path)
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
            raise ProbeRefusal(f"unsupported mountPoint for Nobara transaction: {mount_point!r}")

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
        )
    except ProvisioningContractError as exc:
        raise ProbeRefusal(str(exc)) from exc

    return {
        **plan,
        "requiresSeparateBootPartition": False,
        "grubPrefix": NOBARA_GRUB_PREFIX,
        "grubCfgPath": NOBARA_GRUB_CFG_PATH,
        "ownedEfiDir": GASLUX_OWNED_EFI_DIR,
        "ownedEfiGrubCfg": GASLUX_OWNED_EFI_GRUB_CFG,
        "ownedEfiOwnerFile": GASLUX_OWNED_EFI_OWNER_FILE,
        "efiStubConfig": grub_esp_stub_config(plan["rootUuid"]),
        "calamaresDirectNvramWritesAllowed": False,
        "writeAuthorized": False,
    }


def grub_esp_stub_config(root_uuid: str) -> str:
    """Return the EFI GRUB stub targeting the single ext4 root UUID."""
    if (
        not isinstance(root_uuid, str)
        or re.fullmatch(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}", root_uuid) is None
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
            "Calamares config enables installEFIFallback; "
            "Gaslux forbids overwriting EFI/BOOT"
        )


def adapt_nobara_calamares_config(geometry_plan: dict) -> dict:
    """Describe constrained Calamares module overrides for the pinned Nobara ISO.

    Preserves Nobara's native ``unpackfs`` (``/run/rootfsbase``, excluding
    ``/usr/lib/nobara-desktops/``) and ``shellprocess@desktop`` while disabling
    Calamares's partitioning, ``nobaralvm``, fallback EFI writes, and direct
    ``efibootmgr`` calls.
    """
    if not isinstance(geometry_plan, dict) or geometry_plan.get("distributionId") != "nobara":
        raise ProbeRefusal("geometry_plan must come from validate_nobara_geometry")
    if geometry_plan.get("requiresSeparateBootPartition") is not False:
        raise ProbeRefusal("Nobara plan must not require a separate /boot partition")
    if geometry_plan.get("calamaresDirectNvramWritesAllowed") is not False:
        raise ProbeRefusal("Direct Calamares NVRAM writes must remain disabled")

    root_uuid = geometry_plan["rootUuid"]
    stub_cfg = grub_esp_stub_config(root_uuid)
    return {
        "isoSha256": NOBARA_PINNED_ISO_SHA256,
        "skippedModules": ("partition", "nobaralvm", "bootloader"),
        "mountVerification": {
            "mode": "strict-premounted",
            "abortOnMountWarning": True,
            "requiredMounts": ("/", "/boot/efi"),
            "rootUuid": root_uuid,
            "espUuid": geometry_plan["espUuid"],
        },
        "unpackfs": {
            "source": "/run/rootfsbase",
            "exclude": ("/usr/lib/nobara-desktops/",),
            "requiresDesktopShellProcess": True,
        },
        "bootloader": {
            "efiBootloader": "sb-shim",
            "installEFIFallback": False,
            "bootloaderModuleSkipped": True,
            "delegateToGasluxAdapter": True,
            "targetStubPath": f"/boot/efi/{GASLUX_OWNED_EFI_GRUB_CFG}",
            "forbiddenStubPaths": (
                "/boot/efi/EFI/BOOT/BOOTX64.EFI",
                "/boot/efi/EFI/fedora/grub.cfg",
                "/boot/efi/EFI/Microsoft/Boot/bootmgfw.efi",
            ),
        },
        "shellprocess": {
            "lookupPartitionMount": "/",
            "lookupPartitionUuid": root_uuid,
            "grubPrefix": NOBARA_GRUB_PREFIX,
            "grubCfgPath": NOBARA_GRUB_CFG_PATH,
            "stubTargetPath": f"/boot/efi/{GASLUX_OWNED_EFI_GRUB_CFG}",
            "stubContents": stub_cfg,
            "directEfibootmgrAllowed": False,
        },
        "writeAuthorized": False,
    }


def format_owned_efi_marker(
    *,
    recovery_run_id: str,
    bootnum: str,
    esp_partition_number: int,
    esp_partition_guid: str,
    loader_path: str = GASLUX_BOOT_LOADER,
) -> str:
    """Format the 5-line ``.libertix-owner`` file matching ``libertix-uefi-adapter.sh``."""
    if not isinstance(recovery_run_id, str) or not _RUN_ID_RE.fullmatch(recovery_run_id):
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
    if not isinstance(recovery_run_id, str) or not _RUN_ID_RE.fullmatch(recovery_run_id):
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
        "set_owned_bootentry_first" if owned_entries else "create_and_prioritize_owned_bootentry",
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
    if not isinstance(geometry_plan, dict) or geometry_plan.get("distributionId") != "nobara":
        raise ProbeRefusal("geometry_plan must come from validate_nobara_geometry")
    if not isinstance(mounts, list) or not mounts:
        raise ProbeRefusal("mounts must be a non-empty list")

    seen: dict[str, dict] = {}
    for entry in mounts:
        if not isinstance(entry, dict):
            raise ProbeRefusal("mount entry must be a dict")
        mp = entry.get("mountPoint")
        if mp == "/boot":
            raise ProbeRefusal("Separate /boot mount is forbidden for Nobara single-root geometry")
        if mp not in {"/", "/boot/efi"}:
            raise ProbeRefusal(f"Unexpected target mountPoint: {mp!r}")
        if mp in seen:
            raise ProbeRefusal(f"Duplicate target mountPoint: {mp!r}")
        if entry.get("readOnly") is True:
            raise ProbeRefusal(f"Target mountPoint is read-only: {mp}")
        seen[mp] = entry

    if "/" not in seen or "/boot/efi" not in seen:
        raise ProbeRefusal("Both '/' and '/boot/efi' must be premounted before Calamares unpackfs")

    root_m = seen["/"]
    esp_m = seen["/boot/efi"]
    if root_m.get("fs") != "ext4" or root_m.get("uuid") != geometry_plan["rootUuid"]:
        raise ProbeRefusal("Premounted '/' does not match validated ext4 root UUID")
    if (
        esp_m.get("fs") not in {"vfat", "fat", "fat32"}
        or esp_m.get("uuid") != geometry_plan["espUuid"]
    ):
        raise ProbeRefusal("Premounted '/boot/efi' does not match validated FAT ESP UUID")

    return {
        "distributionId": "nobara",
        "premountedVerified": True,
        "rootUuid": geometry_plan["rootUuid"],
        "espUuid": geometry_plan["espUuid"],
        "writeAuthorized": False,
    }


def render_nobara_calamares_overrides(geometry_plan: dict) -> dict[str, str]:
    """Render deterministic Calamares override files for Gaslux-owned geometry."""
    overrides = adapt_nobara_calamares_config(geometry_plan)
    root_uuid = overrides["mountVerification"]["rootUuid"]
    stub_cfg = overrides["shellprocess"]["stubContents"]

    settings_conf = (
        "---\n"
        "modules-search: [ local ]\n"
        "sequence:\n"
        "- exec:\n"
        "  - mount\n"
        "  - unpackfs\n"
        "  - machineid\n"
        "  - fstab\n"
        "  - localecfg\n"
        "  - networkcfg\n"
        "  - displaymanager\n"
        "  - hwclock\n"
        "  - services-systemd\n"
        "  - dracut\n"
        "  - shellprocess\n"
        "  - umount\n"
        "dont-chroot: false\n"
        "oem-setup: false\n"
        "disable-cancel: false\n"
        "disable-cancel-during-exec: true\n"
        "quit-at-end: true\n"
    )
    mount_conf = (
        "---\n"
        "extraMounts: []\n"
        "mountOptions:\n"
        "  - filesystem: ext4\n"
        "    options: [ defaults, noatime ]\n"
        "  - filesystem: vfat\n"
        "    options: [ umask=0077 ]\n"
        "abortOnMountWarning: true\n"
    )
    bootloader_conf = (
        "---\n"
        "efiBootLoader: \"sb-shim\"\n"
        "efiBootloaderId: \"fedora\"\n"
        "installEFIFallback: false\n"
        f"grubCfg: \"{NOBARA_GRUB_CFG_PATH}\"\n"
    )
    shellprocess_conf = (
        "---\n"
        "dontChroot: false\n"
        "timeout: 3600\n"
        "script:\n"
        f'  - "# Gaslux single-root UUID={root_uuid}; EFI delegated"\n'
        '  - "rm -Rf /boot/loader/entries/*.conf"\n'
        '  - "/bin/kernel-install add $(uname -r) /lib/modules/$(uname -r)/vmlinuz"\n'
        f'  - "/usr/sbin/grub2-mkconfig -o {NOBARA_GRUB_CFG_PATH}"\n'
        '  - "/usr/bin/dracut -f"\n'
        '  - "mkdir -p /etc/nobara && echo yes > /etc/nobara/newinstall"\n'
        '  - "rm -Rf /home/liveuser"\n'
    )
    rendered = {
        "settings.conf": settings_conf,
        "modules/mount.conf": mount_conf,
        "modules/bootloader.conf": bootloader_conf,
        "modules/shellprocess.conf": shellprocess_conf,
        "efi/Libertix/grub.cfg": stub_cfg,
    }
    for text in rendered.values():
        assert_no_calamares_nvram_writes(text)
    return rendered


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
        raise ProbeRefusal("EFI/Libertix/grub.cfg stub drifted from transaction root UUID")
    if not isinstance(grub_cfg_text, str) or (
        "blscfg" not in grub_cfg_text and "linux" not in grub_cfg_text
    ):
        raise ProbeRefusal("/boot/grub2/grub.cfg missing valid kernel/BLS boot configuration")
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
) -> dict:
    """Build a fail-closed uninstall/rollback plan bound to transaction ownership."""
    bootnum = _parse_and_verify_owner_marker(
        owner_marker_text,
        recovery_run_id=recovery_run_id,
        esp_partition_number=esp_partition_number,
        esp_partition_guid=esp_partition_guid,
    )
    bootentries = _load_uefi_bootentries_module()
    windows_entries = bootentries.find_matching_boot_numbers(
        efibootmgr_verbose_output,
        description=WINDOWS_BOOT_DESCRIPTION,
        loader_path=WINDOWS_BOOT_LOADER,
        partition_number=esp_partition_number,
        partition_guid=esp_partition_guid.lower(),
    )
    if not windows_entries:
        raise ProbeRefusal("Refusing rollback when Windows Boot Manager entry is missing")
    owned_entries = bootentries.find_matching_boot_numbers(
        efibootmgr_verbose_output,
        description=GASLUX_BOOT_DESCRIPTION,
        loader_path=GASLUX_BOOT_LOADER,
        partition_number=esp_partition_number,
        partition_guid=esp_partition_guid.lower(),
    )
    if bootnum not in owned_entries:
        raise ProbeRefusal("Owned bootnum does not match an owned Libertix NVRAM entry")
    return {
        "distributionId": "nobara",
        "recoveryRunId": recovery_run_id,
        "deleteOwnedBootNum": bootnum,
        "restoreWindowsBootNum": windows_entries[0],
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
