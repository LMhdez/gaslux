"""Pop!_OS distinst bootloader, prewrite, update, and uninstall contract adapter.

All checks are pure-Python, read-only, and fail-closed. No disk, partition,
ESP, BCD, MBR, NVRAM, or installer execution is performed or authorized here.
"""

from __future__ import annotations

import re

UPSTREAM_SOURCE = (
    "pop-os/distinst",
    "282dfc441ee608e963930d0ce01f04b672ca4f71",
    "crates/disk-types/src/bootloader.rs",
    44,
)
UPSTREAM_BUILD20_PRE_ISO_COMMIT = "e395b7cb4d32ab3ca0cb2e9e557bd2ba53973148"

PINNED_BUILD20_ISO_SHA256 = "a0ef3842ab710db4f4407cf3499560b59dddbbcd59bee17beab7b0e99dc22b4c"
PINNED_BUILD20_ISO_BYTES = 2955067392
PINNED_BUILD20_ELF_SHA256 = "8bfedbc2d6921c440449ec1fda8c4e4d1c0078d69db5aa5832d9a7bf8b13e1a5"

UEFI_POPOS_LOADER_PATH = r"\EFI\systemd\systemd-bootx64.efi"
WINDOWS_LOADER_PATH = r"\EFI\Microsoft\Boot\bootmgfw.efi"

PROTECTED_WINDOWS_ROLES = frozenset(
    {
        "windows-esp",
        "shared-esp",
        "msr",
        "windows-os",
        "winre",
        "oem",
        "recovery",
        "efi-microsoft",
        "windows-boot-entry",
        "unowned-mbr",
        "extended-ebr",
    }
)
POPOS_OWNED_PARTITION_ROLES = frozenset({"pop-root", "pop-esp", "pop-swap", "pop-recovery"})
POPOS_UNINSTALL_ROLES = POPOS_OWNED_PARTITION_ROLES | frozenset({"efi-systemd", "boot-entry"})
_FORBIDDEN_RESOURCE_SUBSTRINGS = (
    "efi/microsoft",
    "microsoft/boot",
    "boot/bcd",
    "bootmgfw.efi",
    "bootmgr",
    "winre",
    "system volume information",
)
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_TX_ID = re.compile(r"[A-Za-z0-9._:-]{1,128}\Z")
_ROLE = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}\Z")
_RESOURCE_ID = re.compile(r"[A-Za-z0-9._:\\/-]{1,160}\Z")

_PREWRITE_KEYS = frozenset(
    {
        "transaction_id",
        "checkpoint_verified",
        "firmware",
        "partition_table",
        "secure_boot_enabled",
        "bootloader",
        "target_disk_identity_verified",
        "iso_sha256",
        "iso_size_bytes",
        "elf_sha256",
        "source_to_elf_verified",
        "esp_action",
        "owned_partitions",
        "protected_windows_partitions_preserved",
        "use_distinst_test_as_dry_run",
        "unowned_nvram_mutation",
        "extended_mbr_rewrite",
        "nvram_boot_order_preserved",
        "windows_boot_manager_preserved",
    }
)
_UPDATE_KEYS = frozenset(
    {
        "transaction_id",
        "firmware",
        "partition_table",
        "secure_boot_enabled",
        "update_hook",
        "uses_legacy_debian_shim_hooks",
        "pre_update_checkpoint_verified",
        "esp_reformat_requested",
        "unowned_boot_order_mutation",
        "windows_efi_or_bcd_modified",
        "windows_boot_manager_preserved",
    }
)
_UNINSTALL_KEYS = frozenset(
    {
        "transaction_id",
        "firmware",
        "partition_table",
        "secure_boot_enabled",
        "pre_uninstall_baseline_verified",
        "windows_bcd_backup_verified",
        "reverse_order_rollback_staged",
        "mbr_or_ebr_rewrite",
        "windows_boot_entry_removed",
        "windows_esp_formatted",
        "resources_to_remove",
    }
)
_RESOURCE_KEYS = frozenset({"resource_id", "role", "owner_transaction_id", "shared"})


def _require_bool(value: object, name: str) -> bool:
    if type(value) is not bool:
        raise ValueError(f"{name} must be a boolean")
    return value


def _require_tx_id(value: object) -> str:
    if type(value) is not str or _TX_ID.fullmatch(value) is None:
        raise ValueError("Invalid or missing transaction_id")
    return value


def select_popos_bootloader(firmware: str, partition_table: str, secure_boot: bool) -> dict:
    """Return the firmware-separated Pop!_OS bootloader contract or raise ValueError."""
    if type(firmware) is not str or type(partition_table) is not str:
        raise ValueError("firmware and partition_table must be strings")
    if type(secure_boot) is not bool:
        raise ValueError("secure_boot must be a boolean")
    if firmware == "uefi" and partition_table == "gpt":
        if secure_boot:
            raise ValueError("Pop!_OS UEFI installation requires Secure Boot disabled")
        return {
            "bootloader": "systemd-boot",
            "esp_required": True,
            "firmware": "uefi",
            "table": "gpt",
            "boot_manager_tool": "bootctl install --no-variables",
            "kernel_boot_tool": "kernelstub",
            "update_hook": "kernelstub",
            "efi_loader_path": UEFI_POPOS_LOADER_PATH,
            "windows_loader_path": WINDOWS_LOADER_PATH,
            "secure_boot_policy": "disabled-required",
            "nvram_mutation_requires_ownership": True,
            "reuses_legacy_debian_shim_hooks": False,
        }
    if firmware == "bios" and partition_table == "mbr":
        if secure_boot:
            raise ValueError("Pop!_OS Legacy BIOS/MBR requires Secure Boot disabled")
        return {
            "bootloader": "grub",
            "esp_required": False,
            "firmware": "bios",
            "table": "mbr",
            "boot_manager_tool": "grub-install",
            "kernel_boot_tool": "update-grub",
            "update_hook": "update-grub",
            "mbr_primary_slot_required": True,
            "extended_chain_rewrite_forbidden": True,
            "secure_boot_policy": "disabled-required",
            "reuses_legacy_debian_shim_hooks": False,
        }
    raise ValueError(
        f"Unsupported Pop!_OS firmware/table combination: {firmware}/{partition_table}"
    )


def assess_distinst_prewrite_boundary(plan: dict) -> dict:
    """Enforce POP-DISTINST-PREWRITE-01 deny-only prewrite checks.

    Even when every structural check passes, the only permitted decision is
    ``DENY_NO_WRITER`` until source-to-ELF provenance and a genuine read-only
    prewrite plan exist and are independently verified.
    """
    if type(plan) is not dict or set(plan) != _PREWRITE_KEYS:
        raise ValueError("Prewrite plan has missing or unexpected fields")
    tx_id = _require_tx_id(plan["transaction_id"])
    if not _require_bool(plan["checkpoint_verified"], "checkpoint_verified"):
        raise ValueError("Prewrite requires a verified pre-mutation checkpoint")

    layout = select_popos_bootloader(
        plan["firmware"], plan["partition_table"], plan["secure_boot_enabled"]
    )
    if type(plan["bootloader"]) is not str or plan["bootloader"] != layout["bootloader"]:
        raise ValueError("Bootloader does not match Pop!_OS firmware/table contract")
    if not _require_bool(plan["target_disk_identity_verified"], "target_disk_identity_verified"):
        raise ValueError("Target disk identity is not verified")

    iso_sha = plan["iso_sha256"]
    elf_sha = plan["elf_sha256"]
    if type(iso_sha) is not str or _SHA256.fullmatch(iso_sha) is None:
        raise ValueError("Invalid iso_sha256")
    if iso_sha != PINNED_BUILD20_ISO_SHA256:
        raise ValueError("iso_sha256 does not match pinned Pop!_OS 24.04 Intel build20 ISO")
    if (
        type(plan["iso_size_bytes"]) is not int
        or plan["iso_size_bytes"] != PINNED_BUILD20_ISO_BYTES
    ):
        raise ValueError("iso_size_bytes does not match pinned Pop!_OS 24.04 Intel build20 ISO")
    if type(elf_sha) is not str or _SHA256.fullmatch(elf_sha) is None:
        raise ValueError("Invalid elf_sha256")
    if elf_sha != PINNED_BUILD20_ELF_SHA256:
        raise ValueError("elf_sha256 does not match pinned Pop!_OS build20 distinst ELF")

    if _require_bool(plan["source_to_elf_verified"], "source_to_elf_verified"):
        raise ValueError(
            "source_to_elf_verified cannot be asserted true for build20 without signed attestation"
        )
    if _require_bool(plan["use_distinst_test_as_dry_run"], "use_distinst_test_as_dry_run"):
        raise ValueError(
            "distinst --test is NOT read-only (runs after initialize and partition disk.commit)"
        )
    if _require_bool(plan["unowned_nvram_mutation"], "unowned_nvram_mutation"):
        raise ValueError("Unowned NVRAM mutation is forbidden")
    if _require_bool(plan["extended_mbr_rewrite"], "extended_mbr_rewrite"):
        raise ValueError("Speculative MBR extended/EBR chain rewrite is forbidden")
    if not _require_bool(
        plan["protected_windows_partitions_preserved"],
        "protected_windows_partitions_preserved",
    ):
        raise ValueError("Protected Windows partitions must remain preserved")
    if not _require_bool(plan["nvram_boot_order_preserved"], "nvram_boot_order_preserved"):
        raise ValueError("Windows BootOrder must remain preserved")
    if not _require_bool(plan["windows_boot_manager_preserved"], "windows_boot_manager_preserved"):
        raise ValueError("Windows Boot Manager must remain preserved")

    esp_action = plan["esp_action"]
    if type(esp_action) is not str:
        raise ValueError("esp_action must be a string")
    if layout["esp_required"]:
        if esp_action == "format":
            raise ValueError("Formatting a Windows-shared ESP is forbidden")
        if esp_action not in {"reuse", "separate"}:
            raise ValueError(f"Unsupported UEFI esp_action: {esp_action}")
    elif esp_action != "none":
        raise ValueError("BIOS/MBR layout must not specify an ESP action")

    owned = plan["owned_partitions"]
    if type(owned) is not list or not owned or len(owned) > 16:
        raise ValueError("owned_partitions must be a bounded non-empty list")
    seen: set[str] = set()
    for role in owned:
        if type(role) is not str or _ROLE.fullmatch(role) is None:
            raise ValueError("Invalid owned partition role")
        if role in PROTECTED_WINDOWS_ROLES:
            raise ValueError(f"Protected Windows role cannot be claimed as owned: {role}")
        if role not in POPOS_OWNED_PARTITION_ROLES:
            raise ValueError(f"Role is not in Pop!_OS owned partition allowlist: {role}")
        if role in seen:
            raise ValueError(f"Duplicate owned partition role: {role}")
        seen.add(role)

    return {
        "decision": "DENY_NO_WRITER",
        "transactionId": tx_id,
        "firmware": layout["firmware"],
        "table": layout["table"],
        "bootloader": layout["bootloader"],
        "espAction": esp_action,
        "ownedPartitions": list(owned),
        "testFlagIsReadOnly": False,
        "dryRunReadOnlyProven": False,
        "sourceToElfVerified": False,
        "distinstExecutionAuthorized": False,
        "windowsWriterAuthorized": False,
        "productionInstallationAuthorized": False,
        "sameDiskDualBootVerified": False,
        "releaseEligible": False,
        "stable": False,
    }


def _validate_uninstall_resource_id(res_id: object) -> str:
    if type(res_id) is not str or _RESOURCE_ID.fullmatch(res_id) is None:
        raise ValueError("Invalid resource_id in resources_to_remove")
    normalized = res_id.replace("\\", "/").casefold()
    if ".." in normalized or "//" in normalized:
        raise ValueError(f"Unsafe path syntax in resource_id: {res_id}")
    if normalized.startswith("/dev/") or normalized == "/dev":
        raise ValueError(f"Bare device path is forbidden in resource_id: {res_id}")
    for forbidden in _FORBIDDEN_RESOURCE_SUBSTRINGS:
        if forbidden in normalized:
            raise ValueError(f"Protected Windows path forbidden in resource_id: {res_id}")
    return res_id


def assess_popos_update_plan(plan: dict) -> dict:
    """Validate a Pop!_OS kernel/bootloader update plan contract without authorizing writes."""
    if type(plan) is not dict or set(plan) != _UPDATE_KEYS:
        raise ValueError("Update plan has missing or unexpected fields")
    tx_id = _require_tx_id(plan["transaction_id"])
    layout = select_popos_bootloader(
        plan["firmware"], plan["partition_table"], plan["secure_boot_enabled"]
    )
    if _require_bool(plan["uses_legacy_debian_shim_hooks"], "uses_legacy_debian_shim_hooks"):
        raise ValueError("Pop!_OS must not reuse legacy Mint/Zorin dpkg/shim hooks")
    if type(plan["update_hook"]) is not str or plan["update_hook"] != layout["update_hook"]:
        raise ValueError(
            f"Update hook mismatch for {layout['firmware']}/{layout['table']}: "
            f"expected {layout['update_hook']}"
        )
    if not _require_bool(plan["pre_update_checkpoint_verified"], "pre_update_checkpoint_verified"):
        raise ValueError("Pre-update checkpoint must be verified before updating")
    if _require_bool(plan["esp_reformat_requested"], "esp_reformat_requested"):
        raise ValueError("ESP reformat during Pop!_OS update is forbidden")
    if _require_bool(plan["unowned_boot_order_mutation"], "unowned_boot_order_mutation"):
        raise ValueError("Unowned BootOrder mutation during update is forbidden")
    if _require_bool(plan["windows_efi_or_bcd_modified"], "windows_efi_or_bcd_modified"):
        raise ValueError("Pop!_OS update must not modify Windows EFI or BCD")
    if not _require_bool(plan["windows_boot_manager_preserved"], "windows_boot_manager_preserved"):
        raise ValueError("Windows Boot Manager must remain preserved across updates")

    return {
        "decision": "UPDATE_CONTRACT_VALID_NOT_AUTHORIZED",
        "transactionId": tx_id,
        "firmware": layout["firmware"],
        "table": layout["table"],
        "bootloader": layout["bootloader"],
        "updateHook": layout["update_hook"],
        "reusesLegacyDebianShimHooks": False,
        "postUpdateRebootVerificationRequired": True,
        "windowsReturnVerificationRequired": True,
        "updateAuthorized": False,
        "stable": False,
    }


def assess_popos_uninstall_plan(plan: dict) -> dict:
    """Validate a Pop!_OS uninstall/rollback ownership contract without executing removal."""
    if type(plan) is not dict or set(plan) != _UNINSTALL_KEYS:
        raise ValueError("Uninstall plan has missing or unexpected fields")
    tx_id = _require_tx_id(plan["transaction_id"])
    layout = select_popos_bootloader(
        plan["firmware"], plan["partition_table"], plan["secure_boot_enabled"]
    )
    if not _require_bool(
        plan["pre_uninstall_baseline_verified"], "pre_uninstall_baseline_verified"
    ):
        raise ValueError("Pre-uninstall Windows/partition baseline must be verified")
    if not _require_bool(plan["windows_bcd_backup_verified"], "windows_bcd_backup_verified"):
        raise ValueError("Verified Windows BCD backup is required before uninstall")
    if not _require_bool(plan["reverse_order_rollback_staged"], "reverse_order_rollback_staged"):
        raise ValueError("Reverse-order compensating rollback must be staged")
    if _require_bool(plan["mbr_or_ebr_rewrite"], "mbr_or_ebr_rewrite"):
        raise ValueError("Unowned or speculative MBR/EBR rewrite during uninstall is forbidden")
    if _require_bool(plan["windows_boot_entry_removed"], "windows_boot_entry_removed"):
        raise ValueError("Removing Windows Boot#### / Boot Manager entry is forbidden")
    if _require_bool(plan["windows_esp_formatted"], "windows_esp_formatted"):
        raise ValueError("Formatting Windows ESP during uninstall is forbidden")

    resources = plan["resources_to_remove"]
    if type(resources) is not list or not resources or len(resources) > 32:
        raise ValueError("resources_to_remove must be a bounded non-empty list")

    seen_ids: set[str] = set()
    validated_ids: list[str] = []
    for item in resources:
        if type(item) is not dict or set(item) != _RESOURCE_KEYS:
            raise ValueError("Malformed resource entry in resources_to_remove")
        res_id = _validate_uninstall_resource_id(item["resource_id"])
        role = item["role"]
        owner_tx = item["owner_transaction_id"]
        shared = _require_bool(item["shared"], "shared")
        if res_id in seen_ids:
            raise ValueError(f"Duplicate resource_id in resources_to_remove: {res_id}")
        if type(role) is not str or _ROLE.fullmatch(role) is None:
            raise ValueError("Invalid role in resources_to_remove")
        if role in PROTECTED_WINDOWS_ROLES:
            raise ValueError(f"Protected Windows resource cannot be removed: {role}")
        if role not in POPOS_UNINSTALL_ROLES:
            raise ValueError(f"Role is not in Pop!_OS uninstall allowlist: {role}")
        if shared:
            raise ValueError(f"Shared resource cannot be deleted on uninstall: {res_id}")
        if type(owner_tx) is not str or owner_tx != tx_id:
            raise ValueError(f"Unowned resource cannot be removed: {res_id}")
        if not layout["esp_required"] and role in {"pop-esp", "efi-systemd", "boot-entry"}:
            raise ValueError(f"UEFI resource invalid for BIOS/MBR uninstall: {role}")
        seen_ids.add(res_id)
        validated_ids.append(res_id)

    return {
        "decision": "UNINSTALL_CONTRACT_VALID_NOT_AUTHORIZED",
        "transactionId": tx_id,
        "firmware": layout["firmware"],
        "table": layout["table"],
        "bootloader": layout["bootloader"],
        "reverseOrderStages": list(reversed(validated_ids)),
        "postUninstallWindowsVerificationRequired": True,
        "uninstallExecutionAuthorized": False,
        "rollbackVerified": False,
        "stable": False,
    }
