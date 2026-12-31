"""Q4OS native Calamares adapter contracts (read-only, fail-closed, no writes).

Validates live handoff, BIOS/MBR and UEFI/GPT target provisioning plans,
kernel/bootloader update persistence evidence, and uninstall/rollback baseline
verification. Never invokes Calamares, grub-install, efibootmgr, or disk tools.
"""

from __future__ import annotations

import itertools
import re
from pathlib import Path

from gaslux_contract_utils import SHA256_RE as _SHA256_RE
from gaslux_contract_utils import UUID_RE as _UUID_RE
from gaslux_contract_utils import normalize_relative_path
from gaslux_lab_media_probe import ProbeRefusal

_Q4OS_VERSION_RE = re.compile(r"6\.[0-9]+-deb13u[0-9]+\Z")
_TX_ID_RE = re.compile(r"[A-Za-z0-9._-]{8,64}\Z")
_STABLE_DISK_ID_RE = re.compile(
    r"(?:"
    r"gpt-disk-guid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
    r"|mbr-disk-sig:0x[0-9a-f]{8}"
    r"|wwn:0x[0-9a-f]{16}"
    r"|serial:[A-Za-z0-9._-]{4,64}"
    r")\Z",
    re.IGNORECASE,
)

ALLOWED_MODES = frozenset({"bios/mbr", "uefi/gpt"})
ALLOWED_SECTOR_SIZES = frozenset({512, 4096})

# Known Q4OS Calamares hook scripts observed in historical ISO audits (#266/#43981235254).
# Until individually sandboxed/verified for a pinned ISO, any target plan invoking them
# carries unresolved EFI/GRUB side-effect risk.
KNOWN_CALAMARES_HOOK_HAZARDS = frozenset(
    {
        "/usr/sbin/debian_adjust2.sh",
        "/usr/sbin/debian_adjust3.sh",
        "/usr/sbin/debian_adjust5.sh",
        "q4os-hook3a.sh",
    }
)

PROTECTED_WINDOWS_ESP_PATHS = frozenset(
    {
        "efi/microsoft",
        "efi/boot/bootx64.efi",
        "bcd",
        "boot/bcd",
    }
)

PROTECTED_WINDOWS_PARTITION_ROLES = frozenset(
    {"esp", "msr", "windows-data", "winre", "oem"}
)


def _is_bool(value: object) -> bool:
    return type(value) is bool


def _require_explicit_false(mapping: dict, key: str, message: str) -> None:
    if (
        key not in mapping
        or type(mapping[key]) is not bool
        or mapping[key] is not False
    ):
        raise ProbeRefusal(message)


def _is_sha256(value: object) -> bool:
    return type(value) is str and _SHA256_RE.fullmatch(value) is not None


def _is_safe_kernel_name(name: object, prefixes: tuple[str, ...]) -> bool:
    return (
        type(name) is str
        and 1 <= len(name) <= 128
        and "/" not in name
        and "\\" not in name
        and ".." not in name
        and not any(ord(ch) < 32 or ord(ch) == 127 for ch in name)
        and name.startswith(prefixes)
    )


def _normalize_rel_path(path: object) -> str:
    """Strictly normalize a relative artifact/ESP path or refuse traversal/control chars."""
    return normalize_relative_path(path, exc_type=ProbeRefusal)


def _is_protected_windows_path(path: object) -> bool:
    norm = _normalize_rel_path(path)
    return any(
        norm == p or norm.startswith(p + "/") for p in PROTECTED_WINDOWS_ESP_PATHS
    )


def root_uuid(partitions):
    if type(partitions) is not list:
        raise ProbeRefusal("partitions must be a list")

    root = None
    for entry in partitions:
        if type(entry) is not dict:
            raise ProbeRefusal("partition entry must be a dict")
        if entry.get("mountPoint") != "/":
            continue
        if root is not None:
            raise ProbeRefusal("duplicate root mountPoint")
        uuid_str = entry.get("uuid")
        if type(uuid_str) is not str or _UUID_RE.fullmatch(uuid_str) is None:
            raise ProbeRefusal("invalid root UUID")
        root = uuid_str.lower()

    if root is None:
        raise ProbeRefusal("missing root entry")
    return root


def validate_live_handoff_plan(
    plan: dict,
    *,
    secure_boot_observation=None,
    secure_boot_binding=None,
    secure_boot_host_report=None,
) -> dict:
    """Validate an authenticated Q4OS native live-environment handoff plan."""
    if type(plan) is not dict:
        raise ProbeRefusal("handoff plan must be a dict")
    if (
        plan.get("sourceKind") != "native-live-calamares"
        or type(plan.get("sourceKind")) is not str
    ):
        raise ProbeRefusal(
            "WinSetup or non-native media cannot enter Q4OS live handoff"
        )
    os_id = plan.get("osReleaseId")
    ver_id = plan.get("debianVersionId")
    if (
        type(os_id) is not str
        or os_id != "debian"
        or type(ver_id) is not str
        or ver_id != "13"
    ):
        raise ProbeRefusal("Q4OS live handoff requires Debian 13 base identity")
    q4os_version = plan.get("q4osVersion")
    if (
        type(q4os_version) is not str
        or _Q4OS_VERSION_RE.fullmatch(q4os_version) is None
    ):
        raise ProbeRefusal("Invalid Q4OS native release marker")
    if not _is_sha256(plan.get("isoSha256")):
        raise ProbeRefusal("Missing or invalid ISO SHA-256")
    firmware = plan.get("firmware")
    partition_style = plan.get("partitionStyle")
    if type(firmware) is not str or type(partition_style) is not str:
        raise ProbeRefusal("Unsupported firmware/partition mode for Q4OS handoff")
    mode = f"{firmware}/{partition_style}"
    if mode not in ALLOWED_MODES:
        raise ProbeRefusal("Unsupported firmware/partition mode for Q4OS handoff")
    bootloader = plan.get("bootloader")
    if type(bootloader) is not str or bootloader != "grub":
        raise ProbeRefusal("Q4OS native live handoff requires GRUB bootloader")
    secure_boot_assessment = None
    if type(plan.get("secureBootEnabled")) is not bool:
        raise ProbeRefusal("Secure Boot must be measured as a boolean")
    from gaslux_secure_boot_compat import (
        SecureBootObservationError,
        assert_observation_matches_plan,
        assess_secure_boot,
    )

    expected_binding = {"mediaSha256": plan["isoSha256"]}
    if secure_boot_binding is not None:
        expected_binding.update(secure_boot_binding)
    if secure_boot_observation is not None:
        try:
            assert_observation_matches_plan(
                secure_boot_observation,
                firmware_mode=firmware,
                secure_boot_enabled=plan["secureBootEnabled"],
                host_report=secure_boot_host_report,
                expected_binding=expected_binding,
            )
        except SecureBootObservationError as exc:
            raise ProbeRefusal(str(exc)) from exc
    if plan["secureBootEnabled"]:
        if secure_boot_observation is None:
            raise ProbeRefusal(
                "Secure Boot enabled requires a verified Q4OS observation"
            )
        try:
            secure_boot_assessment = assess_secure_boot(
                "q4os",
                secure_boot_observation,
                host_report=secure_boot_host_report,
                expected_binding=expected_binding,
            )
        except ValueError as exc:
            raise ProbeRefusal(f"Secure Boot observation rejected: {exc}") from exc
        if not secure_boot_assessment["compatible"]:
            raise ProbeRefusal(
                "Secure Boot incompatible: " + str(secure_boot_assessment["reasonCode"])
            )
    if (
        not _is_bool(plan.get("liveRootSquashfsPresent"))
        or plan["liveRootSquashfsPresent"] is not True
    ):
        raise ProbeRefusal("Missing live filesystem.squashfs root")
    if not _is_safe_kernel_name(plan.get("kernelEntry"), ("vmlinuz",)):
        raise ProbeRefusal("Invalid live kernel entry")
    if not _is_safe_kernel_name(plan.get("initrdEntry"), ("initrd", "initramfs")):
        raise ProbeRefusal("Invalid live initrd entry")
    iso_fd_bound = plan.get("isoFdBoundToQemu")
    if not _is_bool(iso_fd_bound):
        raise ProbeRefusal("isoFdBoundToQemu must be a boolean")

    result = {
        "backend": "q4os-native",
        "stage": "live-handoff",
        "mode": mode,
        "q4osVersion": q4os_version,
        "isoSha256": plan["isoSha256"],
        "isoFdBoundToQemu": iso_fd_bound,
        "handoffReadyForLabOnly": True,
        "installationAuthorized": False,
        "productionStorageWritesAuthorized": False,
    }
    if secure_boot_assessment is not None:
        result["secureBootAssessment"] = secure_boot_assessment
    return result


def _check_non_overlapping_extents(partitions: list[dict], sector_size: int) -> None:
    ranges: list[tuple[int, int, str]] = []
    for entry in partitions:
        start = entry.get("startByte")
        size = entry.get("sizeBytes")
        label = str(entry.get("mountPoint") or entry.get("role") or "unknown")
        if type(start) is not int or type(size) is not int or start <= 0 or size <= 0:
            raise ProbeRefusal(
                "Partition extent must start after sector 0 with positive integer bounds"
            )
        if start % sector_size != 0 or size % sector_size != 0:
            raise ProbeRefusal("Partition extent is not aligned to logical sector size")
        ranges.append((start, start + size, label))
    ranges.sort()
    for (prev_start, prev_end, _), (
        curr_start,
        _curr_end,
        _label,
    ) in itertools.pairwise(ranges):
        if curr_start < prev_end or prev_start == curr_start:
            raise ProbeRefusal("Overlapping partition extents detected")


def validate_calamares_target_plan(
    plan: dict,
    *,
    secure_boot_observation=None,
    secure_boot_binding=None,
    secure_boot_host_report=None,
) -> dict:
    """Validate Q4OS native Calamares target plan without authorizing execution."""
    if type(plan) is not dict:
        raise ProbeRefusal("target plan must be a dict")
    if (
        plan.get("sourceKind") != "native-live-calamares"
        or type(plan.get("sourceKind")) is not str
    ):
        raise ProbeRefusal("Non-native source rejected for Calamares target plan")
    tx_id = plan.get("transactionId")
    if type(tx_id) is not str or _TX_ID_RE.fullmatch(tx_id) is None:
        raise ProbeRefusal("Missing or invalid transactionId")
    disk_id = plan.get("diskIdentity")
    if (
        type(disk_id) is not str
        or disk_id != disk_id.strip()
        or _STABLE_DISK_ID_RE.fullmatch(disk_id) is None
    ):
        raise ProbeRefusal(
            "Disk selection must use an allowlisted stable identity "
            "(gpt-disk-guid:, mbr-disk-sig:, wwn:, or serial:)"
        )
    secure_boot_assessment = None
    if type(plan.get("secureBootEnabled")) is not bool:
        raise ProbeRefusal("Secure Boot must be explicitly measured as a boolean")
    firmware = plan.get("firmware")
    partition_style = plan.get("partitionStyle")
    if type(firmware) is not str or type(partition_style) is not str:
        raise ProbeRefusal("Unsupported firmware/partition mode for Q4OS target")
    mode = f"{firmware}/{partition_style}"
    if mode not in ALLOWED_MODES:
        raise ProbeRefusal("Unsupported firmware/partition mode for Q4OS target")
    from gaslux_secure_boot_compat import (
        SecureBootObservationError,
        assert_observation_matches_plan,
        assess_secure_boot,
    )

    expected_binding = {"transactionId": tx_id}
    if secure_boot_binding is not None:
        expected_binding.update(secure_boot_binding)
    if secure_boot_observation is not None:
        try:
            assert_observation_matches_plan(
                secure_boot_observation,
                firmware_mode=firmware,
                secure_boot_enabled=plan["secureBootEnabled"],
                host_report=secure_boot_host_report,
                expected_binding=expected_binding,
            )
        except SecureBootObservationError as exc:
            raise ProbeRefusal(str(exc)) from exc
    if plan["secureBootEnabled"]:
        if secure_boot_observation is None:
            raise ProbeRefusal(
                "Secure Boot enabled requires a verified Q4OS observation"
            )
        try:
            secure_boot_assessment = assess_secure_boot(
                "q4os",
                secure_boot_observation,
                host_report=secure_boot_host_report,
                expected_binding=expected_binding,
            )
        except ValueError as exc:
            raise ProbeRefusal(f"Secure Boot observation rejected: {exc}") from exc
        if not secure_boot_assessment["compatible"]:
            raise ProbeRefusal(
                "Secure Boot incompatible: " + str(secure_boot_assessment["reasonCode"])
            )
    _require_explicit_false(plan, "eraseDisk", "eraseDisk must be explicitly false")
    _require_explicit_false(
        plan,
        "interactivePartitioning",
        "interactivePartitioning must be explicitly false",
    )
    _require_explicit_false(
        plan, "formatWindowsEsp", "formatWindowsEsp must be explicitly false"
    )
    _require_explicit_false(
        plan, "grubInstallForce", "grubInstallForce must be explicitly false"
    )

    sector_size = plan.get("logicalSectorSize")
    if type(sector_size) is not int or sector_size not in ALLOWED_SECTOR_SIZES:
        raise ProbeRefusal("Unsupported logical sector size")

    partitions = plan.get("partitions")
    resolved_root_uuid = root_uuid(partitions)
    _check_non_overlapping_extents(partitions, sector_size)

    root_entries = [p for p in partitions if p.get("mountPoint") == "/"]
    if (
        type(root_entries[0].get("filesystem")) is not str
        or root_entries[0]["filesystem"] != "ext4"
    ):
        raise ProbeRefusal("Q4OS native target root must use ext4 filesystem")
    if (
        not _is_bool(root_entries[0].get("ownedByTransaction"))
        or root_entries[0]["ownedByTransaction"] is not True
    ):
        raise ProbeRefusal(
            "Q4OS target root partition must carry transaction ownership"
        )

    for entry in partitions:
        role = entry.get("role")
        if role in PROTECTED_WINDOWS_PARTITION_ROLES:
            _require_explicit_false(
                entry,
                "mutate",
                "Protected Windows/OEM/Recovery partition requires explicit mutate=false",
            )
        elif "mutate" in entry and not _is_bool(entry["mutate"]):
            raise ProbeRefusal("Partition mutate flag must be a boolean")

    if mode == "bios/mbr":
        free_slots = plan.get("mbrFreePrimarySlots")
        if type(free_slots) is not int or not 1 <= free_slots <= 4:
            raise ProbeRefusal(
                "BIOS/MBR plan requires 1..4 verified free primary slots"
            )
        if len(partitions) + free_slots > 4:
            raise ProbeRefusal(
                "BIOS/MBR partition count plus free primary slots exceeds 4"
            )
        _require_explicit_false(
            plan,
            "usesExtendedLogicalChain",
            "usesExtendedLogicalChain must be explicitly false",
        )
        if "installEfiFallback" in plan:
            _require_explicit_false(
                plan,
                "installEfiFallback",
                "EFI fallback flag is invalid for BIOS/MBR mode",
            )
        mbr_lba_limit = 2**32
        mbr_byte_limit = mbr_lba_limit * sector_size
        for entry in partitions:
            start_lba = entry["startByte"] // sector_size
            sector_count = entry["sizeBytes"] // sector_size
            end_byte = entry["startByte"] + entry["sizeBytes"]
            if (
                not (0 < start_lba < mbr_lba_limit)
                or not (0 < sector_count < mbr_lba_limit)
                or start_lba + sector_count > mbr_lba_limit
                or end_byte > mbr_byte_limit
            ):
                raise ProbeRefusal(
                    "Partition exceeds exact MBR 32-bit LBA byte addressing limit"
                )
    else:
        # UEFI/GPT explicit safety rules (#266 Q4OS_CALAMARES_EFI_REFUSAL.md).
        _require_explicit_false(
            plan,
            "installEfiFallback",
            "CALAMARES_EFI_FALLBACK_RISK: installEFIFallback must be explicitly false",
        )
        planned_esp_writes = plan.get("espWritePaths")
        if type(planned_esp_writes) is not list or not planned_esp_writes:
            raise ProbeRefusal(
                "UEFI/GPT plan must explicitly enumerate owned espWritePaths"
            )
        for esp_path in planned_esp_writes:
            norm = _normalize_rel_path(esp_path)
            if _is_protected_windows_path(esp_path):
                raise ProbeRefusal(
                    "Protected Windows ESP/BOOTX64.EFI/BCD write path refused"
                )
            if norm.startswith("efi/debian/") and (
                not _is_bool(plan.get("efiDebianOwnedByTransaction"))
                or plan["efiDebianOwnedByTransaction"] is not True
            ):
                raise ProbeRefusal(
                    "EFI/debian write refused without explicit transaction ownership"
                )
        if (
            plan.get("efibootmgrMutations") is True
            and plan.get("nvramBackupVerified") is not True
        ):
            raise ProbeRefusal("NVRAM mutation refused without verified backup")
        if "efibootmgrMutations" in plan and not _is_bool(plan["efibootmgrMutations"]):
            raise ProbeRefusal("efibootmgrMutations must be a boolean")

    hooks = plan.get("enabledHooks")
    if hooks is None:
        hooks = []
    if type(hooks) is not list or any(type(h) is not str for h in hooks):
        raise ProbeRefusal("enabledHooks must be a list of strings")
    unresolved_hooks = sorted(
        h
        for h in hooks
        if h in KNOWN_CALAMARES_HOOK_HAZARDS
        or Path(h).name in KNOWN_CALAMARES_HOOK_HAZARDS
    )

    result = {
        "backend": "q4os-native",
        "stage": "target-provisioning-plan",
        "transactionId": tx_id,
        "mode": mode,
        "rootUuid": resolved_root_uuid,
        "logicalSectorSize": sector_size,
        "unresolvedHookHazards": unresolved_hooks,
        "planShapeValid": True,
        "installationAuthorized": False,
        "productionStorageWritesAuthorized": False,
    }
    if secure_boot_assessment is not None:
        result["secureBootAssessment"] = secure_boot_assessment
    return result


def validate_q4os_efi_directory_identity(
    *,
    calamares_efi_directory: object,
    package_update_efi_directory: object,
    install_efi_fallback: object,
) -> dict:
    """Require one APT-owned EFI directory and forbid fallback replacement."""
    if type(install_efi_fallback) is not bool or install_efi_fallback:
        raise ProbeRefusal("Q4OS installEFIFallback must be explicitly false")
    for value in (calamares_efi_directory, package_update_efi_directory):
        if type(value) is not str:
            raise ProbeRefusal("EFI directory identity must be a string")
        normalized = value.replace("\\", "/").strip().lower().rstrip("/")
        for prefix in ("/boot/efi/", "boot/efi/", "/"):
            if normalized.startswith(prefix):
                normalized = normalized[len(prefix) :]
                break
        if normalized != "efi/q4os":
            raise ProbeRefusal(
                "Q4OS Calamares and APT bootloader updates must share EFI/q4os; "
                "mismatched directories leave the shim stale after CA revocation"
            )
    return {
        "backend": "q4os-native",
        "efiDirectory": "efi/q4os",
        "installEfiFallback": False,
        "efiDirectoryIdentityVerified": True,
        "installationAuthorized": False,
    }


def validate_update_persistence_evidence(evidence: dict) -> dict:
    """Verify post-update kernel/GRUB/Windows-boot durability evidence."""
    if type(evidence) is not dict:
        raise ProbeRefusal("update evidence must be a dict")
    firmware = evidence.get("firmware")
    partition_style = evidence.get("partitionStyle")
    if type(firmware) is not str or type(partition_style) is not str:
        raise ProbeRefusal("Unsupported firmware/partition mode for update evidence")
    mode = f"{firmware}/{partition_style}"
    if mode not in ALLOWED_MODES:
        raise ProbeRefusal("Unsupported firmware/partition mode for update evidence")
    pkg_mgr = evidence.get("packageManager")
    if type(pkg_mgr) is not str or pkg_mgr != "apt":
        raise ProbeRefusal("Q4OS update persistence requires APT/dpkg package manager")
    if (
        not _is_bool(evidence.get("updateGrubRan"))
        or evidence["updateGrubRan"] is not True
        or not _is_bool(evidence.get("updateInitramfsRan"))
        or evidence["updateInitramfsRan"] is not True
    ):
        raise ProbeRefusal("update-grub and update-initramfs execution required")
    if not _is_safe_kernel_name(evidence.get("postUpdateKernel"), ("vmlinuz",)):
        raise ProbeRefusal("Invalid post-update kernel entry")
    if not _is_safe_kernel_name(
        evidence.get("postUpdateInitrd"), ("initrd", "initramfs")
    ):
        raise ProbeRefusal("Invalid post-update initrd entry")
    root_before = evidence.get("rootUuidBefore")
    root_after = evidence.get("rootUuidAfter")
    if (
        type(root_before) is not str
        or type(root_after) is not str
        or root_before != root_after
        or _UUID_RE.fullmatch(root_before) is None
    ):
        raise ProbeRefusal("Root UUID missing or changed across update")

    hash_key_before = (
        "windowsBootManagerSha256Before"
        if mode == "uefi/gpt"
        else "mbrBootCodeSha256Before"
    )
    hash_key_after = (
        "windowsBootManagerSha256After"
        if mode == "uefi/gpt"
        else "mbrBootCodeSha256After"
    )
    if not _is_sha256(evidence.get(hash_key_before)) or evidence.get(
        hash_key_before
    ) != evidence.get(hash_key_after):
        raise ProbeRefusal(
            "Windows boot integrity hash missing or changed across update"
        )

    linux_ok = evidence.get("postUpdateLinuxRebootVerified") is True
    windows_ok = evidence.get("postUpdateWindowsRebootVerified") is True
    return {
        "backend": "q4os-native",
        "stage": "update-persistence",
        "mode": mode,
        "windowsBootHashUnchanged": True,
        "postUpdateRebootsVerified": linux_ok and windows_ok,
        "releaseEligible": False,
    }


def validate_uninstall_rollback_evidence(evidence: dict) -> dict:
    """Verify transaction-owned uninstall and Windows baseline restoration."""
    if type(evidence) is not dict:
        raise ProbeRefusal("rollback evidence must be a dict")
    tx_id = evidence.get("transactionId")
    if type(tx_id) is not str or _TX_ID_RE.fullmatch(tx_id) is None:
        raise ProbeRefusal("Missing or invalid transactionId")
    firmware = evidence.get("firmware")
    partition_style = evidence.get("partitionStyle")
    if type(firmware) is not str or type(partition_style) is not str:
        raise ProbeRefusal("Unsupported firmware/partition mode for rollback evidence")
    mode = f"{firmware}/{partition_style}"
    if mode not in ALLOWED_MODES:
        raise ProbeRefusal("Unsupported firmware/partition mode for rollback evidence")

    owned = evidence.get("ownedArtifacts")
    if (
        type(owned) is not list
        or not owned
        or any(type(item) is not str for item in owned)
    ):
        raise ProbeRefusal("ownedArtifacts must be a non-empty list of strings")
    for item in owned:
        if _is_protected_windows_path(item):
            raise ProbeRefusal(
                "Rollback/uninstall cannot claim ownership of protected Windows artifact"
            )

    _require_explicit_false(
        evidence,
        "unownedArtifactModified",
        "Unowned artifact modification detected or unverified",
    )

    for pair in (
        ("partitionGeometrySha256Before", "partitionGeometrySha256After"),
        ("bcdSha256Before", "bcdSha256After"),
        ("winreSha256Before", "winreSha256After"),
        (
            ("espWindowsSha256Before", "espWindowsSha256After")
            if mode == "uefi/gpt"
            else ("mbrSha256Before", "mbrSha256After")
        ),
    ):
        before, after = pair
        if not _is_sha256(evidence.get(before)) or evidence.get(before) != evidence.get(
            after
        ):
            raise ProbeRefusal(f"Baseline mismatch or missing hash: {before}")

    windows_booted = evidence.get("postRollbackWindowsBootVerified") is True
    return {
        "backend": "q4os-native",
        "stage": "uninstall-rollback",
        "transactionId": tx_id,
        "mode": mode,
        "windowsBaselineRestored": True,
        "postRollbackWindowsBootVerified": windows_booted,
        "windowsInPlaceRollbackProven": False,
        "releaseEligible": False,
    }
