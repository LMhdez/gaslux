"""Bazzite bootc atomic deployment contract adapter (UEFI/GPT only, read-only).

All functions validate structural contracts and safety boundaries without
executing bootc, mounting filesystems, reading block devices, or mutating
partitions, ESP files, BCD, WinRE, or UEFI NVRAM. Validating a contract never
authorizes installation, disk writes, or release eligibility.
"""

from __future__ import annotations

import re
import uuid

from gaslux_contract_utils import UUID_RE as _CANONICAL_GUID

# Upstream reference commit verified via GitHub API:
# ci: Attest build provenance of the release archives (2026-12-05).
UPSTREAM_SOURCE = (
    "bootc-dev/bootc",
    "fb3813dc138cf1273763760755fdf3cb61647785",
    "Cargo.toml",
    134,
)

CONTRACT_VERSION = 1
_SHA256_DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")
_TX_ID = re.compile(r"[A-Za-z0-9_.:-]{1,128}\Z")
_TOKEN = re.compile(r"[A-Za-z0-9_.:/@+-]{1,128}\Z")

_NO_AUTHORITY = {
    "installationAuthorized": False,
    "partitionWriteAuthorized": False,
    "windowsEspWriteAuthorized": False,
    "gptMetadataWriteAuthorized": False,
    "nvramWriteAuthorized": False,
    "secureBootEnrollmentAuthorized": False,
    "releaseEligible": False,
}

# Verified against upstream bootc.dev/bootc/bootc-composefs.7.html (2026-12-25).
COMPOSEFS_LIMITATIONS = (
    "bootc edit and bootc install reset are not yet implemented",
    "no bootc-boot-complete.service and no boot counting",
    "single ESP only (first ESP found on disk)",
    "GRUB/UKI rollback assumes exactly two deployments",
)

# Protected resource kinds that Bazzite uninstall/cleanup may never delete.
_PROTECTED_RESOURCE_PREFIXES = (
    "efi/microsoft",
    "efi/boot",
    "efi/fedora",
    "boot/bcd",
    "boot/efi",
    "windows",
    "winre",
    "recovery",
    "oem",
    "msr",
)

_PROTECTED_ROLE_KEYWORDS = (
    "windows",
    "winre",
    "recovery",
    "oem",
    "msr",
    "bcd",
    "microsoft",
    "bootmgfw",
)

_ALLOWED_ROLE_TARGET = re.compile(r"[a-z0-9][a-z0-9._-]{0,127}\Z")
_ALLOWED_PATH_SEGMENT = re.compile(r"[a-z0-9][a-z0-9._-]{0,127}\Z")

# Native install routes ported from PR #320 (bazzite_native_route_readback.py).
NATIVE_ROUTE_POLICIES: dict[str, dict[str, str]] = {
    "ISO45_CUSTOM_GPT_4_6": {
        "status": "INCOMPATIBLE_ROUTE",
        "reason": "live ISO manual partitioning targets the first ESP on the drive",
    },
    "ISO45_AUTOMATIC_WINDOWS": {
        "status": "BLOCKED_BY_SAFETY_CONTRACT",
        "reason": "automatic Windows dual-boot lacks an authenticated exact write-set",
    },
    "LEGACY_BLIVET": {
        "status": "BLOCKED_BY_SAFETY_CONTRACT",
        "reason": "legacy Anaconda/Blivet route lacks authenticated media and unattended write-set",
    },
    "BOOTC_TO_DISK": {
        "status": "INCOMPATIBLE_ROUTE",
        "reason": "bootc install to-disk wipes the entire target device",
    },
    "BOOTC_TO_EXISTING_ROOT": {
        "status": "INCOMPATIBLE_ROUTE",
        "reason": "bootc install to-existing-root replaces an existing root partition",
    },
    "BOOTC_TO_FILESYSTEM": {
        "status": "BLOCKED_BY_SAFETY_CONTRACT",
        "reason": "requires externally prepared mounts and unverified ESP/NVRAM write-set",
    },
}


def require_uefi_gpt(firmware: object, partition_table: object) -> None:
    """Enforce hard UEFI/GPT-only policy; reject BIOS, CSM, MBR, and mixed modes."""
    if type(firmware) is not str or type(partition_table) is not str:
        raise ValueError(
            "Bazzite requires UEFI/GPT; non-string firmware or table is rejected"
        )
    if firmware != "uefi" or partition_table != "gpt":
        raise ValueError(
            "Bazzite requires UEFI/GPT; "
            f"BIOS/CSM/MBR combination ({firmware!r}/{partition_table!r}) is rejected"
        )


def require_secure_boot_off(secure_boot_enabled: object) -> None:
    """Reject unmeasured or active Secure Boot; unattended MOK enrollment is unsupported."""
    if type(secure_boot_enabled) is not bool:
        raise ValueError("Secure Boot state must be measured as a boolean")
    if secure_boot_enabled:
        raise ValueError(
            "Unattended Secure Boot / MOK key enrollment is not supported; "
            "do not modify firmware keys automatically"
        )


def validate_pinned_digest(image_digest: object) -> str:
    """Require an immutable lowercase sha256:<64-hex> OCI or image digest."""
    if type(image_digest) is not str or _SHA256_DIGEST.fullmatch(image_digest) is None:
        raise ValueError("Bazzite bootc deployment requires a pinned sha256 digest")
    return image_digest


def _require_guid(value: object, label: str) -> str:
    if type(value) is not str or _CANONICAL_GUID.fullmatch(value) is None:
        raise ValueError(f"Invalid or noncanonical {label} GUID")
    parsed = uuid.UUID(value)
    if parsed.int == 0 or str(parsed) != value:
        raise ValueError(f"Null or noncanonical {label} GUID")
    return value


def _require_tx_id(value: object, label: str) -> str:
    if type(value) is not str or _TX_ID.fullmatch(value) is None:
        raise ValueError(f"Invalid {label}")
    return value


def _require_token(value: object, label: str) -> str:
    if type(value) is not str or _TOKEN.fullmatch(value) is None or ".." in value:
        raise ValueError(f"Invalid {label}")
    return value


def validate_bazzite_bootc_plan(
    firmware: str, partition_table: str, image_digest: str
) -> dict[str, str]:
    """Validate the minimum Bazzite bootc target layout and immutable image pin."""
    require_uefi_gpt(firmware, partition_table)
    validate_pinned_digest(image_digest)
    return {
        "backend": "bootc-atomic",
        "firmware": "uefi",
        "table": "gpt",
        "image_digest": image_digest,
    }


def validate_bazzite_esp_policy(
    *,
    firmware: object,
    partition_table: object,
    secure_boot_enabled: object,
    transaction_id: object,
    plan_transaction_id: object,
    approved_disk_guid: object,
    selected_disk_guid: object,
    windows_esp_partuuid: object,
    linux_esp_partuuid: object,
    selected_esp_partuuid: object,
    bootloader: object,
    replace_mode: object,
    preserve_windows_boot_manager: object,
    preserve_bcd: object,
    preserve_winre: object,
    secure_boot_observation: object = None,
    secure_boot_binding: object = None,
    secure_boot_host_report: object = None,
) -> dict[str, object]:
    """Validate ESP isolation and bootloader policy without granting write authority.

    Upstream Bazzite live-ISO manual partitioning docs (Dec 2026) note that the
    installer writes the bootloader to the *first* ESP on a shared drive, and
    bootc ``replace=alongside`` contains ESP cleanup paths. Consequently, this
    contract requires a distinct Linux ESP, ``replace_mode='none'``, GRUB, and
    explicit Windows Boot Manager / BCD / WinRE preservation assertions while
    always returning deny-only authority flags.
    """
    require_uefi_gpt(firmware, partition_table)
    secure_boot_assessment = None
    if type(secure_boot_enabled) is not bool:
        raise ValueError("Secure Boot state must be measured as a boolean")
    from gaslux_secure_boot_compat import (
        SecureBootObservationError,
        assert_observation_matches_plan,
        assess_secure_boot,
    )

    tx = _require_tx_id(transaction_id, "transactionId")
    if tx != _require_tx_id(plan_transaction_id, "planTransactionId"):
        raise ValueError("Transaction ID mismatch; foreign plan rejected")
    expected_binding = {"transactionId": tx}
    if secure_boot_binding is not None:
        if type(secure_boot_binding) is not dict:
            raise ValueError("secure_boot_binding must be a dict")
        expected_binding.update(secure_boot_binding)
    if secure_boot_observation is not None:
        try:
            assert_observation_matches_plan(
                secure_boot_observation,
                firmware_mode=firmware,
                secure_boot_enabled=secure_boot_enabled,
                host_report=secure_boot_host_report,
                expected_binding=expected_binding,
            )
        except SecureBootObservationError as exc:
            raise ValueError(str(exc)) from exc
    if secure_boot_enabled:
        if secure_boot_observation is None:
            raise ValueError(
                "Active Secure Boot requires a verified Bazzite observation"
            )
        try:
            secure_boot_assessment = assess_secure_boot(
                "bazzite",
                secure_boot_observation,
                host_report=secure_boot_host_report,
                expected_binding=expected_binding,
            )
        except SecureBootObservationError as exc:
            raise ValueError(str(exc)) from exc
        if not secure_boot_assessment["compatible"]:
            raise ValueError(
                "Secure Boot is not compatible with this configuration: "
                + str(secure_boot_assessment["reasonCode"])
            )
    else:
        require_secure_boot_off(secure_boot_enabled)

    approved_disk = _require_guid(approved_disk_guid, "approvedDiskGuid")
    selected_disk = _require_guid(selected_disk_guid, "selectedDiskGuid")
    if approved_disk != selected_disk:
        raise ValueError("Foreign destination disk GUID rejected")

    win_esp = _require_guid(windows_esp_partuuid, "windowsEspPartuuid")
    linux_esp = _require_guid(linux_esp_partuuid, "linuxEspPartuuid")
    selected_esp = _require_guid(selected_esp_partuuid, "selectedEspPartuuid")
    if win_esp == linux_esp or selected_esp == win_esp or selected_esp != linux_esp:
        raise ValueError("Windows ESP or foreign ESP selection is forbidden")

    if type(bootloader) is not str or bootloader != "grub":
        raise ValueError(
            f"Unsupported Bazzite bootloader {bootloader!r}; expected 'grub'"
        )
    if type(replace_mode) is not str or replace_mode != "none":
        raise ValueError(
            f"Destructive bootc replace mode {replace_mode!r} is refused; only 'none' is allowed"
        )

    for label, flag in (
        ("preserveWindowsBootManager", preserve_windows_boot_manager),
        ("preserveBcd", preserve_bcd),
        ("preserveWinre", preserve_winre),
    ):
        if flag is not True:
            raise ValueError(
                f"Mandatory Windows preservation flag {label} must be True"
            )

    result = {
        "contractVersion": CONTRACT_VERSION,
        "backend": "bootc-atomic",
        "decision": "DENY_NO_WRITER",
        "firmware": "uefi",
        "partitionTable": "gpt",
        "bootloader": "grub",
        "replaceMode": "none",
        "espIsolation": "dedicated-linux-esp",
        "sharedDriveFirstEspTrap": True,
        "bootupdRequiresSeparateUpdate": True,
        "windowsBootManagerPreservedClaim": True,
        "bcdPreservedClaim": True,
        "winrePreservedClaim": True,
        **_NO_AUTHORITY,
    }
    if secure_boot_assessment is not None:
        result["secureBootAssessment"] = secure_boot_assessment
    return result


def validate_bazzite_update_delta(
    *,
    firmware: object,
    partition_table: object,
    storage_backend: object,
    current_version: object,
    target_version: object,
    current_digest: object,
    target_digest: object,
    current_deployment_id: object,
    target_deployment_id: object,
    bootloader_updated_separately: object,
    post_update_reboot_verified: object,
) -> dict[str, object]:
    """Validate an atomic ostree/bootc update record with a real version/digest delta.

    Self-reported booleans never prove a real booted update; the returned record
    keeps ``updateVerified=False`` and all authorization flags ``False``.
    """
    require_uefi_gpt(firmware, partition_table)
    if type(storage_backend) is not str or storage_backend not in {
        "ostree",
        "composefs",
    }:
        raise ValueError(f"Unsupported bootc storage backend {storage_backend!r}")

    cur_ver = _require_token(current_version, "currentVersion")
    tgt_ver = _require_token(target_version, "targetVersion")
    cur_dig = validate_pinned_digest(current_digest)
    tgt_dig = validate_pinned_digest(target_digest)
    cur_dep = _require_token(current_deployment_id, "currentDeploymentId")
    tgt_dep = _require_token(target_deployment_id, "targetDeploymentId")

    if cur_dig == tgt_dig:
        raise ValueError("Atomic update requires a changed target OCI digest")
    if cur_ver == tgt_ver:
        raise ValueError("Atomic update requires a changed target version")
    if cur_dep == tgt_dep:
        raise ValueError("Atomic update requires a distinct target deployment ID")

    for label, flag in (
        ("bootloaderUpdatedSeparately", bootloader_updated_separately),
        ("postUpdateRebootVerified", post_update_reboot_verified),
    ):
        if type(flag) is not bool:
            raise ValueError(f"{label} must be a boolean")

    return {
        "contractVersion": CONTRACT_VERSION,
        "backend": "bootc-atomic",
        "storageBackend": storage_backend,
        "versionDelta": {"from": cur_ver, "to": tgt_ver},
        "digestDelta": {"from": cur_dig, "to": tgt_dig},
        "deploymentDelta": {"from": cur_dep, "to": tgt_dep},
        "digestChanged": True,
        "versionChanged": True,
        "deploymentChanged": True,
        "bootupdRequiresSeparateUpdate": True,
        "bootloaderUpdatedSeparatelyClaim": bootloader_updated_separately,
        "postUpdateRebootClaim": post_update_reboot_verified,
        "composefsLimitations": (
            list(COMPOSEFS_LIMITATIONS) if storage_backend == "composefs" else []
        ),
        "updateVerified": False,
        **_NO_AUTHORITY,
    }


def _is_protected_path(normalized: str) -> bool:
    return any(
        normalized == prefix or normalized.startswith(prefix + "/")
        for prefix in _PROTECTED_RESOURCE_PREFIXES
    )


def _normalize_and_validate_resource(item: object, tx_id: str, *, context: str) -> str:
    """Strictly normalize a resource ID and enforce protected/allowlist boundaries."""
    if type(item) is not str:
        raise ValueError(f"{context} entries must be exact strings")
    if (
        not item
        or item != item.strip()
        or any(ord(ch) < 32 or ord(ch) == 127 for ch in item)
    ):
        raise ValueError(
            f"Invalid whitespace or control characters in {context}: {item!r}"
        )

    unified = item.replace("\\", "/")
    if "//" in unified or unified.endswith("/"):
        raise ValueError(f"Invalid empty path segment in {context}: {item!r}")
    if unified.startswith("/"):
        unified = unified[1:]
    if not unified:
        raise ValueError(f"{context} entries must be non-empty")

    normalized = unified.casefold()
    tx_prefix = f"gaslux-{tx_id.casefold()}-"

    if ":" in normalized:
        if "/" in normalized or normalized.count(":") != 1:
            raise ValueError(f"Invalid role resource identifier in {context}: {item!r}")
        kind, target = normalized.split(":", 1)
        if not _ALLOWED_ROLE_TARGET.fullmatch(target) or ".." in target:
            raise ValueError(f"Invalid role target in {context}: {item!r}")
        if kind == "nvram" and target.startswith("boot"):
            raise ValueError(
                f"Protected or unowned raw NVRAM boot slot refused in {context}: {item!r}"
            )
        if any(keyword in target for keyword in _PROTECTED_ROLE_KEYWORDS):
            raise ValueError(
                f"Protected Windows resource refused in {context}: {item!r}"
            )
        if kind in {"partition", "part"}:
            if not target.startswith(("bazzite-", "linux-", tx_prefix)):
                raise ValueError(
                    f"Unowned partition role refused in {context}: {item!r}"
                )
            return f"{kind}:{target}"
        if kind == "nvram":
            if not target.startswith(tx_prefix):
                raise ValueError(f"Unowned NVRAM entry refused in {context}: {item!r}")
            return f"nvram:{target}"
        raise ValueError(f"Unsupported resource role kind in {context}: {item!r}")

    segments = normalized.split("/")
    for seg in segments:
        if not seg or seg in {".", ".."} or not _ALLOWED_PATH_SEGMENT.fullmatch(seg):
            raise ValueError(f"Invalid path segment in {context}: {item!r}")

    if _is_protected_path(normalized):
        raise ValueError(f"Protected Windows resource refused in {context}: {item!r}")

    allowed_esp_roots = ("efi/bazzite", f"efi/gaslux-{tx_id.casefold()}")
    if not any(
        normalized == root or normalized.startswith(root + "/")
        for root in allowed_esp_roots
    ):
        raise ValueError(
            f"Resource outside Bazzite-owned allowlist in {context}: {item!r}"
        )
    return normalized


def validate_bazzite_rollback_and_uninstall(
    *,
    firmware: object,
    partition_table: object,
    transaction_id: object,
    active_deployment_id: object,
    rollback_deployment_id: object,
    rollback_digest: object,
    owned_resources: object,
    requested_deletions: object,
    windows_boot_manager_sha256_before: object,
    windows_boot_manager_sha256_after: object,
    bcd_sha256_before: object,
    bcd_sha256_after: object,
    winre_guid_before: object,
    winre_guid_after: object,
    protected_geometry_unchanged: object,
) -> dict[str, object]:
    """Validate atomic rollback identity and ownership-bounded uninstall cleanup.

    Only resources explicitly owned by the Gaslux transaction and matching the
    Bazzite-owned allowlist may appear in ``requested_deletions``. Any attempt
    to remove Windows Boot Manager, BCD, WinRE, OEM/Recovery, fallback/shared
    EFI paths, raw ``nvram:boot*`` slots, or unowned resources fails closed.
    """
    require_uefi_gpt(firmware, partition_table)
    tx = _require_tx_id(transaction_id, "transactionId")
    active_dep = _require_token(active_deployment_id, "activeDeploymentId")
    rollback_dep = _require_token(rollback_deployment_id, "rollbackDeploymentId")
    if active_dep == rollback_dep:
        raise ValueError("Atomic rollback target must differ from active deployment")
    pinned_rollback_digest = validate_pinned_digest(rollback_digest)

    allowed_collections = (list, tuple, set, frozenset)
    if type(owned_resources) not in allowed_collections or not owned_resources:
        raise ValueError(
            "ownedResources must be a non-empty collection of owned identifiers"
        )
    if type(requested_deletions) not in allowed_collections:
        raise ValueError(
            "requestedDeletions must be a collection of resource identifiers"
        )

    owned_set: set[str] = set()
    for item in owned_resources:
        normalized = _normalize_and_validate_resource(
            item, tx, context="ownedResources"
        )
        owned_set.add(normalized)

    for item in requested_deletions:
        normalized = _normalize_and_validate_resource(
            item, tx, context="requestedDeletions"
        )
        if normalized not in owned_set:
            raise ValueError(f"Refusing deletion of unowned resource: {item!r}")

    win_bm_before = validate_pinned_digest(
        f"sha256:{windows_boot_manager_sha256_before}"
    )
    win_bm_after = validate_pinned_digest(f"sha256:{windows_boot_manager_sha256_after}")
    if win_bm_before != win_bm_after:
        raise ValueError(
            "Windows Boot Manager digest changed; rollback integrity failed"
        )

    bcd_before = validate_pinned_digest(f"sha256:{bcd_sha256_before}")
    bcd_after = validate_pinned_digest(f"sha256:{bcd_sha256_after}")
    if bcd_before != bcd_after:
        raise ValueError("Windows BCD digest changed; rollback integrity failed")

    winre_b = _require_guid(winre_guid_before, "winreGuidBefore")
    winre_a = _require_guid(winre_guid_after, "winreGuidAfter")
    if winre_b != winre_a:
        raise ValueError("WinRE partition GUID changed; rollback integrity failed")

    if protected_geometry_unchanged is not True:
        raise ValueError("Protected GPT partition geometry must remain unchanged")

    return {
        "contractVersion": CONTRACT_VERSION,
        "backend": "bootc-atomic",
        "transactionId": tx,
        "activeDeploymentId": active_dep,
        "rollbackDeploymentId": rollback_dep,
        "rollbackDigest": pinned_rollback_digest,
        "deletionCount": len(requested_deletions),
        "ownershipBounded": True,
        "windowsIntegrityPreservedClaim": True,
        "rollbackVerified": False,
        "uninstallAuthorized": False,
        **_NO_AUTHORITY,
    }


def assess_bazzite_route_policy(route: object) -> dict[str, object]:
    """Return the fail-closed classification for one known Bazzite install route."""
    if type(route) is not str or route not in NATIVE_ROUTE_POLICIES:
        raise ValueError(f"Unknown Bazzite install route: {route!r}")
    policy = NATIVE_ROUTE_POLICIES[route]
    return {
        "route": route,
        "status": policy["status"],
        "reason": policy["reason"],
        "nativeWriteSetObserved": False,
        "windowsPreservationProven": False,
        "bazziteRuntimeCompatibilityProven": False,
        **_NO_AUTHORITY,
    }
