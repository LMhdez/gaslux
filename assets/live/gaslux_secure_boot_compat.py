"""Per-distribution Secure Boot compatibility contracts (read-only, fail-closed).

This module reuses the existing ``libertix-secure-boot-chain.py`` verifier and
GASLUX capability/provisioning contracts. It never signs files, enrolls keys,
changes firmware trust, executes installers or authorizes writes. Evaluations
are pure functions over a caller-supplied observation of real firmware state.

Trust mechanisms stay separate: Microsoft UEFI CA trust, vendor shim trust,
MOK enrollment and custom firmware keys are distinct and are never encoded as
each other. Missing, unknown or contradictory observations fail closed.
"""

from __future__ import annotations

import copy
import hashlib
import json
import re

STATE_UNSUPPORTED_BY_FIRMWARE = "unsupported-by-firmware"
STATE_DISABLED = "disabled"
STATE_ENABLED_TRUSTED = "enabled-trusted"
STATE_ENROLLMENT_REQUIRED = "enrollment-required"
STATE_INCOMPATIBLE_OR_REVOKED = "incompatible-or-revoked"
STATE_UNKNOWN = "unknown"

SECURE_BOOT_STATES = frozenset(
    {
        STATE_UNSUPPORTED_BY_FIRMWARE,
        STATE_DISABLED,
        STATE_ENABLED_TRUSTED,
        STATE_ENROLLMENT_REQUIRED,
        STATE_INCOMPATIBLE_OR_REVOKED,
        STATE_UNKNOWN,
    }
)

MECHANISM_MICROSOFT_SHIM = "microsoft-signed-shim"
MECHANISM_NOBARA_MOK = "nobara-ms-shim-mok"
MECHANISM_DEBIAN_SHIM = "debian-signed-shim"
MECHANISM_UBLUE_MOK = "ublue-mok-enrollment"
MECHANISM_SBCTL_CUSTOM_KEYS = "sbctl-custom-keys"
MECHANISM_DISABLED_REQUIRED = "disabled-required"

# Verified 2026-12-29 against the official Nobara Secure Boot wiki.
# SHA-256 fingerprints of the two Nobara CA certificates (DER bytes).
NOBARA_EAC_CA_SHA256 = (
    "97d9ba02b5500536058ec8f34d4b607cabaf81fd5d8f21327e35e29d15863bc2"
)
NOBARA_SECURE_BOOT_CA_SHA256 = (
    "a36d9c676fed15d645a3d2845fce8b73ab54cc2bdf33bda43705f74068416a2e"
)
NOBARA_MINIMUM_PACKAGES = {
    "kernel-core": "7.3.1-202.nobara (mainline) or 6.18.60-200.lts.nobara (LTS)",
    "kernel-eac-core": "7.3.1-202.eac.nobara (mainline) or 6.18.60-200.lts.eac.nobara (LTS)",
    "grub2-efi-x64": "2.12-65",
    "nobara-eac": "1.2-1",
    "shim-x64": "Fedora Microsoft-signed shim",
}

# Verified 2026-12-29 from https://github.com/ublue-os/bazzite/raw/main/secure_boot.der
# Subject: O = Universal Blue, OU = kernel signing, CN = ublue kernel,
# emailAddress = security@universal-blue.org
BAZZITE_SECURE_BOOT_KEY_URL = (
    "https://github.com/ublue-os/bazzite/raw/main/secure_boot.der"
)
BAZZITE_SECURE_BOOT_KEY_SHA256 = (
    "4e5c68474cb133fd8984d9599762cece9100c3e6cd8a9709aeaabd85dd9e70d1"
)
BAZZITE_SECURE_BOOT_KEY_SUBJECT = (
    "O = Universal Blue, OU = kernel signing, CN = ublue kernel, "
    "emailAddress = security@universal-blue.org"
)

WINDOWS_PROTECTION = (
    "preserve Microsoft and OEM trust (PK, KEK, db, dbx)",
    "preserve unrelated MOK entries",
    "preserve Windows Boot Manager, BCD and WinRE",
    "keep BitLocker recovery key readiness; never suspend BitLocker silently",
    "never clear the TPM",
)

_WINDOWS_WARNINGS = (
    "Have the BitLocker recovery key or LUKS passphrase ready before changing "
    "Secure Boot, MOK or firmware keys.",
    "Do not silently suspend BitLocker, clear the TPM or reset firmware keys.",
)

_PROCEDURES = {
    "nobara": {
        "command": "sudo nobara-eac-enroll",
        "verification": (
            "rpm -q kernel-core kernel-eac-core grub2-efi-x64 shim-x64 nobara-eac nobara-updater",
            "nobara-eac-enroll --list",
        ),
        "steps": (
            "Install or update the required signed Nobara packages first.",
            "Run sudo nobara-eac-enroll and choose a one-time password.",
            "Reboot, open MokManager and confirm both the Nobara EAC CA and the "
            "Nobara Secure Boot CA (and any local DKMS/akmods keys you use).",
            "In firmware setup, first verify the existing trusted keys and back them "
            "up. Preserve Microsoft, OEM and custom keys; enable the Microsoft 3rd "
            "Party UEFI CA only if it is missing and enable Secure Boot (Windows UEFI "
            "Mode). Never reset all firmware keys without explicit user authorization.",
            "Verify that the firmware boot entry ends in \\EFI\\fedora\\shimx64.efi "
            "and that nobara-eac-enroll --list reports both Nobara CAs enrolled.",
        ),
        "manual": (
            "Firmware setup interaction is required to enable Secure Boot and the "
            "Microsoft 3rd Party UEFI CA. Keys are confirmed manually in MokManager."
        ),
    },
    "q4os": {
        "command": "sudo apt install shim-signed grub-efi-amd64-signed linux-image-amd64",
        "steps": (
            "Use only the Debian-signed shim, GRUB and kernel packages from Q4OS/Debian.",
            "Keep one owned EFI directory (EFI/q4os) for both Calamares and APT "
            "bootloader refreshes; do not replace EFI/BOOT/BOOTX64.EFI.",
            "Firmware must trust the Microsoft UEFI CA that signs the dual-signed "
            "Debian shim (2011 or 2023). No MOK enrollment is required.",
            "Regenerate GRUB with update-grub and initramfs with update-initramfs -u, "
            "then reboot with Secure Boot enabled and re-verify the signed chain.",
        ),
        "manual": (
            "Firmware setup may be required to enable the Microsoft 3rd Party UEFI CA. "
            "First capture and verify the existing trust configuration and recovery "
            "path; preserve Microsoft, OEM and custom keys and never reset keys "
            "automatically."
        ),
    },
    "bazzite": {
        "command": "ujust enroll-secure-boot-key",
        "password": "universalblue",
        "steps": (
            "If Secure Boot is already on, disable it in firmware before enrollment "
            "(official Method B).",
            "Run ujust enroll-secure-boot-key and confirm the enrollment explicitly; "
            "enter the password universalblue if prompted.",
            "Reboot, open MokManager, choose Enroll MOK, enter universalblue and "
            "complete enrollment.",
            "Re-enable Secure Boot in firmware and verify the next boot.",
            "MOK enrollment persists in firmware across bootc/OSTree deployments, "
            "updates and rollbacks; Btrfs and UEFI/GPT requirements still apply.",
        ),
        "manual": (
            "The user must confirm the enrollment command and complete the MokManager "
            "screen at boot. No unattended automatic MOK import is performed."
        ),
    },
    "cachyos": {
        "command": (
            "sudo sbctl status",
            "sudo sbctl create-keys",
            "sudo sbctl enroll-keys --microsoft --firmware-builtin",
            "sudo sbctl sign-all",
        ),
        "testedBoards": (
            "ASUS/Gigabyte: use --microsoft without --firmware-builtin to avoid "
            "duplicate key entries and Secure Boot Violation.",
        ),
        "steps": (
            "Check actual firmware state with sudo sbctl status. Never reset firmware "
            "trust automatically and never delete Microsoft or OEM keys without "
            "explicit authorization.",
            "Obtain explicit user authorization before entering firmware Setup Mode "
            "(or Custom mode key deletion where the board has no Setup Mode).",
            "Create machine-local keys with sudo sbctl create-keys. Private keys stay "
            "local, protected and machine-specific; never export or share them.",
            "Enroll custom keys while preserving Microsoft and OEM keys with "
            "sudo sbctl enroll-keys --microsoft --firmware-builtin (ASUS/Gigabyte: "
            "--microsoft only).",
            "Install and verify pacman signing hooks so GRUB and every kernel update "
            "are signed automatically; re-check after updates and reboots.",
            "EAC is a separate mechanism: it also needs the CachyOS EAC CA and the "
            "CachyOS-signed systemd-boot/kernel; never sign EAC files with the local "
            "key and never infer EAC support from standard Secure Boot.",
        ),
        "manual": (
            "Firmware Setup Mode or manual key enrollment is unavoidable on many "
            "boards. This workflow is guided and explicitly authorized only; "
            "unattended firmware trust changes are not supported."
        ),
    },
    "popos": {
        "command": "systemctl reboot --firmware-setup",
        "steps": (
            "Disable Secure Boot in firmware before installing Pop!_OS.",
            "Reverify firmware state after the change before any disk mutation.",
        ),
        "manual": (
            "System76 documentation requires Secure Boot disabled for installation. "
            "GASLUX does not disable Secure Boot automatically."
        ),
    },
}

_MICROSOFT_SHIM_MSG = (
    "Firmware db does not trust a Microsoft UEFI CA required by the vendor shim. "
    "First capture and verify the existing trust configuration, backup and recovery "
    "requirements. Preserve Microsoft, OEM and custom keys; in firmware setup add or "
    "enable the Microsoft 3rd Party UEFI CA manually. Never reset all firmware keys "
    "or change firmware keys automatically."
)

_MICROSOFT_AUTHORITY_RE = re.compile(r"^(2011|2023)$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_UUID_RE = re.compile(r"^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$")
_TX_RE = re.compile(r"^[0-9a-f]{32}$")
_RUN_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_PHASE_RE = re.compile(r"^[a-z][a-z0-9_]{2,31}$")
_EFI_DIR_RE = re.compile(r"^efi/[a-z0-9][a-z0-9._-]{0,63}$")
_COLLECTOR_ID = "gaslux-secure-boot-observer-v1"
_BINDING_KEYS = frozenset(
    {"candidateSha256", "mediaSha256", "firmwareConfigurationSha256", "transactionId"}
)
_RUNTIME_RECEIPT_SCHEMA = "gaslux-vm-transaction-binding-v1"
_RUNTIME_RECEIPT_KEYS = frozenset(
    {
        "schema",
        "run_id",
        "baseline_phase",
        "compared_phase",
        "recovery_run_id",
        "transaction_sha256",
        "plan_sha256",
        "ledger_sha256",
        "baseline_sha256",
        "binding_sha256",
        "guest_authenticated",
    }
)
_RUNTIME_RECEIPT_DIGEST_FIELDS = (
    "run_id",
    "baseline_phase",
    "compared_phase",
    "recovery_run_id",
    "transaction_sha256",
    "plan_sha256",
    "ledger_sha256",
    "baseline_sha256",
)

_OBSERVATION_KEYS = frozenset(
    {
        "firmwareMode",
        "secureBootEnabled",
        "setupMode",
        "microsoftAuthorities",
        "mokEnrolledSha256",
        "dbRevoked",
        "artifactsVerified",
        "trustPreserved",
        "details",
        "evidence",
    }
)

_HOST_REPORT_SCHEMA = "gaslux-vm-lifecycle-receipt-v1"
_HOST_OBSERVATION_BINDING_SCHEMA = "gaslux-secure-boot-host-binding-v1"
_HOST_OBSERVATION_BINDING_KEYS = frozenset(
    {
        "schema",
        "observationSha256",
        "candidateSha256",
        "mediaSha256",
        "firmwareConfigurationSha256",
        "transactionId",
        "firmwareMode",
        "secureBootCapable",
    }
)


class SecureBootObservationError(ValueError):
    """The firmware/config observation is malformed or ambiguous."""


def _optional_bool(observation: dict, key: str) -> None:
    if observation[key] is not None and type(observation[key]) is not bool:
        raise SecureBootObservationError(f"{key} must be a boolean or null")


def _canonical_sha256(value: object) -> str:
    encoded = json.dumps(
        value, ensure_ascii=True, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _validate_binding(binding: object) -> dict:
    if type(binding) is not dict or set(binding) != _BINDING_KEYS:
        raise SecureBootObservationError(
            "evidence binding must have exact binding keys"
        )
    for key in ("candidateSha256", "mediaSha256", "firmwareConfigurationSha256"):
        if type(binding[key]) is not str or not _SHA256_RE.fullmatch(binding[key]):
            raise SecureBootObservationError(f"evidence binding {key} is invalid")
    if type(binding["transactionId"]) is not str or not _TX_RE.fullmatch(
        binding["transactionId"]
    ):
        raise SecureBootObservationError("evidence binding transactionId is invalid")
    return binding


def runtime_receipt_digest(receipt: dict) -> str:
    """Recompute the existing guest_seed transaction-binding digest."""
    canonical = "\n".join(
        str(receipt[field]) for field in _RUNTIME_RECEIPT_DIGEST_FIELDS
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def validate_runtime_receipt(receipt: object) -> dict:
    """Validate the receipt shape produced by the existing VM runtime binding.

    This receipt comes from ``gaslux_vm_guest_seed.TransactionBinding.receipt()``
    after the existing host lifecycle runtime verified two independent guest
    storage snapshots. It is separate from the observer's own measurements and
    from its self-computed checksums. The receipt honestly keeps
    ``guest_authenticated=false``; trust comes from the host runtime that
    produced it, not from a hash inside the observation.
    """
    if type(receipt) is not dict or set(receipt) != _RUNTIME_RECEIPT_KEYS:
        raise SecureBootObservationError("runtime receipt is missing or has wrong keys")
    if receipt["schema"] != _RUNTIME_RECEIPT_SCHEMA:
        raise SecureBootObservationError("runtime receipt schema is invalid")
    if receipt["guest_authenticated"] is not False:
        raise SecureBootObservationError(
            "runtime receipt cannot claim guest authentication"
        )
    if type(receipt["run_id"]) is not str or not _RUN_ID_RE.fullmatch(
        receipt["run_id"]
    ):
        raise SecureBootObservationError("runtime receipt run_id is invalid")
    for field in ("baseline_phase", "compared_phase"):
        if type(receipt[field]) is not str or not _PHASE_RE.fullmatch(receipt[field]):
            raise SecureBootObservationError(f"runtime receipt {field} is invalid")
    if (
        receipt["baseline_phase"] != "baseline"
        or receipt["compared_phase"] == "baseline"
    ):
        raise SecureBootObservationError("runtime receipt phases are invalid")
    if type(receipt["recovery_run_id"]) is not str or not _TX_RE.fullmatch(
        receipt["recovery_run_id"]
    ):
        raise SecureBootObservationError("runtime receipt recovery_run_id is invalid")
    for field in (
        "transaction_sha256",
        "plan_sha256",
        "ledger_sha256",
        "baseline_sha256",
        "binding_sha256",
    ):
        if type(receipt[field]) is not str or not _SHA256_RE.fullmatch(receipt[field]):
            raise SecureBootObservationError(f"runtime receipt {field} is invalid")
    if receipt["binding_sha256"] != runtime_receipt_digest(receipt):
        raise SecureBootObservationError("runtime receipt binding digest mismatch")
    return receipt


def host_runtime_receipt(host_report: object) -> dict:
    """Extract the runtime receipt from the trusted host lifecycle report.

    The receipt is not read from an untrusted guest observation. The host
    report must carry the existing verified host transaction binding produced
    by the lifecycle runner. A missing or unverified host binding fails closed.
    """
    if type(host_report) is not dict:
        raise SecureBootObservationError("trusted host report is required")
    if host_report.get("schema") != _HOST_REPORT_SCHEMA:
        raise SecureBootObservationError("trusted host report schema is invalid")
    chain = host_report.get("owned_image_chain")
    if type(chain) is not dict:
        raise SecureBootObservationError(
            "trusted host report lacks the owned image chain"
        )
    if chain.get("transaction_binding_verified") is not True:
        raise SecureBootObservationError(
            "trusted host transaction binding is not verified"
        )
    binding_report = chain.get("transaction_binding_report")
    if type(binding_report) is not dict or binding_report.get("verified") is not True:
        raise SecureBootObservationError(
            "trusted host transaction binding report is not verified"
        )
    for key in ("plan_id", "run_id"):
        if type(binding_report.get(key)) is not str:
            raise SecureBootObservationError(f"trusted host binding report lacks {key}")
    if binding_report.get("state_matches") is not True:
        raise SecureBootObservationError(
            "trusted host binding report does not match state"
        )
    if binding_report.get("acknowledgement_matches") is not True:
        raise SecureBootObservationError(
            "trusted host binding report does not match acknowledgement"
        )
    if binding_report.get("checkpoint_verified") is not True:
        raise SecureBootObservationError(
            "trusted host binding report lacks a verified checkpoint"
        )
    if binding_report.get("checkpoint_id") != binding_report.get(
        "captured_checkpoint_id"
    ):
        raise SecureBootObservationError("trusted host binding checkpoint ids differ")
    receipt = validate_runtime_receipt(chain.get("transaction_binding"))
    if (
        receipt["run_id"] != host_report.get("run_id")
        or receipt["run_id"] != binding_report["run_id"]
    ):
        raise SecureBootObservationError(
            "trusted host runtime receipt run does not match report"
        )
    if receipt["recovery_run_id"] != binding_report["plan_id"]:
        raise SecureBootObservationError(
            "trusted host runtime receipt transaction does not match plan"
        )
    return receipt


def host_observation_binding(host_report: dict, receipt: dict) -> dict:
    """Extract the host-captured observation binding from the trusted report.

    The lifecycle runner computes ``observationSha256`` itself over the
    observation file its caller supplied and binds it to the candidate, media,
    firmware configuration and transaction it independently launched. Where
    those bytes came from is a trusted input of the host report. The binding is
    mandatory; a transaction ID alone does not identify an observation.
    """
    binding = host_report.get("secure_boot_observation_binding")
    if type(binding) is not dict or set(binding) != _HOST_OBSERVATION_BINDING_KEYS:
        raise SecureBootObservationError(
            "trusted host report lacks an exact Secure Boot observation binding"
        )
    if binding["schema"] != _HOST_OBSERVATION_BINDING_SCHEMA:
        raise SecureBootObservationError("trusted host observation binding schema is invalid")
    for key in (
        "observationSha256",
        "candidateSha256",
        "mediaSha256",
        "firmwareConfigurationSha256",
    ):
        if type(binding[key]) is not str or not _SHA256_RE.fullmatch(binding[key]):
            raise SecureBootObservationError(f"trusted host observation binding {key} is invalid")
    if type(binding["transactionId"]) is not str or not _TX_RE.fullmatch(
        binding["transactionId"]
    ):
        raise SecureBootObservationError(
            "trusted host observation binding transactionId is invalid"
        )
    if binding["firmwareMode"] not in {"uefi", "bios"}:
        raise SecureBootObservationError(
            "trusted host observation binding firmwareMode is invalid"
        )
    if type(binding["secureBootCapable"]) is not bool or (
        binding["firmwareMode"] == "bios" and binding["secureBootCapable"]
    ):
        raise SecureBootObservationError(
            "trusted host observation binding secureBootCapable is invalid"
        )
    if binding["transactionId"] != receipt["recovery_run_id"]:
        raise SecureBootObservationError(
            "trusted host observation binding transaction contradicts runtime receipt"
        )
    return binding


def verify_observation_evidence(
    observation: object, *, host_report: object, expected_binding: object = None
) -> dict:
    """Validate measured values against the independent host runtime receipt.

    The observer does not authenticate itself. A hash inside the observation is
    only consistency, not proof. Acceptance requires a separate host lifecycle
    report whose already-verified transaction binding supplies the runtime
    receipt; that receipt must name the same transaction as the observation.
    The same report must also carry the host-captured observation binding: the
    exact observation digest plus candidate/media/firmware/transaction tuple.
    The observation payload cannot supply or replace the receipt.
    """
    if type(observation) is not dict or set(observation) != _OBSERVATION_KEYS:
        raise SecureBootObservationError(
            "observation must have the exact contract keys"
        )
    evidence = observation["evidence"]
    if type(evidence) is not dict:
        raise SecureBootObservationError("observation lacks measured evidence")
    if evidence.get("schema") != 1 or evidence.get("collector") != _COLLECTOR_ID:
        raise SecureBootObservationError(
            "observation was not produced by the read-only collector"
        )
    if evidence.get("collectionTrust") != "guest-observation-not-authenticated":
        raise SecureBootObservationError("observation trust label is missing")
    binding = _validate_binding(evidence.get("binding"))
    runtime_receipt = host_runtime_receipt(host_report)
    if runtime_receipt["recovery_run_id"] != binding["transactionId"]:
        raise SecureBootObservationError(
            "observation transaction contradicts independent runtime receipt"
        )
    host_binding = host_observation_binding(host_report, runtime_receipt)
    if _canonical_sha256(observation) != host_binding["observationSha256"]:
        raise SecureBootObservationError(
            "observation digest contradicts the host-captured observation"
        )
    for key in _BINDING_KEYS:
        if binding[key] != host_binding[key]:
            raise SecureBootObservationError(
                f"observation binding {key} contradicts the host-captured binding"
            )
    if (
        observation["firmwareMode"] != "unknown"
        and observation["firmwareMode"] != host_binding["firmwareMode"]
    ):
        raise SecureBootObservationError(
            "observation firmware mode contradicts host-launched firmware"
        )
    if observation["secureBootEnabled"] is True and not host_binding["secureBootCapable"]:
        raise SecureBootObservationError(
            "observation reports Secure Boot on firmware the host launched without it"
        )
    if expected_binding is not None:
        if type(expected_binding) is not dict:
            raise SecureBootObservationError("expected binding must be a dict")
        for key, value in expected_binding.items():
            if key not in _BINDING_KEYS:
                raise SecureBootObservationError(f"unknown expected binding key {key}")
            if binding[key] != value:
                raise SecureBootObservationError(
                    f"observation binding mismatch for {key}"
                )
    measured = evidence.get("measured")
    if type(measured) is not dict:
        raise SecureBootObservationError("observation evidence lacks measured values")
    for key in (
        "firmwareMode",
        "secureBootEnabled",
        "setupMode",
        "microsoftAuthorities",
        "mokEnrolledSha256",
        "dbRevoked",
        "artifactsVerified",
        "trustPreserved",
    ):
        if key not in measured or observation[key] != measured[key]:
            raise SecureBootObservationError(
                f"observation field {key} contradicts measured evidence"
            )
    if type(observation["details"]) is not dict:
        raise SecureBootObservationError("details must be a dictionary")
    details_digest = _canonical_sha256(observation["details"])
    if (
        measured.get("detailsSha256") != details_digest
        or evidence.get("detailsSha256") != details_digest
    ):
        raise SecureBootObservationError(
            "observation details contradict measured evidence"
        )
    chain = evidence.get("chain")
    if type(chain) is not dict or chain.get("verifierSha256") is None:
        raise SecureBootObservationError(
            "observation evidence lacks chain verification"
        )
    if observation["artifactsVerified"] is True:
        if chain.get("verified") is not True or chain.get("status") != "verified":
            raise SecureBootObservationError(
                "artifact verification is not backed by chain proof"
            )
        if type(chain.get("resultSha256")) is not str or not _SHA256_RE.fullmatch(
            chain["resultSha256"]
        ):
            raise SecureBootObservationError("chain proof digest is missing")
        for role in ("shim", "grub", "mokManager"):
            digest = (chain.get("images") or {}).get(role)
            if type(digest) is not str or not _SHA256_RE.fullmatch(digest):
                raise SecureBootObservationError(
                    f"chain proof lacks {role} artifact digest"
                )
    trust = evidence.get("trust")
    if type(trust) is not dict:
        raise SecureBootObservationError("observation evidence lacks trust baseline")
    if observation["trustPreserved"] is True:
        if trust.get("baselineCaptured") is not True:
            raise SecureBootObservationError(
                "trust preservation lacks captured baseline"
            )
        comparison = trust.get("comparison")
        if type(comparison) is not dict or comparison.get("preserved") is not True:
            raise SecureBootObservationError(
                "trust preservation contradicts baseline comparison"
            )
    return evidence


def _validate_observation(
    observation: object, *, host_report: object, expected_binding: object = None
) -> dict:
    verify_observation_evidence(
        observation, host_report=host_report, expected_binding=expected_binding
    )
    assert isinstance(observation, dict)
    mode = observation["firmwareMode"]
    if mode not in {"uefi", "bios", "unknown"}:
        raise SecureBootObservationError("firmwareMode is unknown")
    for key in (
        "secureBootEnabled",
        "setupMode",
        "dbRevoked",
        "artifactsVerified",
        "trustPreserved",
    ):
        _optional_bool(observation, key)
    authorities = observation["microsoftAuthorities"]
    if authorities is not None:
        if type(authorities) is not list:
            raise SecureBootObservationError(
                "microsoftAuthorities must be a list or null"
            )
        if any(
            type(item) is not str or not _MICROSOFT_AUTHORITY_RE.fullmatch(item)
            for item in authorities
        ):
            raise SecureBootObservationError(
                "microsoftAuthorities contains an invalid value"
            )
        if len(authorities) != len(set(authorities)):
            raise SecureBootObservationError("microsoftAuthorities contains duplicates")
    mok = observation["mokEnrolledSha256"]
    if mok is not None:
        if type(mok) is not list or any(
            type(item) is not str or not _SHA256_RE.fullmatch(item) for item in mok
        ):
            raise SecureBootObservationError(
                "mokEnrolledSha256 must contain SHA-256 hex digests"
            )
        if len(mok) != len(set(mok)):
            raise SecureBootObservationError("mokEnrolledSha256 contains duplicates")
    if type(observation["details"]) is not dict:
        raise SecureBootObservationError("details must be a dictionary")
    return observation


def assert_observation_matches_plan(
    observation: object,
    *,
    firmware_mode: str,
    secure_boot_enabled: bool,
    host_report: object,
    expected_binding: object = None,
) -> dict:
    """Reject contradictions between plan/backend arguments and measured state."""
    if firmware_mode not in {"uefi", "bios"}:
        raise SecureBootObservationError("plan firmware mode must be uefi or bios")
    if type(secure_boot_enabled) is not bool:
        raise SecureBootObservationError("plan Secure Boot state must be boolean")
    obs = _validate_observation(
        observation, host_report=host_report, expected_binding=expected_binding
    )
    if firmware_mode == "bios":
        if obs["firmwareMode"] != "bios" or obs["secureBootEnabled"] is True:
            raise SecureBootObservationError(
                "BIOS plan contradicts measured firmware/Secure Boot state"
            )
        if secure_boot_enabled:
            raise SecureBootObservationError(
                "BIOS plan cannot declare active Secure Boot"
            )
        return obs
    if obs["firmwareMode"] != "uefi":
        raise SecureBootObservationError(
            "UEFI plan contradicts measured firmware mode (BIOS or unknown observation)"
        )
    if secure_boot_enabled and obs["secureBootEnabled"] is not True:
        raise SecureBootObservationError(
            "Active Secure Boot plan cannot use a disabled or unknown Secure Boot observation"
        )
    if not secure_boot_enabled and obs["secureBootEnabled"] is True:
        raise SecureBootObservationError(
            "Disabled Secure Boot plan contradicts enabled Secure Boot observation"
        )
    return obs


def _details_require(details: dict, key: str, expected=None) -> object:
    if key not in details:
        raise SecureBootObservationError(
            f"details.{key} is required for this mechanism"
        )
    value = details[key]
    if expected is not None and type(value) is not type(expected):
        raise SecureBootObservationError(f"details.{key} has an invalid type")
    return value


def _details_bool(details: dict, key: str) -> bool:
    value = _details_require(details, key)
    if type(value) is not bool:
        raise SecureBootObservationError(f"details.{key} must be a boolean")
    return value


def _details_str(details: dict, key: str) -> str:
    value = _details_require(details, key)
    if type(value) is not str:
        raise SecureBootObservationError(f"details.{key} must be a string")
    return value


def _normalize_efi_dir(value: str) -> str:
    normalized = value.replace("\\", "/").strip().lower().rstrip("/")
    if not _EFI_DIR_RE.fullmatch(normalized):
        raise SecureBootObservationError(
            "details.efiDirectory is not a safe EFI directory"
        )
    return normalized


def _result(
    distribution_id: str,
    mechanism: str,
    state: str,
    decision: str,
    *,
    reason: str,
    action: str | None = None,
    extra: dict | None = None,
) -> dict:
    result = {
        "distributionId": distribution_id,
        "mechanism": mechanism,
        "state": state,
        "decision": decision,
        "compatible": decision == "allowed",
        "reasonCode": reason,
        "requiredUserAction": action,
        "procedure": copy.deepcopy(_PROCEDURES.get(distribution_id)),
        "warnings": list(_WINDOWS_WARNINGS),
        "preserves": list(WINDOWS_PROTECTION),
        "writeAuthorized": False,
        "firmwareTrustModified": False,
        "automaticEnrollment": False,
        "bitlockerSuspended": False,
        "tpmCleared": False,
    }
    if extra:
        result.update(extra)
    return result


def _enrollment_required(
    distribution_id: str, mechanism: str, reason: str, action: str, *, manual: bool
) -> dict:
    return _result(
        distribution_id,
        mechanism,
        STATE_ENROLLMENT_REQUIRED,
        "manual-firmware-required" if manual else "enrollment-required",
        reason=reason,
        action=action,
        extra={"requiresExplicitUserConfirmation": True},
    )


def _unknown(distribution_id: str, mechanism: str, reason: str) -> dict:
    return _result(
        distribution_id,
        mechanism,
        STATE_UNKNOWN,
        "reject",
        reason=reason,
        action="Re-read firmware state (SecureBoot, SetupMode, db/dbx/MOK) and retry.",
    )


def _trust_problem(
    distribution_id: str, mechanism: str, observation: dict
) -> dict | None:
    if observation["dbRevoked"] is True:
        return _result(
            distribution_id,
            mechanism,
            STATE_INCOMPATIBLE_OR_REVOKED,
            "reject",
            reason="FIRMWARE_TRUST_REVOKED",
            action="Do not boot or install with revoked firmware trust; inspect dbx and "
            "signed artifacts manually.",
        )
    if observation["trustPreserved"] is False:
        return _result(
            distribution_id,
            mechanism,
            STATE_INCOMPATIBLE_OR_REVOKED,
            "reject",
            reason="PREEXISTING_TRUST_LOST",
            action="Recover the backed-up trust baseline and preserve Microsoft/OEM/"
            "unrelated keys before continuing; never reset keys automatically.",
        )
    if observation["artifactsVerified"] is False:
        return _result(
            distribution_id,
            mechanism,
            STATE_INCOMPATIBLE_OR_REVOKED,
            "reject",
            reason="UNSIGNED_OR_TAMPERED_ARTIFACT",
            action="Reject the modified or unsigned boot artifact; use only signed "
            "distribution packages.",
        )
    return None


def _nobara(observation: dict) -> dict:
    details = observation["details"]
    if not observation["microsoftAuthorities"]:
        return _enrollment_required(
            "nobara",
            MECHANISM_NOBARA_MOK,
            "FIRMWARE_MICROSOFT_UEFI_CA_NOT_TRUSTED",
            _MICROSOFT_SHIM_MSG,
            manual=True,
        )
    problems = _trust_problem("nobara", MECHANISM_NOBARA_MOK, observation)
    if problems:
        return problems
    if observation["artifactsVerified"] is not True:
        return _unknown(
            "nobara", MECHANISM_NOBARA_MOK, "SIGNED_NOBARA_CHAIN_NOT_VERIFIED"
        )
    packages_ok = _details_bool(details, "requiredPackagesVerified")
    shim_entry = _details_bool(details, "efiEntryUsesShim")
    eac_installed = _details_bool(details, "eacKernelInstalled")
    mok = set(observation["mokEnrolledSha256"] or [])
    eac_ca = NOBARA_EAC_CA_SHA256 in mok
    sb_ca = NOBARA_SECURE_BOOT_CA_SHA256 in mok
    if not packages_ok:
        return _result(
            "nobara",
            MECHANISM_NOBARA_MOK,
            STATE_INCOMPATIBLE_OR_REVOKED,
            "reject",
            reason="NOBARA_SIGNED_PACKAGE_MINIMUM_NOT_MET",
            action="Update kernel-core/kernel-eac-core, grub2-efi-x64, shim-x64 and "
            "nobara-eac to official minimum versions.",
            extra={"minimumPackages": dict(NOBARA_MINIMUM_PACKAGES)},
        )
    if not shim_entry:
        return _result(
            "nobara",
            MECHANISM_NOBARA_MOK,
            STATE_INCOMPATIBLE_OR_REVOKED,
            "reject",
            reason="FIRMWARE_ENTRY_NOT_USING_SHIM",
            action="Boot through \\EFI\\fedora\\shimx64.efi; reinstall shim-x64 if missing.",
        )
    extra = {
        "nobaraSecureBootCaEnrolled": sb_ca,
        "nobaraEacCaEnrolled": eac_ca,
        "standardKernelCompatible": sb_ca,
        "eacKernelCompatible": eac_ca and sb_ca and eac_installed,
        "minimumPackages": dict(NOBARA_MINIMUM_PACKAGES),
    }
    if not (eac_ca and sb_ca):
        missing = []
        if not eac_ca:
            missing.append("Nobara EAC CA")
        if not sb_ca:
            missing.append("Nobara Secure Boot CA")
        return _result(
            "nobara",
            MECHANISM_NOBARA_MOK,
            STATE_ENROLLMENT_REQUIRED,
            "enrollment-required",
            reason="NOBARA_MOK_ENROLLMENT_MISSING",
            action="Run sudo nobara-eac-enroll and confirm the keys in MokManager. "
            f"Missing: {', '.join(missing)}.",
            extra={
                **extra,
                "missingEnrollment": missing,
                "requiresExplicitUserConfirmation": True,
            },
        )
    return _result(
        "nobara",
        MECHANISM_NOBARA_MOK,
        STATE_ENABLED_TRUSTED,
        "allowed",
        reason="NOBARA_SHIM_AND_MOK_VERIFIED",
        extra=extra,
    )


def _q4os(observation: dict) -> dict:
    details = observation["details"]
    if not observation["microsoftAuthorities"]:
        return _enrollment_required(
            "q4os",
            MECHANISM_DEBIAN_SHIM,
            "FIRMWARE_MICROSOFT_UEFI_CA_NOT_TRUSTED",
            _MICROSOFT_SHIM_MSG,
            manual=True,
        )
    problems = _trust_problem("q4os", MECHANISM_DEBIAN_SHIM, observation)
    if problems:
        return problems
    if observation["artifactsVerified"] is not True:
        return _unknown(
            "q4os", MECHANISM_DEBIAN_SHIM, "SIGNED_DEBIAN_CHAIN_NOT_VERIFIED"
        )
    efi_dir = _normalize_efi_dir(_details_str(details, "efiDirectory"))
    update_dir = _normalize_efi_dir(_details_str(details, "packageUpdateEfiDirectory"))
    fallback = _details_bool(details, "installEfiFallback")
    fallback_replaced = _details_bool(details, "espFallbackReplaced")
    kernel_signer = _details_str(details, "kernelSignedBy")
    packages_ok = _details_bool(details, "dpkgSignedPackagesVerified")
    if efi_dir != "efi/q4os" or update_dir != efi_dir:
        return _result(
            "q4os",
            MECHANISM_DEBIAN_SHIM,
            STATE_INCOMPATIBLE_OR_REVOKED,
            "reject",
            reason="Q4OS_EFI_DIRECTORY_MISMATCH",
            action="Use one APT-owned EFI/q4os directory for both Calamares and "
            "shim/grub security updates; never keep an unupdated Calamares directory.",
        )
    if fallback or fallback_replaced:
        return _result(
            "q4os",
            MECHANISM_DEBIAN_SHIM,
            STATE_INCOMPATIBLE_OR_REVOKED,
            "reject",
            reason="Q4OS_FALLBACK_EFI_REPLACEMENT_FORBIDDEN",
            action="Set installEFIFallback=false and preserve EFI/BOOT/BOOTX64.EFI.",
        )
    if kernel_signer != "debian" or not packages_ok:
        return _result(
            "q4os",
            MECHANISM_DEBIAN_SHIM,
            STATE_INCOMPATIBLE_OR_REVOKED,
            "reject",
            reason="Q4OS_DEBIAN_SIGNED_ARTIFACT_MISSING",
            action="Install Debian-signed shim, GRUB and kernel packages from the "
            "verified Q4OS/Debian repositories.",
        )
    return _result(
        "q4os",
        MECHANISM_DEBIAN_SHIM,
        STATE_ENABLED_TRUSTED,
        "allowed",
        reason="Q4OS_DEBIAN_SHIM_CHAIN_VERIFIED",
        extra={
            "efiDirectory": efi_dir,
            "microsoftCompatibility": [
                a
                for a in observation["microsoftAuthorities"] or []
                if a in {"2011", "2023"}
            ],
        },
    )


def _bazzite(observation: dict) -> dict:
    details = observation["details"]
    if not observation["microsoftAuthorities"]:
        return _enrollment_required(
            "bazzite",
            MECHANISM_UBLUE_MOK,
            "FIRMWARE_MICROSOFT_UEFI_CA_NOT_TRUSTED",
            _MICROSOFT_SHIM_MSG,
            manual=True,
        )
    problems = _trust_problem("bazzite", MECHANISM_UBLUE_MOK, observation)
    if problems:
        return problems
    if observation["artifactsVerified"] is not True:
        return _unknown(
            "bazzite", MECHANISM_UBLUE_MOK, "SIGNED_BAZZITE_BOOT_NOT_VERIFIED"
        )
    if _details_str(details, "rootFilesystem") != "btrfs":
        return _result(
            "bazzite",
            MECHANISM_UBLUE_MOK,
            STATE_INCOMPATIBLE_OR_REVOKED,
            "reject",
            reason="BAZZITE_BTRFS_ROOT_REQUIRED",
            action="Use a native bootc/OSTree Btrfs deployment on UEFI/GPT.",
        )
    if not _details_bool(details, "ostreeDeploymentVerified"):
        return _result(
            "bazzite",
            MECHANISM_UBLUE_MOK,
            STATE_INCOMPATIBLE_OR_REVOKED,
            "reject",
            reason="BAZZITE_ATOMIC_DEPLOYMENT_NOT_VERIFIED",
            action="Prove the active bootc/OSTree deployment before accepting Secure Boot.",
        )
    fallback_unchanged = _details_bool(details, "fallbackEntryUnchanged")
    if not fallback_unchanged:
        return _result(
            "bazzite",
            MECHANISM_UBLUE_MOK,
            STATE_INCOMPATIBLE_OR_REVOKED,
            "reject",
            reason="BAZZITE_FALLBACK_ENTRY_CHANGED",
            action="Preserve EFI/BOOT and unrelated boot entries; rollback the change.",
        )
    if BAZZITE_SECURE_BOOT_KEY_SHA256 not in set(
        observation["mokEnrolledSha256"] or []
    ):
        return _result(
            "bazzite",
            MECHANISM_UBLUE_MOK,
            STATE_ENROLLMENT_REQUIRED,
            "enrollment-required",
            reason="BAZZITE_MOK_ENROLLMENT_MISSING",
            action="Run ujust enroll-secure-boot-key, confirm explicitly, enter "
            "universalblue when prompted, and complete Enroll MOK at the next boot.",
            extra={
                "requiredKeySha256": BAZZITE_SECURE_BOOT_KEY_SHA256,
                "requiredKeyUrl": BAZZITE_SECURE_BOOT_KEY_URL,
                "requiresExplicitUserConfirmation": True,
            },
        )
    return _result(
        "bazzite",
        MECHANISM_UBLUE_MOK,
        STATE_ENABLED_TRUSTED,
        "allowed",
        reason="BAZZITE_MOK_AND_DEPLOYMENT_VERIFIED",
        extra={
            "enrolledKeySha256": BAZZITE_SECURE_BOOT_KEY_SHA256,
            "updatePersistence": "MOK entries persist in firmware across bootc/OSTree "
            "updates, deployments and rollbacks.",
        },
    )


def _cachyos(observation: dict) -> dict:
    details = observation["details"]
    if observation["setupMode"] is True:
        return _enrollment_required(
            "cachyos",
            MECHANISM_SBCTL_CUSTOM_KEYS,
            "FIRMWARE_IN_SETUP_MODE",
            "Entering firmware Setup Mode requires explicit user authorization. "
            "Then create local sbctl keys and enroll them preserving Microsoft and "
            "OEM keys; never reset firmware trust automatically.",
            manual=True,
        )
    problems = _trust_problem("cachyos", MECHANISM_SBCTL_CUSTOM_KEYS, observation)
    if problems:
        return problems
    if observation["artifactsVerified"] is not True:
        return _unknown(
            "cachyos", MECHANISM_SBCTL_CUSTOM_KEYS, "SBCTL_SIGNATURES_NOT_VERIFIED"
        )
    custom_key = _details_str(details, "customDbKeySha256")
    if custom_key == "":
        return _enrollment_required(
            "cachyos",
            MECHANISM_SBCTL_CUSTOM_KEYS,
            "SBCTL_CUSTOM_KEYS_NOT_ENROLLED",
            "Obtain explicit authorization to enter firmware Setup Mode, then create "
            "machine-local keys with sudo sbctl create-keys and enroll them with "
            "sudo sbctl enroll-keys --microsoft --firmware-builtin (ASUS/Gigabyte: "
            "--microsoft only), preserving Microsoft and OEM keys.",
            manual=True,
        )
    owner_guid = _details_str(details, "sbctlOwnerGuid")
    if not _SHA256_RE.fullmatch(custom_key) or not _UUID_RE.fullmatch(owner_guid):
        return _result(
            "cachyos",
            MECHANISM_SBCTL_CUSTOM_KEYS,
            STATE_UNKNOWN,
            "reject",
            reason="SBCTL_KEY_IDENTITY_INVALID",
            action="Re-read sbctl status and local key identity.",
        )
    if not _details_bool(details, "privateKeyLocalOnly"):
        return _result(
            "cachyos",
            MECHANISM_SBCTL_CUSTOM_KEYS,
            STATE_INCOMPATIBLE_OR_REVOKED,
            "reject",
            reason="SBCTL_PRIVATE_KEY_NOT_LOCAL",
            action="Keep private keys local, protected and machine-specific.",
        )
    sbctl_verified = _details_bool(details, "sbctlStatusVerified")
    signed_files = _details_bool(details, "sbctlSignedFilesVerified")
    hooks = _details_bool(details, "pacmanHookInstalled")
    if not (sbctl_verified and signed_files and hooks):
        return _result(
            "cachyos",
            MECHANISM_SBCTL_CUSTOM_KEYS,
            STATE_INCOMPATIBLE_OR_REVOKED,
            "reject",
            reason="SBCTL_SIGNING_OR_HOOK_NOT_VERIFIED",
            action="Run sudo sbctl status, verify signed GRUB/kernel files and the "
            "pacman signing hook, then re-run sbctl sign-all.",
        )
    eac_ca = _details_bool(details, "eacCaEnrolled")
    eac_boot = _details_bool(details, "eacSignedBootVerified")
    return _result(
        "cachyos",
        MECHANISM_SBCTL_CUSTOM_KEYS,
        STATE_ENABLED_TRUSTED,
        "allowed",
        reason="CACHYOS_SBCTL_KEYS_AND_SIGNATURES_VERIFIED",
        extra={
            "sbctlOwnerGuid": owner_guid,
            "customDbKeySha256": custom_key,
            "eacSupported": eac_ca and eac_boot,
            "eacCaEnrolled": eac_ca,
            "eacSignedBootVerified": eac_boot,
            "eacNote": "EAC is independent of standard Secure Boot and also needs the "
            "CachyOS EAC CA plus CachyOS-signed systemd-boot and linux-cachyos-eac; "
            "never sign those files with the local sbctl key.",
            "updatePersistence": "Pacman signing hooks keep GRUB and kernel signatures "
            "valid across updates; revalidate after each update and reboot.",
        },
    )


def assess_secure_boot(
    distribution_id: str,
    observation: object,
    *,
    host_report: object,
    expected_binding: object = None,
) -> dict:
    """Evaluate one distribution against measured firmware state, fail-closed.

    ``host_report`` is the separate trusted host lifecycle report. Its verified
    transaction binding supplies the runtime receipt; no receipt is accepted
    from the untrusted observation payload.
    """
    if type(distribution_id) is not str or distribution_id not in _MECHANISMS:
        raise SecureBootObservationError(
            "unknown distribution for Secure Boot assessment"
        )
    obs = _validate_observation(
        observation, host_report=host_report, expected_binding=expected_binding
    )
    mechanism = _MECHANISMS[distribution_id]
    if obs["firmwareMode"] == "unknown":
        return _unknown(distribution_id, mechanism, "FIRMWARE_STATE_UNKNOWN")
    if obs["firmwareMode"] == "bios":
        if obs["secureBootEnabled"] is True:
            return _unknown(
                distribution_id, mechanism, "BIOS_CANNOT_ENABLE_SECURE_BOOT"
            )
        return _result(
            distribution_id,
            mechanism,
            STATE_UNSUPPORTED_BY_FIRMWARE,
            "allowed",
            reason="BIOS_FIRMWARE_NO_UEFI_SECURE_BOOT",
            extra={"secureBootApplicable": False},
        )
    if obs["secureBootEnabled"] is None:
        return _unknown(distribution_id, mechanism, "SECURE_BOOT_STATE_UNKNOWN")
    if obs["secureBootEnabled"] is False:
        if distribution_id == "popos":
            return _result(
                "popos",
                MECHANISM_DISABLED_REQUIRED,
                STATE_DISABLED,
                "allowed",
                reason="POPOS_REQUIRED_SECURE_BOOT_DISABLED",
                extra={"secureBootApplicable": True},
            )
        return _result(
            distribution_id,
            mechanism,
            STATE_DISABLED,
            "allowed",
            reason="SECURE_BOOT_DISABLED",
            extra={"secureBootApplicable": True},
        )
    # Secure Boot is enabled from here.
    if obs["setupMode"] is None:
        return _unknown(distribution_id, mechanism, "SETUP_MODE_UNKNOWN")
    if obs["setupMode"] is True:
        return _result(
            distribution_id,
            mechanism,
            STATE_INCOMPATIBLE_OR_REVOKED,
            "reject",
            reason="SETUP_MODE_WITH_SECURE_BOOT_ENABLED",
            action="Restore firmware to User Mode with valid enrolled keys before "
            "continuing; never reset keys automatically.",
        )
    if obs["microsoftAuthorities"] is None:
        return _unknown(distribution_id, mechanism, "FIRMWARE_DB_UNKNOWN")
    if obs["mokEnrolledSha256"] is None:
        return _unknown(distribution_id, mechanism, "MOK_LIST_UNKNOWN")
    if (
        obs["dbRevoked"] is None
        or obs["artifactsVerified"] is None
        or obs["trustPreserved"] is None
    ):
        return _unknown(distribution_id, mechanism, "TRUST_OBSERVATION_INCOMPLETE")
    if distribution_id == "popos":
        return _result(
            "popos",
            MECHANISM_DISABLED_REQUIRED,
            STATE_INCOMPATIBLE_OR_REVOKED,
            "reject",
            reason="POPOS_REQUIRES_SECURE_BOOT_DISABLED",
            action="Inform the user and disable Secure Boot in firmware manually before "
            "any disk change; GASLUX never disables Secure Boot silently.",
            extra={"requiresManualFirmwareChange": True},
        )
    if distribution_id == "mint" or distribution_id == "zorin":
        problems = _trust_problem(distribution_id, mechanism, obs)
        if problems:
            return problems
        if obs["artifactsVerified"] is not True:
            return _unknown(
                distribution_id, mechanism, "SIGNED_SHIM_CHAIN_NOT_VERIFIED"
            )
        if not set(obs["microsoftAuthorities"]) & {"2011", "2023"}:
            return _result(
                distribution_id,
                mechanism,
                STATE_INCOMPATIBLE_OR_REVOKED,
                "reject",
                reason="MICROSOFT_UEFI_CA_NOT_TRUSTED",
                action=_MICROSOFT_SHIM_MSG,
                extra={"requiresManualFirmwareChange": True},
            )
        return _result(
            distribution_id,
            mechanism,
            STATE_ENABLED_TRUSTED,
            "allowed",
            reason="MICROSOFT_SIGNED_SHIM_CHAIN_VERIFIED",
        )
    evaluators = {
        "nobara": _nobara,
        "q4os": _q4os,
        "bazzite": _bazzite,
        "cachyos": _cachyos,
    }
    return evaluators[distribution_id](obs)


_MECHANISMS = {
    "mint": MECHANISM_MICROSOFT_SHIM,
    "zorin": MECHANISM_MICROSOFT_SHIM,
    "nobara": MECHANISM_NOBARA_MOK,
    "q4os": MECHANISM_DEBIAN_SHIM,
    "bazzite": MECHANISM_UBLUE_MOK,
    "cachyos": MECHANISM_SBCTL_CUSTOM_KEYS,
    "popos": MECHANISM_DISABLED_REQUIRED,
}


def capability_mechanism(distribution_id: str) -> str:
    """Return the capability-contract Secure Boot mechanism for a distribution."""
    if type(distribution_id) is not str or distribution_id not in _MECHANISMS:
        raise SecureBootObservationError("unknown distribution")
    return _MECHANISMS[distribution_id]


ADMISSION_LEVELS = (
    "upstreamSupport",
    "implementedSupport",
    "laboratoryVerified",
    "productionCertified",
)

_SECURE_BOOT_ADMISSION = {
    "mint": {
        "upstreamSupport": True,
        "implementedSupport": True,
        "laboratoryVerified": True,
        "productionCertified": True,
        "productionEligible": True,
    },
    "zorin": {
        "upstreamSupport": True,
        "implementedSupport": True,
        "laboratoryVerified": True,
        "productionCertified": True,
        "productionEligible": True,
    },
    "nobara": {
        "upstreamSupport": True,
        "implementedSupport": True,
        "laboratoryVerified": True,
        "laboratoryEvidenceRun": "52895746263",
        "laboratoryEvidenceCommit": "447b05ed1f0e03b9f6093808030b359e7353db3a",
        "laboratoryEvidenceArtifactSha256": "32c267f136c9de5196afb68f238696a865c75036be61f34777fe50f699bee034",
        "productionCertified": False,
        "productionEligible": False,
    },
    "q4os": {
        "upstreamSupport": True,
        "implementedSupport": True,
        "laboratoryVerified": False,
        "productionCertified": False,
        "productionEligible": False,
    },
    "bazzite": {
        "upstreamSupport": True,
        "implementedSupport": True,
        "laboratoryVerified": True,
        "laboratoryEvidenceRun": "52888984795",
        "laboratoryEvidenceCommit": "c27e332d1962eb22a1de7869c53bcea3c5da0f5a",
        "laboratoryEvidenceArtifactSha256": "0cc32ed2f4e5ff9375c82db7958a6bf865045a1595d15f420235ea7bc206c809",
        "productionCertified": False,
        "productionEligible": False,
    },
    "cachyos": {
        "upstreamSupport": True,
        "implementedSupport": True,
        "laboratoryVerified": True,
        "laboratoryEvidenceRun": "52895746236",
        "laboratoryEvidenceCommit": "447b05ed1f0e03b9f6093808030b359e7353db3a",
        "laboratoryEvidenceArtifactSha256": "97f517f473bb99d3b0a6f5d8b4b69742abfa50674a2b8686de3fb718c3d707e6",
        "productionCertified": False,
        "productionEligible": False,
    },
    "popos": {
        "upstreamSupport": True,
        "implementedSupport": True,
        "laboratoryVerified": False,
        "productionCertified": False,
        "productionEligible": False,
    },
}


def secure_boot_admission(distribution_id: str) -> dict:
    """Return separate support/admission levels; never relax production gates."""
    if type(distribution_id) is not str or distribution_id not in _MECHANISMS:
        raise SecureBootObservationError("unknown distribution")
    entry = _SECURE_BOOT_ADMISSION[distribution_id]
    evidence = {
        "runId": entry.get("laboratoryEvidenceRun"),
        "commit": entry.get("laboratoryEvidenceCommit"),
        "artifactSha256": entry.get("laboratoryEvidenceArtifactSha256"),
    }
    return {
        "distributionId": distribution_id,
        "mechanism": _MECHANISMS[distribution_id],
        **{level: entry[level] for level in ADMISSION_LEVELS},
        "productionEligible": entry["productionEligible"],
        "productionEligibilityRelaxed": False,
        "laboratoryEvidence": evidence,
    }


def official_policy(distribution_id: str) -> dict:
    """Return read-only integration metadata for the user-facing installer."""
    if type(distribution_id) is not str or distribution_id not in _MECHANISMS:
        raise SecureBootObservationError("unknown distribution")
    admission = secure_boot_admission(distribution_id)
    return {
        "distributionId": distribution_id,
        "mechanism": _MECHANISMS[distribution_id],
        "stateValues": sorted(SECURE_BOOT_STATES),
        "procedure": copy.deepcopy(_PROCEDURES.get(distribution_id)),
        "warnings": list(_WINDOWS_WARNINGS),
        "preserves": list(WINDOWS_PROTECTION),
        "admission": admission,
        "neverAutoDisableSecureBoot": True,
        "neverAutoModifyFirmwareTrust": True,
        "neverAutoSuspendBitLocker": True,
        "writeAuthorized": False,
    }
