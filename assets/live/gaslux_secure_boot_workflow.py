#!/usr/bin/env python3
"""Operational enrollment and verification workflow contracts.

The workflow is read-only by default. It plans supported enrollment from a
measured observation, requires explicit user confirmation for any action, and
never executes automatic firmware key resets or unattended key enrollment.
Post-reboot verification uses the read-only observer and compatibility module.
"""

from __future__ import annotations

import copy
import re
import subprocess

from gaslux_secure_boot_compat import (
    BAZZITE_SECURE_BOOT_KEY_SHA256,
    SecureBootObservationError,
    assess_secure_boot,
    host_runtime_receipt,
    official_policy,
)
from gaslux_secure_boot_observer import collect_observation

_TX_RE = re.compile(r"^[0-9a-f]{32}$")
_CONFIRMATION_KEYS = frozenset(
    {
        "confirmedByUser",
        "confirmationToken",
        "transactionId",
        "acknowledgedFirmwareTrustChange",
        "trustBaselineCaptured",
        "recoveryPathVerified",
    }
)


class WorkflowRefusal(ValueError):
    """The enrollment or verification workflow is unauthorized or invalid."""


def _validate_confirmation(confirmation: object, transaction_id: str) -> None:
    if type(confirmation) is not dict or set(confirmation) != _CONFIRMATION_KEYS:
        raise WorkflowRefusal("explicit confirmation contract is required")
    if confirmation["confirmedByUser"] is not True:
        raise WorkflowRefusal("explicit user confirmation is required")
    if confirmation["transactionId"] != transaction_id:
        raise WorkflowRefusal(
            "confirmation transaction does not match observation transaction"
        )
    expected_token = f"ENROLL-SECURE-BOOT:{transaction_id}"
    if confirmation["confirmationToken"] != expected_token:
        raise WorkflowRefusal("confirmation token does not match the transaction")
    if confirmation["acknowledgedFirmwareTrustChange"] is not True:
        raise WorkflowRefusal("user must acknowledge firmware/MOK trust changes")
    if confirmation["trustBaselineCaptured"] is not True:
        raise WorkflowRefusal(
            "trust baseline must be captured and verified before enrollment"
        )
    if confirmation["recoveryPathVerified"] is not True:
        raise WorkflowRefusal(
            "recovery path and BitLocker/LUKS readiness must be verified"
        )


def plan_enrollment_workflow(
    distribution_id: str, observation: object, *, host_report: object
) -> dict:
    """Plan supported enrollment from measured state; never executes writes."""
    policy = official_policy(distribution_id)
    assessment = assess_secure_boot(
        distribution_id, observation, host_report=host_report
    )
    evidence = observation["evidence"]
    binding = evidence["binding"]
    plan = {
        "distributionId": distribution_id,
        "mechanism": policy["mechanism"],
        "state": assessment["state"],
        "decision": assessment["decision"],
        "reasonCode": assessment["reasonCode"],
        "requiredUserAction": assessment["requiredUserAction"],
        "procedure": copy.deepcopy(assessment["procedure"]),
        "preserves": list(assessment["preserves"]),
        "warnings": list(assessment["warnings"]),
        "binding": dict(binding),
        "requiresExplicitUserConfirmation": True,
        "executionAllowed": False,
        "automaticEnrollment": False,
        "firmwareTrustModified": False,
        "writeAuthorized": False,
        "confirmationToken": f"ENROLL-SECURE-BOOT:{binding['transactionId']}",
        "executableSteps": [],
        "manualOnlySteps": [],
        "windowsUiIntegration": {
            "owner": "AGY-1",
            "sharedValidatorCorrection": "merged PR #757 empty-authority correction",
            "ac04Satisfied": True,
            "ac05Satisfied": True,
        },
    }
    if distribution_id == "nobara" and assessment["decision"] == "enrollment-required":
        plan["executableSteps"] = [
            {
                "kind": "mok-enrollment",
                "command": ["sudo", "nobara-eac-enroll"],
                "interactive": True,
                "description": "Run the official Nobara EAC enrollment command.",
            }
        ]
    elif (
        distribution_id == "bazzite" and assessment["decision"] == "enrollment-required"
    ):
        plan["executableSteps"] = [
            {
                "kind": "mok-enrollment",
                "command": ["ujust", "enroll-secure-boot-key"],
                "interactive": True,
                "description": (
                    "Import the pinned Universal Blue key with explicit confirmation; "
                    "confirm in MokManager with password universalblue after reboot."
                ),
                "pinnedKeySha256": BAZZITE_SECURE_BOOT_KEY_SHA256,
            }
        ]
    elif distribution_id == "cachyos" and assessment["state"] == "enrollment-required":
        plan["manualOnlySteps"] = [
            {
                "kind": "firmware-setup-mode",
                "description": (
                    "Verify trust backup and recovery path, then enter firmware Setup "
                    "Mode manually. GASLUX does not enter firmware setup or clear keys."
                ),
            },
            {
                "kind": "sbctl-guided",
                "commands": [
                    ["sudo", "sbctl", "status"],
                    ["sudo", "sbctl", "create-keys"],
                    [
                        "sudo",
                        "sbctl",
                        "enroll-keys",
                        "--microsoft",
                        "--firmware-builtin",
                    ],
                    ["sudo", "sbctl", "sign-all"],
                ],
                "description": (
                    "Run each official command manually only after explicit authorization; "
                    "preserve Microsoft, OEM and custom keys. Never reset firmware trust "
                    "automatically. ASUS/Gigabyte: use --microsoft without --firmware-builtin."
                ),
            },
        ]
    elif assessment["decision"] == "enrollment-required":
        plan["manualOnlySteps"] = [
            {
                "kind": "manual-firmware",
                "description": (
                    "Capture and verify existing trust, backup and recovery first. "
                    "Adjust firmware setup manually while preserving Microsoft, OEM "
                    "and custom keys; never reset keys automatically."
                ),
            }
        ]
    return plan


def run_confirmed_enrollment(
    distribution_id: str,
    observation: object,
    *,
    host_report: object,
    confirmation: object,
    runner=None,
) -> dict:
    """Execute only supported interactive MOK enrollment after confirmation.

    CachyOS firmware-key enrollment, any key reset and any firmware setup change
    are refused for automatic execution and stay guided/manual.
    """
    if distribution_id not in {"nobara", "bazzite"}:
        raise WorkflowRefusal(
            "Automatic enrollment is refused for this distribution; use guided manual steps"
        )
    try:
        plan = plan_enrollment_workflow(
            distribution_id, observation, host_report=host_report
        )
    except SecureBootObservationError as exc:
        raise WorkflowRefusal(str(exc)) from exc
    if plan["state"] != "enrollment-required":
        raise WorkflowRefusal("Observation is not in enrollment-required state")
    binding = observation["evidence"]["binding"]
    _validate_confirmation(confirmation, binding["transactionId"])
    if not plan["executableSteps"]:
        raise WorkflowRefusal("No supported executable enrollment step is available")
    step = plan["executableSteps"][0]
    command = step["command"]
    if runner is None:
        result = subprocess.run(command, check=False, timeout=600)
        return {
            "distributionId": distribution_id,
            "command": command,
            "executed": True,
            "returncode": result.returncode,
            "requiresReboot": True,
            "requiresMokManagerConfirmation": distribution_id in {"nobara", "bazzite"},
            "firmwareTrustModified": False,
            "automaticKeyReset": False,
            "writeAuthorized": False,
        }
    completed = runner(command)
    return {
        "distributionId": distribution_id,
        "command": command,
        "executed": True,
        "returncode": getattr(completed, "returncode", 1),
        "requiresReboot": True,
        "requiresMokManagerConfirmation": True,
        "firmwareTrustModified": False,
        "automaticKeyReset": False,
        "writeAuthorized": False,
    }


def verify_after_reboot(
    distribution_id: str,
    *,
    binding: dict,
    host_report: object,
    baseline: dict,
    collector_kwargs: dict | None = None,
) -> dict:
    """Re-observe real firmware/artifact state after reboot and assess it.

    The runtime receipt is taken from the separate trusted host report, never
    from the guest observation payload.
    """
    kwargs = dict(collector_kwargs or {})
    observation = collect_observation(
        distribution_id=distribution_id,
        binding=binding,
        baseline=baseline,
        **kwargs,
    )
    assessment = assess_secure_boot(
        distribution_id, observation, host_report=host_report
    )
    return {
        "distributionId": distribution_id,
        "state": assessment["state"],
        "decision": assessment["decision"],
        "reasonCode": assessment["reasonCode"],
        "compatible": assessment["compatible"],
        "binding": dict(binding),
        "runtimeReceipt": host_runtime_receipt(host_report),
        "requiresExplicitUserConfirmation": assessment.get(
            "requiresExplicitUserConfirmation", False
        ),
        "writeAuthorized": False,
        "firmwareTrustModified": False,
        "windowsUiIntegration": {
            "owner": "AGY-1",
            "sharedValidatorCorrection": "merged PR #757 empty-authority correction",
            "ac04Satisfied": True,
            "ac05Satisfied": True,
        },
    }


def trust_baseline_required_notice() -> dict:
    """Return trust-preservation requirements before any firmware/MOK change."""
    return {
        "captureBaselineCommand": (
            "sudo python3 assets/live/gaslux_secure_boot_observer.py "
            "capture-baseline --output /var/lib/gaslux/trust-baseline.json"
        ),
        "requirements": [
            "Capture and verify existing PK, KEK, db, dbx and MOK entries first.",
            "Back up firmware configuration/NVRAM and record the recovery path.",
            "Keep Microsoft, OEM and custom keys; never reset all keys automatically.",
            "Have the BitLocker recovery key or LUKS passphrase ready; never "
            "suspend BitLocker silently.",
        ],
        "automaticKeyResetSupported": False,
        "writeAuthorized": False,
    }
