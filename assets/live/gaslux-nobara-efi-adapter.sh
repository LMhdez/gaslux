#!/bin/bash
set -Eeuo pipefail

# Experimental Nobara 44 EFI/NVRAM delegation bridge.
#
# Reuses Gaslux's existing UEFI adapter helpers (libertix-uefi-adapter.sh and
# libertix-uefi-bootentries.py) instead of letting Calamares run efibootmgr or
# overwrite EFI/BOOT / EFI/fedora directly. Refuses to mutate any disk or NVRAM
# unless GASLUX_NOBARA_LAB_VM_WRITE_OPT_IN=1 is explicitly set inside a
# disposable lab VM with verified ownership.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly NOBARA_ADAPTER_PY="${GASLUX_NOBARA_ADAPTER_PY:-$SCRIPT_DIR/gaslux_nobara_calamares_adapter.py}"
readonly UEFI_ADAPTER_SH="${GASLUX_UEFI_ADAPTER_SH:-$SCRIPT_DIR/libertix-uefi-adapter.sh}"

die() { printf '%s\n' "GASLUX_NOBARA_EFI_ERROR: $*" >&2; exit 1; }

plan_only=true
action="apply"
auth_mode="lab"
esp_mount="/mnt/target/boot/efi"
root_uuid=""
recovery_run_id=""
esp_num=""
esp_guid=""
calamares_script=""
efi_stage_dir=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --apply-lab-vm) plan_only=false; action="apply"; auth_mode="lab"; shift ;;
        --apply-authorized-tx) plan_only=false; action="apply"; auth_mode="tx"; shift ;;
        --rollback-lab-vm) plan_only=false; action="rollback"; auth_mode="lab"; shift ;;
        --esp-mount) esp_mount="${2:-}"; shift 2 ;;
        --root-uuid) root_uuid="${2:-}"; shift 2 ;;
        --recovery-run-id) recovery_run_id="${2:-}"; shift 2 ;;
        --esp-num) esp_num="${2:-}"; shift 2 ;;
        --esp-guid) esp_guid="${2:-}"; shift 2 ;;
        --calamares-script) calamares_script="${2:-}"; shift 2 ;;
        --efi-stage-dir) efi_stage_dir="${2:-}"; shift 2 ;;
        *) die "Unknown argument: $1" ;;
    esac
done

[[ -n "$root_uuid" ]] || die "--root-uuid is required"
[[ -n "$recovery_run_id" ]] || die "--recovery-run-id is required"
[[ -n "$esp_num" ]] || die "--esp-num is required"
[[ -n "$esp_guid" ]] || die "--esp-guid is required"
[[ -f "$NOBARA_ADAPTER_PY" ]] || die "Missing Nobara adapter: $NOBARA_ADAPTER_PY"

calamares_text=""
if [[ -n "$calamares_script" ]]; then
    [[ -f "$calamares_script" && ! -L "$calamares_script" ]] || \
        die "Invalid --calamares-script path"
    calamares_text="$(cat "$calamares_script")"
fi

nvram_snapshot=""
if command -v efibootmgr >/dev/null 2>&1; then
    nvram_snapshot="$(efibootmgr -v 2>/dev/null || true)"
fi

# Always validate geometry, Calamares safety, and NVRAM state via Python first.
stub_cfg="$(
    PYTHONPATH="$SCRIPT_DIR" \
    GASLUX_ROOT_UUID="$root_uuid" \
    GASLUX_RUN_ID="$recovery_run_id" \
    GASLUX_ESP_NUM="$esp_num" \
    GASLUX_ESP_GUID="$esp_guid" \
    GASLUX_NVRAM_TEXT="$nvram_snapshot" \
    GASLUX_CALAMARES_TEXT="$calamares_text" \
    python3 - <<'PY'
import os
import sys
from gaslux_nobara_calamares_adapter import (
    plan_nobara_efi_nvram_delegation,
)

plan = plan_nobara_efi_nvram_delegation(
    efibootmgr_verbose_output=os.environ["GASLUX_NVRAM_TEXT"],
    recovery_run_id=os.environ["GASLUX_RUN_ID"],
    esp_partition_number=int(os.environ["GASLUX_ESP_NUM"]),
    esp_partition_guid=os.environ["GASLUX_ESP_GUID"],
    root_uuid=os.environ["GASLUX_ROOT_UUID"],
    calamares_script_text=os.environ["GASLUX_CALAMARES_TEXT"],
)
print(plan["efiStubConfig"], end="")
PY
)" || die "Nobara EFI/NVRAM delegation validation failed"

if [[ "$plan_only" == true ]]; then
    printf '%s\n' "$stub_cfg"
    exit 0
fi

# Explicit write authorization gate: lab VMs keep their lab-only opt-in;
# production transactions derive authorization directly from the verified
# installation plan + active installation-state ledger (never a bare env flag).
if [[ "$auth_mode" == "tx" ]]; then
    [[ "$action" == "apply" ]] || die "--apply-authorized-tx is valid only for apply"
    state_path="${INSTALLATION_STATE_PATH:-}"
    [[ -n "$state_path" && -f "$state_path" && ! -L "$state_path" && -r "$state_path" ]] || \
        die "Refusing EFI/NVRAM writes: verified INSTALLATION_STATE_PATH is required for authorized transaction"
else
    [[ "${GASLUX_NOBARA_LAB_VM_WRITE_OPT_IN:-0}" == "1" ]] || \
        die "Refusing EFI/NVRAM writes without GASLUX_NOBARA_LAB_VM_WRITE_OPT_IN=1"
fi
[[ -f "$UEFI_ADAPTER_SH" ]] || die "Missing Gaslux UEFI adapter: $UEFI_ADAPTER_SH"
command -v efibootmgr >/dev/null 2>&1 || die "efibootmgr is required"

# shellcheck source=/dev/null
source "$UEFI_ADAPTER_SH"
declare -F run_logged >/dev/null 2>&1 || run_logged() { printf '+ %s\n' "$*"; "$@"; }

verify_esp_mount_and_disk_identity() {
    local esp_src_raw esp_fstype esp_opts esp_src actual_num actual_guid actual_pk actual_disk
    local supplied_disk supplied_win_disk esp_mount_norm esp_mount_real

    [[ -n "$esp_mount" && -d "$esp_mount" && ! -L "$esp_mount" ]] || \
        die "Refusing EFI operation: --esp-mount must be an existing non-symlink directory"
    esp_mount_norm="${esp_mount%/}"
    esp_mount_real="$(realpath -e "$esp_mount" 2>/dev/null || echo "")"
    [[ -n "$esp_mount_real" && "$esp_mount_real" == "$esp_mount_norm" ]] || \
        die "Refusing EFI operation: --esp-mount contains symlink or non-canonical parent path"
    [[ -n "${DISK:-}" && -n "${WINDOWS_DISK:-}" ]] || \
        die "Refusing EFI operation: pre-authorized DISK and WINDOWS_DISK are required"

    esp_src_raw="$(findmnt -n -o SOURCE --mountpoint "$esp_mount" 2>/dev/null | head -n1 || true)"
    esp_fstype="$(findmnt -n -o FSTYPE --mountpoint "$esp_mount" 2>/dev/null | head -n1 || true)"
    esp_opts="$(findmnt -n -o OPTIONS --mountpoint "$esp_mount" 2>/dev/null | head -n1 || true)"
    [[ -n "$esp_src_raw" ]] || \
        die "Refusing EFI operation: --esp-mount is not a mounted filesystem: $esp_mount"
    [[ "$esp_fstype" == "vfat" ]] || \
        die "Refusing EFI operation: --esp-mount filesystem must be vfat (got: $esp_fstype)"
    [[ ",$esp_opts," == *",rw,"* ]] || \
        die "Refusing EFI operation: --esp-mount is not mounted read-write (options: $esp_opts)"

    esp_src="$(readlink -f "$esp_src_raw" 2>/dev/null || true)"
    [[ -n "$esp_src" && -b "$esp_src" ]] || \
        die "Refusing EFI operation: ESP mount source is not a block device: $esp_src_raw"

    actual_num="$(cat "/sys/class/block/$(basename "$esp_src")/partition" 2>/dev/null || true)"
    [[ "$actual_num" == "$esp_num" ]] || \
        die "Refusing EFI operation: supplied --esp-num ($esp_num) != actual ($actual_num)"

    actual_guid="$(blkid -s PARTUUID -o value "$esp_src" 2>/dev/null | tr '[:upper:]' '[:lower:]' || true)"
    [[ -n "$actual_guid" && "$actual_guid" == "${esp_guid,,}" ]] || \
        die "Refusing EFI operation: supplied --esp-guid (${esp_guid,,}) != actual ($actual_guid)"

    actual_pk="$(lsblk -dnro PKNAME "$esp_src" 2>/dev/null | head -n1 || true)"
    [[ -n "$actual_pk" ]] || \
        die "Refusing EFI operation: cannot resolve parent disk for $esp_src"
    actual_disk="$(readlink -f "/dev/$actual_pk" 2>/dev/null || true)"
    [[ -n "$actual_disk" && -b "$actual_disk" ]] || \
        die "Refusing EFI operation: parent disk is not a block device: /dev/$actual_pk"

    supplied_disk="$(readlink -f "$DISK" 2>/dev/null || echo "")"
    [[ "$supplied_disk" == "$actual_disk" ]] || \
        die "Refusing EFI operation: DISK ($DISK) != actual ESP parent disk ($actual_disk)"
    supplied_win_disk="$(readlink -f "$WINDOWS_DISK" 2>/dev/null || echo "")"
    [[ "$supplied_win_disk" == "$actual_disk" ]] || \
        die "Refusing EFI operation: WINDOWS_DISK ($WINDOWS_DISK) != actual ESP parent disk ($actual_disk)"
    export DISK="$actual_disk"
    export WINDOWS_DISK="$actual_disk"

    local plan_path="${INSTALLATION_PLAN_PATH:-/etc/libertix/installation-plan.json}"
    [[ -f "$plan_path" && ! -L "$plan_path" && -r "$plan_path" ]] || \
        die "Refusing EFI operation: required installation plan missing or symlinked: $plan_path"
    local actual_start_sectors actual_start_bytes actual_ptuuid
    actual_start_sectors="$(cat "/sys/class/block/$(basename "$esp_src")/start" 2>/dev/null || echo "")"
    [[ "$actual_start_sectors" =~ ^[0-9]+$ ]] || \
        die "Refusing EFI operation: cannot read ESP start sector for $esp_src"
    actual_start_bytes="$((actual_start_sectors * 512))"
    actual_ptuuid="$(blkid -s PTUUID -o value "$actual_disk" 2>/dev/null | tr '[:upper:]' '[:lower:]' || true)"
    [[ -n "$actual_ptuuid" ]] || \
        die "Refusing EFI operation: cannot read GPT disk PTUUID for $actual_disk"
    PLAN_PATH="$plan_path" \
    STATE_PATH="${INSTALLATION_STATE_PATH:-}" \
    GASLUX_AUTH_MODE="$auth_mode" \
    GASLUX_RUN_ID="$recovery_run_id" \
    GASLUX_ESP_NUM="$actual_num" \
    GASLUX_ESP_START="$actual_start_bytes" \
    GASLUX_DISK_PTUUID="$actual_ptuuid" \
    python3 - <<'PY' || die "Refusing EFI operation: ESP mount or disk identity does not match validated installation plan"
import json
import os

with open(os.environ["PLAN_PATH"], encoding="utf-8") as fh:
    plan = json.load(fh)
run_id = plan["runtime"]["recoveryRunId"]
if run_id != os.environ["GASLUX_RUN_ID"]:
    raise SystemExit("runtime.recoveryRunId mismatch")
boot = plan["disk"]["boot"]
if int(boot["number"]) != int(os.environ["GASLUX_ESP_NUM"]):
    raise SystemExit("disk.boot.number mismatch")
if int(boot["offsetBytes"]) != int(os.environ["GASLUX_ESP_START"]):
    raise SystemExit("disk.boot.offsetBytes mismatch")
expected_table = f"gpt:{os.environ['GASLUX_DISK_PTUUID'].lower()}"
if str(plan["disk"]["partitionTableId"]).lower() != expected_table:
    raise SystemExit("disk.partitionTableId mismatch")
if os.environ.get("GASLUX_AUTH_MODE") == "tx":
    state_path = os.environ.get("STATE_PATH") or ""
    with open(state_path, encoding="utf-8") as sfh:
        state = json.load(sfh)
    if state.get("planId") != plan.get("planId"):
        raise SystemExit("installation-state planId does not match installation plan")
    if state.get("status") != "running":
        raise SystemExit("installation-state status must be running")
    if state.get("activeStep") != "target.bootloader-installed":
        raise SystemExit("installation-state activeStep must be target.bootloader-installed")
    completed = set(state.get("completedSteps") or [])
    for required_step in ("live.distribution-extracted", "target.system-configured"):
        if required_step not in completed:
            raise SystemExit(f"installation-state missing completed step: {required_step}")
    dist = plan.get("distribution") or {}
    if str(dist.get("id") or "").lower() != "nobara":
        raise SystemExit("distribution.id must be nobara for authorized Nobara EFI transaction")
    if bool(plan["runtime"].get("secureBootEnabled", False)):
        allowed = {str(a) for a in (dist.get("secureBootMicrosoftAuthorities") or [])}
        trusted = {str(a) for a in (plan["runtime"].get("trustedMicrosoftUefiAuthorities") or [])}
        if not allowed or not (allowed & trusted):
            raise SystemExit("Secure Boot is enabled without compatible Nobara Microsoft UEFI authority")
PY
}

verify_esp_mount_and_disk_identity

efi_dir="$esp_mount/EFI/Libertix"
if [[ "$action" == "rollback" ]]; then
    [[ -d "$efi_dir" && ! -L "$efi_dir" && -f "$efi_dir/.libertix-owner" && ! -L "$efi_dir/.libertix-owner" ]] || \
        die "Refusing rollback: owned EFI/Libertix marker is missing"
    for win_parent in \
        "$esp_mount/EFI" \
        "$esp_mount/EFI/Microsoft" \
        "$esp_mount/EFI/Microsoft/Boot"; do
        [[ -d "$win_parent" && ! -L "$win_parent" ]] || \
            die "Refusing rollback: Windows EFI directory missing or symlinked: $win_parent"
    done
    win_bootmgfw="$esp_mount/EFI/Microsoft/Boot/bootmgfw.efi"
    win_bcd="$esp_mount/EFI/Microsoft/Boot/BCD"
    [[ -f "$win_bootmgfw" && -s "$win_bootmgfw" && ! -L "$win_bootmgfw" ]] || \
        die "Refusing rollback: Windows Boot Manager binary missing or empty on ESP"
    [[ -f "$win_bcd" && -s "$win_bcd" && ! -L "$win_bcd" ]] || \
        die "Refusing rollback: Windows BCD store missing or empty on ESP"
    win_bootmgfw_sha_before="$(sha256sum -- "$win_bootmgfw" | awk '{print $1}')"
    win_bcd_sha_before="$(sha256sum -- "$win_bcd" | awk '{print $1}')"
    owner_text="$(cat "$efi_dir/.libertix-owner")"
    # Strictly read-only ownership validation BEFORE any NVRAM mutation.
    nvram_snapshot="$(efibootmgr -v 2>/dev/null)" || \
        die "Refusing rollback: efibootmgr -v failed"
    rollback_bootnum="$(
        PYTHONPATH="$SCRIPT_DIR" \
        GASLUX_RUN_ID="$recovery_run_id" \
        GASLUX_ESP_NUM="$esp_num" \
        GASLUX_ESP_GUID="$esp_guid" \
        GASLUX_NVRAM_TEXT="$nvram_snapshot" \
        GASLUX_OWNER_TEXT="$owner_text" \
        python3 - <<'PY'
import os
from gaslux_nobara_calamares_adapter import plan_nobara_rollback

plan = plan_nobara_rollback(
    efibootmgr_verbose_output=os.environ["GASLUX_NVRAM_TEXT"],
    recovery_run_id=os.environ["GASLUX_RUN_ID"],
    esp_partition_number=int(os.environ["GASLUX_ESP_NUM"]),
    esp_partition_guid=os.environ["GASLUX_ESP_GUID"],
    owner_marker_text=os.environ["GASLUX_OWNER_TEXT"],
    require_windows_entry=False,
)
print(plan["deleteOwnedBootNum"], end="")
PY
    )" || die "Nobara rollback ownership validation failed"
    # Only after full ownership proof may we repair a missing Windows Boot Manager entry.
    ensure_windows_bootentry_for_current_esp_or_die "$esp_num" "$esp_guid"
    nvram_snapshot="$(efibootmgr -v 2>/dev/null)" || \
        die "Refusing rollback: efibootmgr -v failed after Windows entry check"
    rollback_plan_line="$(
        PYTHONPATH="$SCRIPT_DIR" \
        GASLUX_RUN_ID="$recovery_run_id" \
        GASLUX_ESP_NUM="$esp_num" \
        GASLUX_ESP_GUID="$esp_guid" \
        GASLUX_NVRAM_TEXT="$nvram_snapshot" \
        GASLUX_OWNER_TEXT="$owner_text" \
        python3 - <<'PY'
import os
from gaslux_nobara_calamares_adapter import (
    _parse_boot_next,
    _parse_boot_order,
    compute_restored_boot_order,
    plan_nobara_rollback,
)

nvram_text = os.environ["GASLUX_NVRAM_TEXT"]
plan = plan_nobara_rollback(
    efibootmgr_verbose_output=nvram_text,
    recovery_run_id=os.environ["GASLUX_RUN_ID"],
    esp_partition_number=int(os.environ["GASLUX_ESP_NUM"]),
    esp_partition_guid=os.environ["GASLUX_ESP_GUID"],
    owner_marker_text=os.environ["GASLUX_OWNER_TEXT"],
)
current_order = _parse_boot_order(nvram_text, require_present=True)
restored_order = compute_restored_boot_order(
    current_order,
    remove_bootnums={plan["deleteOwnedBootNum"]},
    windows_bootnum=plan["restoreWindowsBootNum"],
)
boot_next = _parse_boot_next(nvram_text) or ""
print(f"{plan['deleteOwnedBootNum']}|{','.join(restored_order)}|{boot_next}", end="")
PY
    )" || die "Nobara rollback Windows entry or BootOrder verification failed"
    IFS='|' read -r rollback_bootnum restored_boot_order current_boot_next <<< "$rollback_plan_line"
    [[ -n "$rollback_bootnum" && -n "$restored_boot_order" ]] || \
        die "Nobara rollback produced an empty bootnum or BootOrder"
    efibootmgr -b "$rollback_bootnum" -B || die "Failed to delete owned Libertix boot entry"
    if [[ -n "$current_boot_next" && "${current_boot_next^^}" == "${rollback_bootnum^^}" ]]; then
        efibootmgr -N || die "Failed to clear owned UEFI BootNext"
    fi
    efibootmgr -o "$restored_boot_order" || \
        die "Failed to restore Windows Boot Manager first in BootOrder"
    rm -rf "$efi_dir" || die "Failed to remove owned EFI/Libertix directory"
    remove_owned_temporary_efi_files "$esp_mount" || \
        die "temporary EFI/LibertixInstaller cleanup could not be verified"
    temp_efi_dir="$esp_mount/EFI/LibertixInstaller"
    [[ ! -e "$efi_dir" && ! -L "$efi_dir" ]] || \
        die "Owned EFI/Libertix directory or symlink still exists after rollback"
    [[ ! -e "$temp_efi_dir" && ! -L "$temp_efi_dir" ]] || \
        die "Temporary EFI/LibertixInstaller directory or symlink still exists after rollback"
    owned_efi_dir_exists="False"
    [[ -e "$efi_dir" || -L "$efi_dir" ]] && owned_efi_dir_exists="True"
    temp_efi_dir_exists="False"
    [[ -e "$temp_efi_dir" || -L "$temp_efi_dir" ]] && temp_efi_dir_exists="True"
    win_bootmgfw_sha_after="$(sha256sum -- "$win_bootmgfw" | awk '{print $1}')"
    win_bcd_sha_after="$(sha256sum -- "$win_bcd" | awk '{print $1}')"
    [[ "$win_bootmgfw_sha_after" == "$win_bootmgfw_sha_before" ]] || \
        die "Windows Boot Manager binary changed during rollback"
    [[ "$win_bcd_sha_after" == "$win_bcd_sha_before" ]] || \
        die "Windows BCD store changed during rollback"
    post_nvram_snapshot="$(efibootmgr -v 2>/dev/null)" || \
        die "Refusing rollback completion: post-rollback efibootmgr -v failed"
    PYTHONPATH="$SCRIPT_DIR" \
    GASLUX_DELETED_BOOTNUM="$rollback_bootnum" \
    GASLUX_ESP_NUM="$esp_num" \
    GASLUX_ESP_GUID="$esp_guid" \
    GASLUX_NVRAM_TEXT="$post_nvram_snapshot" \
    GASLUX_OWNED_EFI_EXISTS="$owned_efi_dir_exists" \
    GASLUX_TEMP_EFI_EXISTS="$temp_efi_dir_exists" \
    GASLUX_BOOTMGFW_BEFORE="$win_bootmgfw_sha_before" \
    GASLUX_BOOTMGFW_AFTER="$win_bootmgfw_sha_after" \
    GASLUX_BCD_BEFORE="$win_bcd_sha_before" \
    GASLUX_BCD_AFTER="$win_bcd_sha_after" \
    python3 - <<'PY' || die "Nobara post-rollback ESP/NVRAM verification failed"
import os
from gaslux_nobara_calamares_adapter import verify_nobara_esp_nvram_rollback

verify_nobara_esp_nvram_rollback(
    efibootmgr_verbose_output=os.environ["GASLUX_NVRAM_TEXT"],
    deleted_owned_bootnum=os.environ["GASLUX_DELETED_BOOTNUM"],
    esp_partition_number=int(os.environ["GASLUX_ESP_NUM"]),
    esp_partition_guid=os.environ["GASLUX_ESP_GUID"],
    owned_efi_dir_exists=(os.environ["GASLUX_OWNED_EFI_EXISTS"] == "True"),
    temp_efi_dir_exists=(os.environ["GASLUX_TEMP_EFI_EXISTS"] == "True"),
    windows_bootmgfw_sha256_before=os.environ["GASLUX_BOOTMGFW_BEFORE"],
    windows_bootmgfw_sha256_after=os.environ["GASLUX_BOOTMGFW_AFTER"],
    windows_bcd_sha256_before=os.environ["GASLUX_BCD_BEFORE"],
    windows_bcd_sha256_after=os.environ["GASLUX_BCD_AFTER"],
)
PY
    sync
    exit 0
fi

if [[ -L "$efi_dir" ]]; then
    die "EFI/Libertix must not be a symlink"
fi
if [[ -e "$efi_dir" ]]; then
    [[ -d "$efi_dir" && -f "$efi_dir/.libertix-owner" && ! -L "$efi_dir/.libertix-owner" ]] || \
        die "EFI/Libertix exists without an ownership marker"
    existing_owner_text="$(cat "$efi_dir/.libertix-owner")"
    PYTHONPATH="$SCRIPT_DIR" \
    GASLUX_RUN_ID="$recovery_run_id" \
    GASLUX_ESP_NUM="$esp_num" \
    GASLUX_ESP_GUID="$esp_guid" \
    GASLUX_NVRAM_TEXT="$nvram_snapshot" \
    GASLUX_OWNER_TEXT="$existing_owner_text" \
    python3 - <<'PY' || die "Existing EFI/Libertix ownership marker failed strict validation"
import os
from gaslux_nobara_calamares_adapter import plan_nobara_rollback

plan_nobara_rollback(
    efibootmgr_verbose_output=os.environ["GASLUX_NVRAM_TEXT"],
    recovery_run_id=os.environ["GASLUX_RUN_ID"],
    esp_partition_number=int(os.environ["GASLUX_ESP_NUM"]),
    esp_partition_guid=os.environ["GASLUX_ESP_GUID"],
    owner_marker_text=os.environ["GASLUX_OWNER_TEXT"],
    require_windows_entry=False,
)
PY
fi

if [[ -n "$efi_stage_dir" ]]; then
    [[ -d "$efi_stage_dir" && ! -L "$efi_stage_dir" ]] || die "Invalid --efi-stage-dir"
    [[ -s "$efi_stage_dir/shimx64.efi" && ! -L "$efi_stage_dir/shimx64.efi" ]] || \
        die "Staged shimx64.efi missing"
    [[ -s "$efi_stage_dir/grubx64.efi" && ! -L "$efi_stage_dir/grubx64.efi" ]] || \
        die "Staged grubx64.efi missing"
fi

mkdir -p "$efi_dir"
printf '%s\n' "$recovery_run_id" > "$efi_dir/.libertix-owner"

if [[ -n "$efi_stage_dir" ]]; then
    install -m 0644 "$efi_stage_dir/shimx64.efi" "$efi_dir/shimx64.efi"
    install -m 0644 "$efi_stage_dir/grubx64.efi" "$efi_dir/grubx64.efi"
    if [[ -s "$efi_stage_dir/mmx64.efi" && ! -L "$efi_stage_dir/mmx64.efi" ]]; then
        install -m 0644 "$efi_stage_dir/mmx64.efi" "$efi_dir/mmx64.efi"
    fi
fi

# Write the validated root-UUID GRUB stub strictly inside the transaction-owned dir.
printf '%s\n' "$stub_cfg" > "$efi_dir/grub.cfg"
sync

export RECOVERY_RUN_ID="$recovery_run_id"
export DISK="${DISK:-}"
export WINDOWS_DISK="${WINDOWS_DISK:-$DISK}"

ensure_windows_bootentry_for_current_esp_or_die "$esp_num" "$esp_guid"
LIBERTIX_FINAL_BOOTNUM=""
if ! set_libertix_bootentry_first_or_die "$esp_num" "$esp_guid"; then
    [[ -n "$WINDOWS_DISK" ]] || die "WINDOWS_DISK is required to register the owned UEFI entry"
    efibootmgr -c -d "$WINDOWS_DISK" -p "$esp_num" \
        -L "$LIBERTIX_BOOT_DESCRIPTION" -l "$LIBERTIX_BOOT_LOADER"
    set_libertix_bootentry_first_or_die "$esp_num" "$esp_guid" || \
        die "failed to put the owned Libertix entry first in BootOrder"
fi
[[ -n "$LIBERTIX_FINAL_BOOTNUM" ]] || die "final owned UEFI boot number is missing"

printf '%s\n%s\n%s\n%s\n%s\n' \
    "$recovery_run_id" \
    "$LIBERTIX_FINAL_BOOTNUM" \
    "$esp_num" \
    "${esp_guid,,}" \
    "$LIBERTIX_BOOT_LOADER" > "$efi_dir/.libertix-owner"

# Clear any stale one-shot BootNext left behind by the live environment.
efibootmgr -N >/dev/null 2>&1 || true
remove_owned_temporary_efi_files "$esp_mount" || \
    die "temporary EFI/LibertixInstaller cleanup could not be verified"
sync
