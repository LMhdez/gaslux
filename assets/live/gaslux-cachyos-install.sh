#!/bin/bash
set -Eeuo pipefail

# CachyOS UEFI/GPT native pacstrap installation backend for Gaslux.
#
# Reuses Gaslux's disk/partition/ESP ownership and verified transaction state
# alongside the recovered native CachyOS helpers (cachyos-stage-target.sh and
# cachyos-uefi-config.py from PR #248). Never copies the Archiso live root and
# refuses to mutate disks or NVRAM when Secure Boot is enabled or when the
# verified installation-state ledger does not match the active transaction.

readonly CACHYOS_LIB_DIR="${GASLUX_LIB_DIR:-/usr/local/lib/libertix}"
readonly CACHYOS_STAGE_SH="${GASLUX_CACHYOS_STAGE_SH:-$CACHYOS_LIB_DIR/cachyos-stage-target.sh}"
readonly CACHYOS_UEFI_CFG_PY="${GASLUX_CACHYOS_UEFI_CFG_PY:-$CACHYOS_LIB_DIR/cachyos-uefi-config.py}"

die() { printf '%s\n' "GASLUX_CACHYOS_ERROR: $*" >&2; exit 1; }

verify_cachyos_transaction_state_or_die() {
    local expected_step="$1"
    local plan_path="${INSTALLATION_PLAN_PATH:-}"
    local state_path="${INSTALLATION_STATE_PATH:-}"

    [ -n "$plan_path" ] && [ -f "$plan_path" ] && [ ! -L "$plan_path" ] && [ -r "$plan_path" ] || \
        die "Verified INSTALLATION_PLAN_PATH is required for CachyOS native install"
    [ -n "$state_path" ] && [ -f "$state_path" ] && [ ! -L "$state_path" ] && [ -r "$state_path" ] || \
        die "Verified INSTALLATION_STATE_PATH is required for CachyOS native install"

    PLAN_PATH="$plan_path" \
    STATE_PATH="$state_path" \
    EXPECTED_STEP="$expected_step" \
    EXPECTED_RUN_ID="${RECOVERY_RUN_ID:-}" \
    python3 - <<'PY' || die "CachyOS transaction state verification failed"
import json
import os

with open(os.environ["PLAN_PATH"], encoding="utf-8") as pfh:
    plan = json.load(pfh)
with open(os.environ["STATE_PATH"], encoding="utf-8") as sfh:
    state = json.load(sfh)

if state.get("planId") != plan.get("planId"):
    raise SystemExit("installation-state planId does not match installation plan")
if state.get("status") != "running":
    raise SystemExit("installation-state status must be running")
if state.get("activeStep") != os.environ["EXPECTED_STEP"]:
    raise SystemExit(f"installation-state activeStep must be {os.environ['EXPECTED_STEP']}")
if plan["runtime"].get("recoveryRunId") != os.environ["EXPECTED_RUN_ID"]:
    raise SystemExit("runtime.recoveryRunId mismatch")
dist = plan.get("distribution") or {}
if str(dist.get("id") or "").lower() != "cachyos":
    raise SystemExit("distribution.id must be cachyos")
if bool(plan["runtime"].get("secureBootEnabled", False)):
    raise SystemExit("CachyOS native backend requires Secure Boot disabled")
PY
}

install_cachyos_target_and_bootloader_or_die() {
    local root_uuid esp_part esp_uuid win_bootmgfw win_bootmgfw_sha secret_file cfg_json

    [ "${LIBERTIX_FIRMWARE_MODE:-}" = "uefi" ] || \
        die "CachyOS native pacstrap backend currently supports UEFI/GPT only"
    [ "${SECURE_BOOT_ENABLED:-false}" = "false" ] || \
        die "CachyOS native backend refuses installation while Secure Boot is enabled"
    [ -x "$CACHYOS_STAGE_SH" ] || [ -f "$CACHYOS_STAGE_SH" ] || \
        die "Missing CachyOS stage helper: $CACHYOS_STAGE_SH"
    [ -f "$CACHYOS_UEFI_CFG_PY" ] || \
        die "Missing CachyOS UEFI config helper: $CACHYOS_UEFI_CFG_PY"

    # Never fall back to copying the Archiso live root.
    command -v pacstrap >/dev/null 2>&1 || \
        die "pacstrap is required; copying the Archiso live root is forbidden"

    verify_cachyos_transaction_state_or_die "live.distribution-extracted"

    root_uuid="$(blkid -s UUID -o value "$NEW_PART" 2>/dev/null || true)"
    [ -n "$root_uuid" ] || die "CachyOS root ext4 UUID is missing"
    esp_part="$(find_esp_partition || true)"
    [ -n "$esp_part" ] && [ -b "$esp_part" ] || die "UEFI ESP not found for CachyOS"
    esp_uuid="$(blkid -s UUID -o value "$esp_part" 2>/dev/null | tr '[:lower:]' '[:upper:]' || true)"
    [ -n "$esp_uuid" ] || die "UEFI ESP UUID is missing"

    secret_file="$(mktemp /run/gaslux-cachyos-hash-XXXXXX)"
    trap 'rm -f -- "$secret_file"' RETURN
    chmod 0600 "$secret_file"
    printf '%s\n' "$PASSWORD_HASH" > "$secret_file"
    printf '%s\n' "$RECOVERY_RUN_ID" > /mnt/target/.libertix-stage-owner

    # Execute native pacstrap + signed CachyOS repo preservation + mkinitcpio -P.
    bash "$CACHYOS_STAGE_SH" --install \
        "$USERNAME" \
        "$COMPUTER_NAME" \
        "${SYSTEM_LANG:-en_US.UTF-8}" \
        "${TIMEZONE:-UTC}" \
        "$secret_file" \
        "$RECOVERY_RUN_ID" \
        "$root_uuid"

    complete_installation_state_step "live.distribution-extracted"
    start_installation_state_step "target.system-configured"
    verify_cachyos_transaction_state_or_die "target.system-configured"

    mkdir -p /mnt/target/boot/efi
    mountpoint -q /mnt/target/boot/efi || run_logged mount -t vfat "$esp_part" /mnt/target/boot/efi
    win_bootmgfw="/mnt/target/boot/efi/EFI/Microsoft/Boot/bootmgfw.efi"
    [ -f "$win_bootmgfw" ] && [ ! -L "$win_bootmgfw" ] || \
        die "Windows Boot Manager binary missing on ESP"
    win_bootmgfw_sha="$(sha256sum -- "$win_bootmgfw" | awk '{print $1}')"

    cfg_json="$(mktemp /run/gaslux-cachyos-uefi-XXXXXX.json)"
    PLAN_OUT="$cfg_json" \
    RUN_ID="$RECOVERY_RUN_ID" \
    ROOT_UUID="$root_uuid" \
    ESP_UUID="$esp_uuid" \
    WIN_SHA="$win_bootmgfw_sha" \
    LINUX_LABEL="${GRUB_DISPLAY_NAME:-CachyOS}" \
    python3 - <<'PY'
import json
import os
with open(os.environ["PLAN_OUT"], "w", encoding="utf-8") as fh:
    json.dump({
        "version": 1,
        "firmware": "uefi",
        "secureBootEnabled": False,
        "runId": os.environ["RUN_ID"],
        "rootUuid": os.environ["ROOT_UUID"],
        "espUuid": os.environ["ESP_UUID"],
        "windowsBootUuid": os.environ["ESP_UUID"],
        "windowsBootManagerSha256": os.environ["WIN_SHA"],
        "linuxLabel": os.environ["LINUX_LABEL"],
        "grubResolution": "1920x1080",
    }, fh)
PY
    python3 "$CACHYOS_UEFI_CFG_PY" "$cfg_json" | \
    python3 - <<'PY'
import json
import sys
from pathlib import Path

payload = json.load(sys.stdin)
if not payload.get("ok"):
    raise SystemExit(payload.get("error") or "cachyos-uefi-config failed")
Path("/mnt/target/etc/fstab").write_text(payload["fstab"], encoding="utf-8")
Path("/mnt/target/etc/default/grub").write_text(payload["grubDefaults"], encoding="utf-8")
custom = Path("/mnt/target/etc/grub.d/40_custom")
custom.parent.mkdir(parents=True, exist_ok=True)
custom.write_text("#!/bin/sh\nexec tail -n +3 $0\n" + payload["windowsGrubEntry"], encoding="utf-8")
custom.chmod(0o755)
PY
    rm -f -- "$cfg_json"
    complete_installation_state_step "target.system-configured"

    start_installation_state_step "target.bootloader-installed"
    verify_cachyos_transaction_state_or_die "target.bootloader-installed"
    BOOTLOADER_WRITE_STARTED=true
    run_logged arch-chroot /mnt/target grub-install \
        --target=x86_64-efi \
        --efi-directory=/boot/efi \
        --bootloader-id=Gaslux-CachyOS \
        --recheck
    run_logged arch-chroot /mnt/target grub-mkconfig -o /boot/grub/grub.cfg
    complete_installation_state_step "target.bootloader-installed"
}
