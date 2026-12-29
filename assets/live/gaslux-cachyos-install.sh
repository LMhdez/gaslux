#!/bin/bash
set -Eeuo pipefail

# CachyOS UEFI/GPT native pacstrap installation backend for Gaslux.
#
# Reuses Gaslux's disk/partition/ESP ownership, verified transaction state,
# gaslux_cachyos_pacman_policy.py, and recovered native CachyOS helpers
# (cachyos-stage-target.sh and cachyos-uefi-config.py from PR #248).
#
# CACHY-761-01..05 guarantees:
# - Preserves disposable-VM lab authorization until production authorization exists.
# - Verifies genuine CachyOS Archiso host environment (never Debian mini-ISO).
# - Avoids Python pipe/heredoc stdin collision by staging UEFI config JSON to a file.
# - Reuses gaslux_cachyos_pacman_policy.verify_siglevel_tokens before pacstrap.
# - Owns /boot/efi/EFI/Gaslux-CachyOS/.gaslux-owner, runs grub-install --no-nvram,
#   preserves Windows bootmgfw.efi byte-for-byte, and supports owned EFI rollback.

readonly CACHYOS_LIB_DIR="${GASLUX_LIB_DIR:-/usr/local/lib/libertix}"
readonly CACHYOS_STAGE_SH="${GASLUX_CACHYOS_STAGE_SH:-$CACHYOS_LIB_DIR/cachyos-stage-target.sh}"
readonly CACHYOS_UEFI_CFG_PY="${GASLUX_CACHYOS_UEFI_CFG_PY:-$CACHYOS_LIB_DIR/cachyos-uefi-config.py}"
readonly CACHYOS_EFI_OWNER_DIR="/mnt/target/boot/efi/EFI/Gaslux-CachyOS"
readonly CACHYOS_EFI_OWNER_MARKER="$CACHYOS_EFI_OWNER_DIR/.gaslux-owner"
readonly CACHYOS_BOOT_DESC="Gaslux-CachyOS"
readonly CACHYOS_BOOT_LOADER='\EFI\Gaslux-CachyOS\grubx64.efi'

die() { printf '%s\n' "GASLUX_CACHYOS_ERROR: $*" >&2; exit 1; }

verify_cachyos_lab_authorization_or_die() {
    # CACHY-761-01: keep lab gate strictly intact until equivalent production tx auth exists.
    [ "${GASLUX_DISPOSABLE_VM:-}" = "I_ACCEPT_DISPOSABLE_VM_ONLY" ] || \
        die "CachyOS native execution requires GASLUX_DISPOSABLE_VM=I_ACCEPT_DISPOSABLE_VM_ONLY"
    command -v systemd-detect-virt >/dev/null 2>&1 || \
        die "Cannot verify virtualization environment (systemd-detect-virt missing)"
    case "$(systemd-detect-virt --vm 2>/dev/null || true)" in
        kvm|qemu) ;;
        *) die "Refusing CachyOS native execution outside QEMU/KVM disposable VM" ;;
    esac
}

verify_cachyos_archiso_host_or_die() {
    # CACHY-761-02: packaging pacstrap scripts into a Debian mini-ISO is insufficient.
    [ -r /etc/os-release ] || die "Missing /etc/os-release; authenticated CachyOS Archiso host required"
    grep -qxE 'ID="?cachyos"?' /etc/os-release || \
        die "Current host is not CachyOS Archiso (ID!=cachyos); refusing Debian mini-ISO fallback"
    grep -qxE 'ID_LIKE="?arch"?' /etc/os-release || \
        die "Current host lacks ID_LIKE=arch"
    grep -qxE 'IMAGE_ID="?cachyos"?' /etc/os-release || \
        die "Current host lacks IMAGE_ID=cachyos"
    command -v pacstrap >/dev/null 2>&1 || \
        die "pacstrap is required; copying the Archiso live root is forbidden"
    command -v pacman-conf >/dev/null 2>&1 || \
        die "pacman-conf is required to enforce gaslux_cachyos_pacman_policy.py"
}

verify_cachyos_pacman_policy_or_die() {
    # CACHY-761-04: reuse existing gaslux_cachyos_pacman_policy before pacstrap.
    PYTHONPATH="$CACHYOS_LIB_DIR" python3 - <<'PY' || die "CachyOS pacman SigLevel policy rejected"
import subprocess
from gaslux_cachyos_pacman_policy import verify_siglevel_tokens

for section in ("core", "extra", "cachyos"):
    siglevel = subprocess.check_output(
        ["pacman-conf", "--repo", section, "SigLevel"],
        text=True,
    ).strip()
    verify_siglevel_tokens(siglevel, label=f"repo:{section}")
PY
}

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

render_cachyos_uefi_configs_from_json_file() {
    # CACHY-761-03: avoid pipe + heredoc stdin collision by reading output from a file argument.
    local cfg_json="$1"
    local uefi_out_json="$2"
    local target_root="${3:-/mnt/target}"

    python3 "$CACHYOS_UEFI_CFG_PY" "$cfg_json" > "$uefi_out_json"
    python3 - "$uefi_out_json" "$target_root" <<'PY'
import json
import sys
from pathlib import Path

payload = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
if not payload.get("ok"):
    raise SystemExit(payload.get("error") or "cachyos-uefi-config failed")
target = Path(sys.argv[2])
(target / "etc").mkdir(parents=True, exist_ok=True)
(target / "etc" / "fstab").write_text(payload["fstab"], encoding="utf-8")
(target / "etc" / "default").mkdir(parents=True, exist_ok=True)
(target / "etc" / "default" / "grub").write_text(payload["grubDefaults"], encoding="utf-8")
custom = target / "etc" / "grub.d" / "40_custom"
custom.parent.mkdir(parents=True, exist_ok=True)
custom.write_text("#!/bin/sh\nexec tail -n +3 $0\n" + payload["windowsGrubEntry"], encoding="utf-8")
custom.chmod(0o755)
PY
}

rollback_cachyos_efi_or_die() {
    local expected_run_id="${1:-${RECOVERY_RUN_ID:-}}"
    local win_bootmgfw="/mnt/target/boot/efi/EFI/Microsoft/Boot/bootmgfw.efi"
    local win_sha_before win_sha_after

    [ -n "$expected_run_id" ] || die "rollback requires recovery run ID"
    [ -d "$CACHYOS_EFI_OWNER_DIR" ] && [ ! -L "$CACHYOS_EFI_OWNER_DIR" ] || return 0
    [ -f "$CACHYOS_EFI_OWNER_MARKER" ] && [ ! -L "$CACHYOS_EFI_OWNER_MARKER" ] || \
        die "Refusing CachyOS EFI rollback: missing .gaslux-owner marker"
    [ "$(head -n1 "$CACHYOS_EFI_OWNER_MARKER")" = "$expected_run_id" ] || \
        die "Refusing CachyOS EFI rollback: owner marker mismatch"

    win_sha_before="$(sha256sum -- "$win_bootmgfw" | awk '{print $1}')"
    rm -rf -- "$CACHYOS_EFI_OWNER_DIR"
    win_sha_after="$(sha256sum -- "$win_bootmgfw" | awk '{print $1}')"
    [ "$win_sha_before" = "$win_sha_after" ] || \
        die "Windows Boot Manager changed during CachyOS EFI rollback"
}

install_cachyos_target_and_bootloader_or_die() {
    local root_uuid esp_part esp_num esp_uuid win_bootmgfw win_sha_before win_sha_after
    local secret_file cfg_json uefi_out_json

    verify_cachyos_lab_authorization_or_die
    verify_cachyos_archiso_host_or_die
    [ "${LIBERTIX_FIRMWARE_MODE:-}" = "uefi" ] || \
        die "CachyOS native pacstrap backend currently supports UEFI/GPT only"
    [ "${SECURE_BOOT_ENABLED:-false}" = "false" ] || \
        die "CachyOS native backend refuses installation while Secure Boot is enabled"
    [ -f "$CACHYOS_STAGE_SH" ] || die "Missing CachyOS stage helper: $CACHYOS_STAGE_SH"
    [ -f "$CACHYOS_UEFI_CFG_PY" ] || die "Missing CachyOS UEFI config helper: $CACHYOS_UEFI_CFG_PY"

    verify_cachyos_pacman_policy_or_die
    verify_cachyos_transaction_state_or_die "live.distribution-extracted"

    root_uuid="$(blkid -s UUID -o value "$NEW_PART" 2>/dev/null || true)"
    [ -n "$root_uuid" ] || die "CachyOS root ext4 UUID is missing"
    esp_part="$(find_esp_partition || true)"
    [ -n "$esp_part" ] && [ -b "$esp_part" ] || die "UEFI ESP not found for CachyOS"
    esp_num="$(partition_number "$esp_part")"
    esp_uuid="$(blkid -s UUID -o value "$esp_part" 2>/dev/null | tr '[:lower:]' '[:upper:]' || true)"
    [ -n "$esp_uuid" ] || die "UEFI ESP UUID is missing"

    secret_file="$(mktemp /run/gaslux-cachyos-hash-XXXXXX)"
    cfg_json="$(mktemp /run/gaslux-cachyos-uefi-XXXXXX.json)"
    uefi_out_json="$(mktemp /run/gaslux-cachyos-uefi-out-XXXXXX.json)"
    trap 'rm -f -- "$secret_file" "$cfg_json" "$uefi_out_json"' RETURN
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
    win_sha_before="$(sha256sum -- "$win_bootmgfw" | awk '{print $1}')"

    PLAN_OUT="$cfg_json" \
    RUN_ID="$RECOVERY_RUN_ID" \
    ROOT_UUID="$root_uuid" \
    ESP_UUID="$esp_uuid" \
    WIN_SHA="$win_sha_before" \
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
    render_cachyos_uefi_configs_from_json_file "$cfg_json" "$uefi_out_json" /mnt/target
    complete_installation_state_step "target.system-configured"

    # CACHY-761-05: own EFI/Gaslux-CachyOS explicitly, keep --no-nvram on grub-install,
    # preserve Windows bootmgfw.efi, and register owned NVRAM entry separately.
    start_installation_state_step "target.bootloader-installed"
    verify_cachyos_transaction_state_or_die "target.bootloader-installed"
    if [ -L "$CACHYOS_EFI_OWNER_DIR" ]; then
        die "Refusing CachyOS EFI install: $CACHYOS_EFI_OWNER_DIR must not be a symlink"
    fi
    if [ -e "$CACHYOS_EFI_OWNER_DIR" ]; then
        [ -f "$CACHYOS_EFI_OWNER_MARKER" ] && [ ! -L "$CACHYOS_EFI_OWNER_MARKER" ] && \
            [ "$(head -n1 "$CACHYOS_EFI_OWNER_MARKER")" = "$RECOVERY_RUN_ID" ] || \
            die "Refusing to overwrite unowned $CACHYOS_EFI_OWNER_DIR"
    fi
    BOOTLOADER_WRITE_STARTED=true
    mkdir -p "$CACHYOS_EFI_OWNER_DIR"
    printf '%s\n' "$RECOVERY_RUN_ID" > "$CACHYOS_EFI_OWNER_MARKER"
    run_logged arch-chroot /mnt/target grub-install \
        --target=x86_64-efi \
        --efi-directory=/boot/efi \
        --bootloader-id="$CACHYOS_BOOT_DESC" \
        --no-nvram \
        --recheck
    run_logged arch-chroot /mnt/target grub-mkconfig -o /boot/grub/grub.cfg
    win_sha_after="$(sha256sum -- "$win_bootmgfw" | awk '{print $1}')"
    [ "$win_sha_before" = "$win_sha_after" ] || \
        die "Windows Boot Manager binary changed during CachyOS GRUB install"
    run_logged efibootmgr -c -d "$WINDOWS_DISK" -p "$esp_num" \
        -L "$CACHYOS_BOOT_DESC" -l "$CACHYOS_BOOT_LOADER"
    sync
    complete_installation_state_step "target.bootloader-installed"
}
