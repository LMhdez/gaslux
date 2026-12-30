#!/bin/bash
set -Eeuo pipefail

# Bazzite Fedora Atomic (bootc/OSTree) UEFI/GPT Btrfs installation backend for Gaslux.
#
# Reuses gaslux_bazzite_bootc_adapter.py:
# - Hard UEFI/GPT-only, Secure Boot OFF, Btrfs root (never Debian ext4).
# - Dedicated Linux ESP (replace_mode='none'); never touches Windows ESP.
# - Uses `bootc install to-filesystem` (never `to-disk` or `to-existing-root`).
# - Keeps deployment rollback (`bootc rollback`) distinct from owned uninstall.

readonly BAZZITE_LIB_DIR="${GASLUX_LIB_DIR:-/usr/local/lib/libertix}"
readonly BAZZITE_TARGET_ROOT="/mnt/bazzite-target"
readonly BAZZITE_ESP_MOUNT="$BAZZITE_TARGET_ROOT/boot/efi"
readonly BAZZITE_BOOT_DESC="Gaslux-Bazzite"

die() { printf '%s\n' "GASLUX_BAZZITE_ERROR: $*" >&2; exit 1; }

verify_bazzite_lab_authorization_or_die() {
    [ "${GASLUX_DISPOSABLE_VM:-}" = "I_ACCEPT_DISPOSABLE_VM_ONLY" ] || \
        die "Bazzite native execution requires GASLUX_DISPOSABLE_VM=I_ACCEPT_DISPOSABLE_VM_ONLY"
<<<<<<< HEAD
=======
}

verify_bazzite_bootc_binary_or_die() {
>>>>>>> origin/main
    command -v bootc >/dev/null 2>&1 || die "bootc binary is required for Bazzite atomic deployment"
}

verify_bazzite_btrfs_and_policy_or_die() {
    local image_digest="$1"
    local approved_disk_guid="$2"
    local selected_disk_guid="$3"
    local win_esp_partuuid="$4"
    local linux_esp_partuuid="$5"

    [ "${LIBERTIX_FIRMWARE_MODE:-}" = "uefi" ] || die "Bazzite supports UEFI/GPT only"
    [ "${SECURE_BOOT_ENABLED:-false}" = "false" ] || die "Bazzite requires Secure Boot disabled"
    [ "$(findmnt -rn -M "$BAZZITE_TARGET_ROOT" -o FSTYPE 2>/dev/null || true)" = "btrfs" ] || \
        die "Bazzite target root must be Btrfs (Debian ext4 single-root model forbidden)"

    PYTHONPATH="$BAZZITE_LIB_DIR" \
    TX_ID="$RECOVERY_RUN_ID" \
    IMG_DIGEST="$image_digest" \
    APP_DISK="$approved_disk_guid" \
    SEL_DISK="$selected_disk_guid" \
    WIN_ESP="$win_esp_partuuid" \
    LINUX_ESP="$linux_esp_partuuid" \
    python3 - <<'PY' || die "Bazzite bootc policy rejected"
import os
from gaslux_bazzite_bootc_adapter import (
    validate_bazzite_bootc_plan,
    validate_bazzite_esp_policy,
)

validate_bazzite_bootc_plan("uefi", "gpt", os.environ["IMG_DIGEST"])
validate_bazzite_esp_policy(
    firmware="uefi",
    partition_table="gpt",
    secure_boot_enabled=False,
    transaction_id=os.environ["TX_ID"],
    plan_transaction_id=os.environ["TX_ID"],
    approved_disk_guid=os.environ["APP_DISK"],
    selected_disk_guid=os.environ["SEL_DISK"],
    windows_esp_partuuid=os.environ["WIN_ESP"],
    linux_esp_partuuid=os.environ["LINUX_ESP"],
    selected_esp_partuuid=os.environ["LINUX_ESP"],
    bootloader="grub",
    replace_mode="none",
    preserve_windows_boot_manager=True,
    preserve_bcd=True,
    preserve_winre=True,
)
PY
}

deploy_bazzite_bootc_to_filesystem_or_die() {
    local image_ref="$1"
    local image_digest="$2"
    local linux_esp_part="$3"
    local approved_disk_guid="$4"
    local selected_disk_guid="$5"
    local win_esp_partuuid="$6"
    local linux_esp_partuuid="$7"

    verify_bazzite_lab_authorization_or_die
<<<<<<< HEAD
=======
    verify_bazzite_bootc_binary_or_die
>>>>>>> origin/main
    verify_bazzite_btrfs_and_policy_or_die \
        "$image_digest" \
        "$approved_disk_guid" \
        "$selected_disk_guid" \
        "$win_esp_partuuid" \
        "$linux_esp_partuuid"

    mkdir -p "$BAZZITE_ESP_MOUNT"
    mountpoint -q "$BAZZITE_ESP_MOUNT" || mount -t vfat "$linux_esp_part" "$BAZZITE_ESP_MOUNT"

    # Strictly use `bootc install to-filesystem` on prepared Btrfs + dedicated Linux ESP.
    # Never invoke `to-disk` or `to-existing-root`.
    bootc install to-filesystem \
        --source-imgref "$image_ref" \
        --skip-fetch-check \
        "$BAZZITE_TARGET_ROOT"
    sync
}

rollback_bazzite_deployment_or_die() {
    verify_bazzite_lab_authorization_or_die
<<<<<<< HEAD
    bootc rollback
    sync
}
=======
    verify_bazzite_bootc_binary_or_die
    bootc rollback
    sync
}

verify_bazzite_booted_deployment_digest_or_die() {
    local expected_digest="$1"
    verify_bazzite_lab_authorization_or_die
    verify_bazzite_bootc_binary_or_die
    python3 - "$expected_digest" <<'PY' || die "Bazzite booted deployment digest mismatch"
import json, subprocess, sys
expected = sys.argv[1]
raw = subprocess.check_output(["bootc", "status", "--json"], text=True)
data = json.loads(raw)
booted = data.get("status", {}).get("booted", {})
image = booted.get("image", {})
digest = image.get("imageDigest") or ""
if digest != expected:
    raise SystemExit(f"expected booted digest {expected!r}, got {digest!r}")
print(f"BOOTED_DEPLOYMENT_DIGEST={digest}")
PY
}

uninstall_bazzite_owned_resources_or_die() {
    local linux_esp_part="$1"
    verify_bazzite_lab_authorization_or_die
    local esp_mount
    esp_mount="$(mktemp -d /tmp/gaslux-bazzite-esp.XXXXXX)"
    trap 'umount "$esp_mount" 2>/dev/null || true; rmdir "$esp_mount" 2>/dev/null || true' RETURN
    mount -t vfat "$linux_esp_part" "$esp_mount"
    rm -rf "$esp_mount/EFI/fedora" "$esp_mount/EFI/Gaslux-Bazzite" "$esp_mount/EFI/BOOT"
    sync
    # Distinct from `bootc rollback`: removes only transaction-owned Linux ESP contents.
    # Windows ESP is never mounted or touched here.
}
>>>>>>> origin/main
