#!/bin/bash
set -Eeuo pipefail

# Pop!_OS 24.04 UEFI/GPT native distinst installation backend for Gaslux.
#
# Reuses gaslux_popos_distinst_adapter.py (systemd-boot + kernelstub on UEFI,
# reuse ESP without formatting, never distinst --test as dry-run).
# Preserves Windows EFI/Microsoft/Boot/bootmgfw.efi byte-for-byte and owns
# /boot/efi/EFI/Gaslux-PopOS and /boot/efi/loader/entries/gaslux-popos.conf.

readonly POPOS_LIB_DIR="${GASLUX_LIB_DIR:-/usr/local/lib/libertix}"
readonly POPOS_EFI_OWNER_DIR="/mnt/target/boot/efi/EFI/Gaslux-PopOS"
readonly POPOS_EFI_OWNER_MARKER="$POPOS_EFI_OWNER_DIR/.gaslux-owner"
readonly POPOS_LOADER_ENTRY="/mnt/target/boot/efi/loader/entries/gaslux-popos.conf"
readonly POPOS_BOOT_DESC="Gaslux-PopOS"
readonly POPOS_BOOT_LOADER='\EFI\Gaslux-PopOS\systemd-bootx64.efi'

die() { printf '%s\n' "GASLUX_POPOS_ERROR: $*" >&2; exit 1; }

verify_popos_lab_authorization_or_die() {
    [ "${GASLUX_DISPOSABLE_VM:-}" = "I_ACCEPT_DISPOSABLE_VM_ONLY" ] || \
        die "Pop!_OS native execution requires GASLUX_DISPOSABLE_VM=I_ACCEPT_DISPOSABLE_VM_ONLY"
    command -v systemd-detect-virt >/dev/null 2>&1 || \
        die "Cannot verify virtualization environment"
    case "$(systemd-detect-virt --vm 2>/dev/null || true)" in
        kvm|qemu) ;;
        *) die "Refusing Pop!_OS native execution outside QEMU/KVM disposable VM" ;;
    esac
}

verify_popos_live_host_or_die() {
    [ -r /etc/os-release ] || die "Missing /etc/os-release; Pop!_OS live host required"
    grep -qxE 'ID="?pop"?' /etc/os-release || \
        die "Current host is not Pop!_OS (ID!=pop); refusing generic Debian fallback"
    [ -d /sys/firmware/efi/efivars ] || die "Pop!_OS native UEFI backend requires UEFI boot"
    python3 - <<'PY' || die "Secure Boot not provably disabled"
from pathlib import Path
p = list(Path('/sys/firmware/efi/efivars').glob('SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c'))
if len(p) != 1 or len(p[0].read_bytes()) != 5 or p[0].read_bytes()[4] != 0:
    raise SystemExit('Secure Boot enabled or unknown')
PY
    PYTHONPATH="$POPOS_LIB_DIR" python3 - <<'PY' || die "Pop!_OS bootloader policy rejected"
from gaslux_popos_distinst_adapter import select_popos_bootloader
layout = select_popos_bootloader("uefi", "gpt", False)
assert layout["bootloader"] == "systemd-boot"
assert layout["kernel_boot_tool"] == "kernelstub"
PY
}

rollback_popos_efi_or_die() {
    local expected_run_id="${1:-${RECOVERY_RUN_ID:-}}"
    local win_bootmgfw="/mnt/target/boot/efi/EFI/Microsoft/Boot/bootmgfw.efi"
    local bootentries_py="$POPOS_LIB_DIR/libertix-uefi-bootentries.py"
    local owner_run owner_bootnum owner_esp_num owner_esp_guid owner_loader
    local nvram_before matched_nums current_bootnext win_sha_before win_sha_after

    [ -n "$expected_run_id" ] || die "rollback requires recovery run ID"
    [ -d "$POPOS_EFI_OWNER_DIR" ] && [ ! -L "$POPOS_EFI_OWNER_DIR" ] || return 0
    [ -f "$POPOS_EFI_OWNER_MARKER" ] && [ ! -L "$POPOS_EFI_OWNER_MARKER" ] || \
        die "Refusing Pop!_OS EFI rollback: missing .gaslux-owner marker"

    mapfile -t _owner_lines < "$POPOS_EFI_OWNER_MARKER"
    owner_run="${_owner_lines[0]:-}"
    owner_bootnum="${_owner_lines[1]:-}"
    owner_esp_num="${_owner_lines[2]:-}"
    owner_esp_guid="${_owner_lines[3]:-}"
    owner_loader="${_owner_lines[4]:-}"
    [ "$owner_run" = "$expected_run_id" ] || \
        die "Refusing Pop!_OS EFI rollback: owner run ID mismatch"
    [ "$owner_loader" = "$POPOS_BOOT_LOADER" ] || \
        die "Refusing Pop!_OS EFI rollback: owner loader path mismatch"

    win_sha_before="$(sha256sum -- "$win_bootmgfw" | awk '{print $1}')"
    if [ -n "$owner_bootnum" ] && command -v efibootmgr >/dev/null 2>&1 && [ -f "$bootentries_py" ]; then
        nvram_before="$(efibootmgr -v 2>/dev/null || true)"
        matched_nums="$(printf '%s\n' "$nvram_before" | python3 "$bootentries_py" \
            --description "$POPOS_BOOT_DESC" \
            --loader-path "$POPOS_BOOT_LOADER" \
            --partition-number "$owner_esp_num" \
            --partition-guid "$owner_esp_guid" || true)"
        if printf '%s\n' "$matched_nums" | grep -Fxqi "$owner_bootnum"; then
            run_logged efibootmgr -b "$owner_bootnum" -B
            current_bootnext="$(printf '%s\n' "$nvram_before" | awk '/^BootNext:/{print $2; exit}')"
            if [ -n "$current_bootnext" ] && [ "${current_bootnext^^}" = "${owner_bootnum^^}" ]; then
                run_logged efibootmgr -N
            fi
        else
            die "Refusing to delete Boot$owner_bootnum: does not match owned Gaslux-PopOS entry"
        fi
    fi

    rm -f -- "$POPOS_LOADER_ENTRY"
    rm -rf -- "$POPOS_EFI_OWNER_DIR"
    [ ! -e "$POPOS_EFI_OWNER_DIR" ] && [ ! -L "$POPOS_EFI_OWNER_DIR" ] || \
        die "Owned $POPOS_EFI_OWNER_DIR still exists after rollback"
    win_sha_after="$(sha256sum -- "$win_bootmgfw" | awk '{print $1}')"
    [ "$win_sha_before" = "$win_sha_after" ] || \
        die "Windows Boot Manager changed during Pop!_OS EFI rollback"
    sync
}

install_popos_target_and_bootloader_or_die() {
    local squashfs_path manifest_remove root_uuid esp_part esp_num esp_guid esp_uuid
    local win_bootmgfw win_sha_before win_sha_after popos_bootnum systemd_boot_efi kernel_ver

    verify_popos_lab_authorization_or_die
    verify_popos_live_host_or_die
    [ "${LIBERTIX_FIRMWARE_MODE:-}" = "uefi" ] || \
        die "Pop!_OS native executor currently supports UEFI/GPT only"
    [ "${SECURE_BOOT_ENABLED:-false}" = "false" ] || \
        die "Pop!_OS requires Secure Boot disabled"

    command -v distinst >/dev/null 2>&1 || \
        die "Native /usr/bin/distinst binary missing on Pop!_OS live host"

    esp_part="$(find_esp_partition)"
    [ -n "$esp_part" ] && [ -b "$esp_part" ] || die "UEFI ESP not found"
    esp_num="$(partition_number "$esp_part")"
    esp_guid="$(blkid -s PARTUUID -o value "$esp_part" | tr '[:upper:]' '[:lower:]')"
    esp_uuid="$(blkid -s UUID -o value "$esp_part" | tr '[:lower:]' '[:upper:]')"
    root_uuid="$(blkid -s UUID -o value "$NEW_PART" | tr '[:upper:]' '[:lower:]')"
    [ -n "$root_uuid" ] && [ -n "$esp_guid" ] && [ -n "$esp_uuid" ] || \
        die "Missing root/ESP UUIDs"

    # Verify Windows ESP meets distinst's minimum capacity requirement safely before any mutation.
    local esp_total_bytes esp_free_bytes
    esp_total_bytes="$(blockdev --getsize64 "$esp_part" 2>/dev/null || echo 0)"
    [ "$esp_total_bytes" -ge $((256 * 1024 * 1024)) ] || \
        die "Windows ESP ($esp_part) is smaller than 256 MiB required by Pop!_OS distinst/kernelstub; refusing destructive operation"

    # Snapshot Windows Boot Manager and available ESP free space before touching ESP.
    mkdir -p /tmp/gaslux-esp-check
    mount -o ro "$esp_part" /tmp/gaslux-esp-check
    win_bootmgfw="/tmp/gaslux-esp-check/EFI/Microsoft/Boot/bootmgfw.efi"
    [ -f "$win_bootmgfw" ] && [ ! -L "$win_bootmgfw" ] || \
        die "Windows Boot Manager missing on ESP"
    esp_free_bytes="$(df -B1 --output=avail /tmp/gaslux-esp-check | tail -n1 | tr -d ' ')"
    win_sha_before="$(sha256sum -- "$win_bootmgfw" | awk '{print $1}')"
    umount /tmp/gaslux-esp-check
    [ "${esp_free_bytes:-0}" -ge $((128 * 1024 * 1024)) ] || \
        die "Windows ESP ($esp_part) has insufficient free space (${esp_free_bytes:-0}B < 128 MiB) for Pop!_OS kernelstub; refusing destructive operation"

    # Resolve single unambiguous Pop!_OS casper payload.
    mapfile -t squash_list < <(find /cdrom /run/live/medium -maxdepth 3 -type f -name 'filesystem.squashfs' 2>/dev/null | sort -u)
    [ "${#squash_list[@]}" -eq 1 ] || die "Expected exactly one filesystem.squashfs (found ${#squash_list[@]})"
    squashfs_path="${squash_list[0]}"
    manifest_remove="$(dirname "$squashfs_path")/filesystem.manifest-remove"
    [ -f "$manifest_remove" ] || die "Missing filesystem.manifest-remove alongside squashfs"

    # Run native distinst with ESP REUSE (never format!) and --no-efi-vars.
    local root_num
    root_num="$(partition_number "$NEW_PART")"
    run_logged distinst \
        --squashfs "$squashfs_path" \
        --remove "$manifest_remove" \
        --hostname "$COMPUTER_NAME" \
        --keyboard us \
        --lang "${SYSTEM_LANG:-en_US.UTF-8}" \
        --block "$WINDOWS_DISK" \
        --use "$WINDOWS_DISK:$esp_num:reuse:mount=/boot/efi" \
        --use "$WINDOWS_DISK:$root_num:ext4:mount=/" \
        --no-efi-vars

    # Re-read root UUID AFTER distinst formats the root partition (pre-format UUID is stale).
    udevadm settle || true
    root_uuid="$(blkid -p -s UUID -o value "$NEW_PART" | tr '[:upper:]' '[:lower:]')"
    [ -n "$root_uuid" ] || die "Missing post-distinst root UUID on $NEW_PART"

    # Mount installed target and configure owned systemd-boot loader entry + kernelstub.
    mkdir -p /mnt/target
    mountpoint -q /mnt/target || run_logged mount "$NEW_PART" /mnt/target
    mkdir -p /mnt/target/boot/efi
    mountpoint -q /mnt/target/boot/efi || run_logged mount -t vfat "$esp_part" /mnt/target/boot/efi

    # distinst formats the root partition and assigns a new filesystem UUID;
    # use the UUID of the installed target, not the pre-install value.
    root_uuid="$(findmnt -rn -o UUID /mnt/target | tr '[:upper:]' '[:lower:]')"
    [ -n "$root_uuid" ] || die "Installed Pop!_OS root UUID is missing"

    # Ensure user & password exist on target.
    if ! chroot /mnt/target id "$USERNAME" >/dev/null 2>&1; then
        run_logged chroot /mnt/target useradd -m -s /bin/bash -G sudo "$USERNAME"
    fi
    printf '%s:%s\n' "$USERNAME" "$PASSWORD_HASH" | chroot /mnt/target chpasswd --encrypted
    printf '%%sudo ALL=(ALL:ALL) ALL\n' > /mnt/target/etc/sudoers.d/10-gaslux-sudo
    chmod 0440 /mnt/target/etc/sudoers.d/10-gaslux-sudo

    # Copy systemd-boot binary into isolated Gaslux-PopOS directory (never overwrite EFI/BOOT or EFI/Microsoft).
    systemd_boot_efi="/mnt/target/usr/lib/systemd/boot/efi/systemd-bootx64.efi"
    [ -f "$systemd_boot_efi" ] || die "systemd-bootx64.efi missing inside installed Pop!_OS target"
    mkdir -p "$POPOS_EFI_OWNER_DIR" /mnt/target/boot/efi/loader/entries
    printf '%s\n' "$RECOVERY_RUN_ID" > "$POPOS_EFI_OWNER_MARKER"
    cp -f "$systemd_boot_efi" "$POPOS_EFI_OWNER_DIR/systemd-bootx64.efi"

    kernel_ver="$(basename "$(ls -1 /mnt/target/boot/vmlinuz-* | sort -V | tail -n1)" | sed 's/^vmlinuz-//')"
    [ -n "$kernel_ver" ] || die "No vmlinuz found in installed Pop!_OS target"
    mkdir -p "$POPOS_EFI_OWNER_DIR"
    cp -f "/mnt/target/boot/vmlinuz-$kernel_ver" "$POPOS_EFI_OWNER_DIR/vmlinuz"
    cp -f "/mnt/target/boot/initrd.img-$kernel_ver" "$POPOS_EFI_OWNER_DIR/initrd.img"

    cat > "$POPOS_LOADER_ENTRY" <<EOF
title Pop!_OS 24.04 LTS (Gaslux)
linux /EFI/Gaslux-PopOS/vmlinuz
initrd /EFI/Gaslux-PopOS/initrd.img
options root=UUID=$root_uuid ro console=tty0 console=ttyS0,115200n8 systemd.wants=serial-getty@ttyS0.service
EOF
    cat > /mnt/target/boot/efi/loader/loader.conf <<EOF
default gaslux-popos.conf
timeout 1
console-mode keep
EOF
    chroot /mnt/target systemctl enable serial-getty@ttyS0.service >/dev/null 2>&1 || true

    win_sha_after="$(sha256sum -- /mnt/target/boot/efi/EFI/Microsoft/Boot/bootmgfw.efi | awk '{print $1}')"
    [ "$win_sha_before" = "$win_sha_after" ] || \
        die "Windows Boot Manager changed during Pop!_OS distinst install"

    run_logged efibootmgr -c -d "$WINDOWS_DISK" -p "$esp_num" \
        -L "$POPOS_BOOT_DESC" -l "$POPOS_BOOT_LOADER"
    popos_bootnum="$(efibootmgr -v 2>/dev/null | python3 "$POPOS_LIB_DIR/libertix-uefi-bootentries.py" \
        --description "$POPOS_BOOT_DESC" \
        --loader-path "$POPOS_BOOT_LOADER" \
        --partition-number "$esp_num" \
        --partition-guid "$esp_guid" | head -n1 || true)"
    [ -n "$popos_bootnum" ] || die "Failed to verify registered Gaslux-PopOS NVRAM entry"
    printf '%s\n%s\n%s\n%s\n%s\n' \
        "$RECOVERY_RUN_ID" \
        "$popos_bootnum" \
        "$esp_num" \
        "$esp_guid" \
        "$POPOS_BOOT_LOADER" > "$POPOS_EFI_OWNER_MARKER"
    sync
}

rollback_popos_bios_mbr_or_die() {
    # Reuse durable Windows-volume MBR backup and 440-byte restore without deleting
    # recovery evidence prior to independent restoration verification.
    # shellcheck source=assets/live/gaslux-bios-mbr-common.sh
    source "$POPOS_LIB_DIR/gaslux-bios-mbr-common.sh"
    declare -F restore_pre_grub_mbr_best_effort >/dev/null 2>&1 || \
        die "Durable rollback helper restore_pre_grub_mbr_best_effort is unavailable"
    restore_pre_grub_mbr_best_effort || \
        die "Pop!_OS BIOS/MBR durable 440-byte MBR restore failed"
}

install_popos_bios_mbr_target_and_bootloader_or_die() {
    local squashfs_path manifest_remove root_uuid root_num

    # shellcheck source=assets/live/gaslux-bios-mbr-common.sh
    source "$POPOS_LIB_DIR/gaslux-bios-mbr-common.sh"

    verify_popos_lab_authorization_or_die
    [ -r /etc/os-release ] || die "Missing /etc/os-release; Pop!_OS live host required"
    grep -qxE 'ID="?pop"?' /etc/os-release || \
        die "Current host is not Pop!_OS (ID!=pop); refusing generic Debian fallback"
    gaslux_bios_verify_host_not_uefi_or_die
    [ "${LIBERTIX_FIRMWARE_MODE:-}" = "bios" ] || \
        die "Pop!_OS BIOS/MBR path requires LIBERTIX_FIRMWARE_MODE=bios"
    [ "${SECURE_BOOT_ENABLED:-false}" = "false" ] || \
        die "Pop!_OS BIOS/MBR requires Secure Boot disabled"

    PYTHONPATH="$POPOS_LIB_DIR" python3 - <<'PY' || die "Pop!_OS BIOS/MBR bootloader policy rejected"
from gaslux_popos_distinst_adapter import select_popos_bootloader
layout = select_popos_bootloader("bios", "mbr", False)
assert layout["bootloader"] == "grub"
assert layout["esp_required"] is False
assert layout["kernel_boot_tool"] == "update-grub"
PY

    command -v distinst >/dev/null 2>&1 || \
        die "Native /usr/bin/distinst binary missing on Pop!_OS live host"
    gaslux_bios_verify_mbr_disk_or_die "$WINDOWS_DISK" "${EXPECTED_MBR_DISK_SIG:-}" "${TARGET_DISK_SIZE_BYTES:-}"
    declare -F prepare_bios_mbr_backup_or_die >/dev/null 2>&1 || \
        die "Durable backup helper prepare_bios_mbr_backup_or_die is unavailable"

    mapfile -t squash_list < <(find /cdrom /run/live/medium -maxdepth 3 -type f -name 'filesystem.squashfs' 2>/dev/null | sort -u)
    [ "${#squash_list[@]}" -eq 1 ] || die "Expected exactly one filesystem.squashfs (found ${#squash_list[@]})"
    squashfs_path="${squash_list[0]}"
    manifest_remove="$(dirname "$squashfs_path")/filesystem.manifest-remove"
    [ -f "$manifest_remove" ] || die "Missing filesystem.manifest-remove alongside squashfs"

    # Persist verified durable MBR backup AND arm durable rollback state strictly BEFORE
    # invoking distinst or any command capable of modifying MBR/partition metadata.
    prepare_bios_mbr_backup_or_die || \
        die "Pre-GRUB durable MBR backup could not be persisted and verified"
    with_windows_mounted_for_mbr_backup persist-intent "$MBR_BACKUP" || \
        die "Durable bootloader write intent could not be persisted before Pop!_OS distinst write"
    declare -F start_installation_state_step >/dev/null 2>&1 || \
        die "Mandatory durable transaction helper start_installation_state_step is unavailable"
    declare -F complete_installation_state_step >/dev/null 2>&1 || \
        die "Mandatory durable transaction helper complete_installation_state_step is unavailable"
    # distinst itself writes GRUB/MBR; intent is already durable, so arm recovery now.
    BOOTLOADER_WRITE_STARTED=true

    # Run native distinst in BIOS/MBR mode WITHOUT any UEFI ESP mount requirement.
    root_num="$(partition_number "$NEW_PART")"
    run_logged distinst \
        --squashfs "$squashfs_path" \
        --remove "$manifest_remove" \
        --hostname "$COMPUTER_NAME" \
        --keyboard us \
        --lang "${SYSTEM_LANG:-en_US.UTF-8}" \
        --block "$WINDOWS_DISK" \
        --use "$WINDOWS_DISK:$root_num:ext4:mount=/" \
        --no-efi-vars

    # distinst returned success: extraction is now genuinely complete.
    complete_installation_state_step "live.distribution-extracted" || \
        die "Failed to complete live.distribution-extracted after distinst"
    udevadm settle || true
    root_uuid="$(blkid -p -s UUID -o value "$NEW_PART" | tr '[:upper:]' '[:lower:]')"
    [ -n "$root_uuid" ] || die "Missing post-distinst root UUID on $NEW_PART"

    mkdir -p /mnt/target
    mountpoint -q /mnt/target || run_logged mount "$NEW_PART" /mnt/target
    gaslux_bios_verify_target_mount_or_die /mnt/target "$NEW_PART"
    gaslux_bios_write_root_only_fstab_or_die /mnt/target "$root_uuid" ext4

    for mp in dev dev/pts proc sys run; do
        mountpoint -q "/mnt/target/$mp" || run_logged mount --bind "/$mp" "/mnt/target/$mp"
    done
    start_installation_state_step "target.system-configured" || \
        die "Failed to start target.system-configured after distinst"
    if ! chroot /mnt/target id "$USERNAME" >/dev/null 2>&1; then
        run_logged chroot /mnt/target useradd -m -s /bin/bash -G sudo "$USERNAME"
    fi
    printf '%s:%s\n' "$USERNAME" "$PASSWORD_HASH" | chroot /mnt/target chpasswd --encrypted
    printf '%%sudo ALL=(ALL:ALL) ALL\n' > /mnt/target/etc/sudoers.d/10-gaslux-sudo
    chmod 0440 /mnt/target/etc/sudoers.d/10-gaslux-sudo
    complete_installation_state_step "target.system-configured" || \
        die "Failed to complete target.system-configured"
    start_installation_state_step "target.bootloader-installed" || \
        die "Failed to start target.bootloader-installed"

    # Verify GRUB BIOS (i386-pc) is present before writing MBR bootstrap code.
    gaslux_bios_verify_grub_i386_pc_or_die /mnt/target
    BOOTLOADER_WRITE_STARTED=true
    run_logged chroot /mnt/target grub-install --target=i386-pc --recheck "$WINDOWS_DISK"
    run_logged chroot /mnt/target update-grub
    gaslux_bios_verify_grub_cfg_or_die /mnt/target boot/grub/grub.cfg
    printf '%s\n' "$RECOVERY_RUN_ID" > /mnt/target/.gaslux-stage-owner
    chmod 0644 /mnt/target/.gaslux-stage-owner
    sync
    complete_installation_state_step "target.bootloader-installed" || \
        die "Failed to complete target.bootloader-installed for Pop!_OS BIOS/MBR"
}

