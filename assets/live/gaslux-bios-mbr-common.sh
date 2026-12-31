#!/bin/bash
# Shared fail-closed BIOS/MBR helpers for Gaslux native Linux backends.
#
# Reuses the existing Gaslux BIOS/MBR contract (msdos partition table, no ESP,
# no efibootmgr, GRUB i386-pc, ownership-bound MBR backup/restore).
# Keeps the 446-byte boot code separate from the 64-byte partition table so
# rollback/uninstall never overwrites unrelated partition entries.

if [ -n "${_GASLUX_BIOS_MBR_COMMON_LOADED:-}" ]; then
    return 0 2>/dev/null || exit 0
fi
readonly _GASLUX_BIOS_MBR_COMMON_LOADED=1

_gaslux_bios_die() {
    if declare -F die >/dev/null 2>&1; then
        die "$*"
    fi
    printf '%s\n' "GASLUX_BIOS_MBR_ERROR: $*" >&2
    exit 1
}

gaslux_bios_verify_host_not_uefi_or_die() {
    local efi_dir="${GASLUX_EFIVARS_PATH:-/sys/firmware/efi/efivars}"
    if [ -d "$efi_dir" ]; then
        _gaslux_bios_die "BIOS/MBR backend refused: host booted in UEFI mode ($efi_dir present)"
    fi
}

gaslux_bios_verify_mbr_disk_or_die() {
    local disk="$1"
    local expected_sig="${2:-}"
    local table sector_size actual_sig primary_count

    [ -n "$disk" ] && [ -b "$disk" ] || _gaslux_bios_die "BIOS/MBR target disk is missing or not a block device: ${disk:-<empty>}"

    table="$(parted -sm "$disk" print 2>/dev/null | awk -F: 'NR == 2 { print tolower($6); exit }')"
    [ "$table" = "msdos" ] || _gaslux_bios_die "BIOS/MBR requires msdos partition table on $disk, got ${table:-unknown}"

    sector_size="$(blockdev --getss "$disk" 2>/dev/null || echo 0)"
    case "$sector_size" in
        512|4096) ;;
        *) _gaslux_bios_die "Unsupported logical sector size $sector_size on $disk (expected 512 or 4096)" ;;
    esac

    if [ -n "$expected_sig" ]; then
        actual_sig="$(sfdisk --disk-id "$disk" 2>/dev/null | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]')"
        expected_sig="$(printf '%s' "$expected_sig" | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]')"
        [ -n "$actual_sig" ] && [ "$actual_sig" = "$expected_sig" ] || \
            _gaslux_bios_die "MBR disk signature mismatch on $disk: expected=$expected_sig actual=${actual_sig:-unknown}"
    fi

    primary_count="$(parted -sm "$disk" print 2>/dev/null | awk -F: 'NR > 2 && $1 ~ /^[1-4]$/ { c++ } END { print c + 0 }')"
    [ "$primary_count" -ge 1 ] && [ "$primary_count" -le 4 ] || \
        _gaslux_bios_die "Invalid MBR primary partition count ($primary_count) on $disk"
}

gaslux_bios_backup_mbr_or_die() {
    local disk="$1"
    local backup_dir="$2"
    local run_id="$3"
    local mbr_bin="$backup_dir/mbr-before-grub.bin"
    local sfdisk_dump="$backup_dir/sfdisk-before-grub.dump"
    local owner_file="$backup_dir/.gaslux-bios-owner"
    local mbr_sha

    [ -n "$run_id" ] || _gaslux_bios_die "MBR backup requires a non-empty recovery run ID"
    [ -n "$backup_dir" ] || _gaslux_bios_die "MBR backup directory is required"
    [ ! -L "$backup_dir" ] || _gaslux_bios_die "Refusing MBR backup into symlink directory: $backup_dir"
    mkdir -p "$backup_dir"
    chmod 0700 "$backup_dir"

    [ ! -L "$mbr_bin" ] || _gaslux_bios_die "Refusing MBR backup overwrite of symlink: $mbr_bin"
    [ ! -L "$sfdisk_dump" ] || _gaslux_bios_die "Refusing sfdisk dump overwrite of symlink: $sfdisk_dump"
    [ ! -L "$owner_file" ] || _gaslux_bios_die "Refusing owner marker overwrite of symlink: $owner_file"

    dd if="$disk" of="$mbr_bin" bs=512 count=1 conv=fsync status=none || \
        _gaslux_bios_die "Failed to back up 512-byte MBR from $disk"
    [ "$(stat -c '%s' "$mbr_bin" 2>/dev/null || echo 0)" -eq 512 ] || \
        _gaslux_bios_die "MBR backup is not exactly 512 bytes: $mbr_bin"

    sfdisk -d "$disk" > "$sfdisk_dump" || \
        _gaslux_bios_die "Failed to capture sfdisk partition dump from $disk"
    mbr_sha="$(sha256sum -- "$mbr_bin" | awk '{print $1}')"
    printf '%s\n%s\n%s\n' "$run_id" "$mbr_sha" "$disk" > "$owner_file"
    chmod 0600 "$mbr_bin" "$sfdisk_dump" "$owner_file"
    sync
}

gaslux_bios_restore_mbr_bootcode_or_die() {
    local disk="$1"
    local backup_dir="$2"
    local expected_run_id="$3"
    local mbr_bin="$backup_dir/mbr-before-grub.bin"
    local owner_file="$backup_dir/.gaslux-bios-owner"
    local owner_run owner_sha owner_disk actual_sha

    [ -n "$expected_run_id" ] || _gaslux_bios_die "MBR restore requires a non-empty recovery run ID"
    [ -d "$backup_dir" ] && [ ! -L "$backup_dir" ] || \
        _gaslux_bios_die "Missing or invalid MBR backup directory: $backup_dir"
    [ -f "$owner_file" ] && [ ! -L "$owner_file" ] || \
        _gaslux_bios_die "Refusing MBR restore: missing .gaslux-bios-owner marker"
    [ -f "$mbr_bin" ] && [ ! -L "$mbr_bin" ] || \
        _gaslux_bios_die "Refusing MBR restore: missing mbr-before-grub.bin"

    mapfile -t _bios_owner_lines < "$owner_file"
    owner_run="${_bios_owner_lines[0]:-}"
    owner_sha="${_bios_owner_lines[1]:-}"
    owner_disk="${_bios_owner_lines[2]:-}"

    [ "$owner_run" = "$expected_run_id" ] || \
        _gaslux_bios_die "Refusing MBR restore: owner run ID mismatch"
    [ "$owner_disk" = "$disk" ] || \
        _gaslux_bios_die "Refusing MBR restore: backup belongs to $owner_disk, not $disk"
    [ "$(stat -c '%s' "$mbr_bin" 2>/dev/null || echo 0)" -eq 512 ] || \
        _gaslux_bios_die "Refusing MBR restore: backup size is not 512 bytes"

    actual_sha="$(sha256sum -- "$mbr_bin" | awk '{print $1}')"
    [ -n "$owner_sha" ] && [ "$actual_sha" = "$owner_sha" ] || \
        _gaslux_bios_die "Refusing MBR restore: backup SHA-256 mismatch"

    # Restore ONLY the 446-byte MBR bootstrap code; never overwrite the 64-byte
    # partition table or the 2-byte signature during rollback/uninstall.
    dd if="$mbr_bin" of="$disk" bs=446 count=1 conv=notrunc,fsync status=none || \
        _gaslux_bios_die "Failed to restore 446-byte MBR bootstrap code to $disk"
    sync
}

gaslux_bios_verify_grub_i386_pc_or_die() {
    local target_root="$1"
    local modinfo_found=""
    for candidate in \
        "$target_root/usr/lib/grub/i386-pc/modinfo.sh" \
        "$target_root/usr/lib64/grub/i386-pc/modinfo.sh"; do
        if [ -f "$candidate" ]; then
            modinfo_found="$candidate"
            break
        fi
    done
    [ -n "$modinfo_found" ] || \
        _gaslux_bios_die "GRUB i386-pc BIOS modules missing under $target_root/usr/lib*/grub/i386-pc"
}

gaslux_bios_write_root_only_fstab_or_die() {
    local target_root="$1"
    local root_uuid="$2"
    local root_fs="${3:-ext4}"

    [ -n "$root_uuid" ] || _gaslux_bios_die "Root UUID is required to write BIOS/MBR fstab"
    printf 'UUID=%s / %s defaults 0 1\n' "$root_uuid" "$root_fs" > "$target_root/etc/fstab"
}

gaslux_bios_verify_grub_cfg_or_die() {
    local target_root="$1"
    local grub_cfg_rel="${2:-boot/grub/grub.cfg}"
    local grub_cfg="$target_root/$grub_cfg_rel"

    [ -f "$grub_cfg" ] || _gaslux_bios_die "Missing generated GRUB config: $grub_cfg"
    grep -q "menuentry" "$grub_cfg" || _gaslux_bios_die "Generated GRUB config has no menuentry: $grub_cfg"
    if chroot "$target_root" sh -c 'command -v grub-script-check >/dev/null 2>&1'; then
        chroot "$target_root" grub-script-check "/$grub_cfg_rel" || \
            _gaslux_bios_die "GRUB config syntax check failed: /$grub_cfg_rel"
    elif chroot "$target_root" sh -c 'command -v grub2-script-check >/dev/null 2>&1'; then
        chroot "$target_root" grub2-script-check "/$grub_cfg_rel" || \
            _gaslux_bios_die "GRUB2 config syntax check failed: /$grub_cfg_rel"
    fi
}

gaslux_bios_uninstall_grub_mbr_or_die() {
    local disk="$1"
    local backup_dir="$2"
    local expected_run_id="$3"
    local windows_boot_part_num="${4:-}"

    gaslux_bios_restore_mbr_bootcode_or_die "$disk" "$backup_dir" "$expected_run_id"
    if [ -n "$windows_boot_part_num" ] && command -v sfdisk >/dev/null 2>&1; then
        sfdisk --lock --activate "$disk" "$windows_boot_part_num" || \
            _gaslux_bios_die "Failed to re-activate Windows boot partition $windows_boot_part_num on $disk"
        sync
    fi
    rm -f -- "$backup_dir/.gaslux-bios-owner" "$backup_dir/mbr-before-grub.bin" "$backup_dir/sfdisk-before-grub.dump"
    sync
}
