#!/bin/bash
# Shared fail-closed BIOS/MBR helpers for Gaslux native Linux backends.
#
# Reuses the existing durable Gaslux BIOS/MBR recovery contract:
# - Durable backup lives on the Windows recovery root via
#   prepare_bios_mbr_backup_or_die / load_bios_mbr_backup_for_rollback
#   (assets/live/libertix-live-context.sh). Never uses /run/ as sole storage.
# - Restores ONLY the 440-byte MBR bootstrap code (offsets 0..439), preserving
#   the Windows NT disk signature (440..443), reserved bytes (444..445),
#   partition table (446..509), and boot signature (510..511).
# - Never deletes recovery evidence before independent restoration verification.
# - Never accepts mutable firmware-detection environment overrides.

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
    if [ -d /sys/firmware/efi/efivars ] || [ -d /sys/firmware/efi ]; then
        _gaslux_bios_die "BIOS/MBR backend refused: host booted in UEFI mode (/sys/firmware/efi present)"
    fi
}

gaslux_bios_verify_mbr_disk_or_die() {
    local disk="$1"
    local expected_sig="${2:-}"
    local expected_size_bytes="${3:-}"
    local table sector_size actual_sig actual_size primary_count first_start

    [ -n "$disk" ] && [ -b "$disk" ] || \
        _gaslux_bios_die "BIOS/MBR target disk is missing or not a block device: ${disk:-<empty>}"

    [ -n "$expected_sig" ] || \
        _gaslux_bios_die "BIOS/MBR target verification requires an immutable expected MBR disk signature"

    table="$(parted -sm "$disk" print 2>/dev/null | awk -F: 'NR == 2 { print tolower($6); exit }')"
    [ "$table" = "msdos" ] || \
        _gaslux_bios_die "BIOS/MBR requires msdos partition table on $disk, got ${table:-unknown}"

    sector_size="$(blockdev --getss "$disk" 2>/dev/null || echo 0)"
    case "$sector_size" in
        512|4096) ;;
        *) _gaslux_bios_die "Unsupported logical sector size $sector_size on $disk (expected 512 or 4096)" ;;
    esac

    actual_sig="$(sfdisk --disk-id "$disk" 2>/dev/null | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]')"
    expected_sig="$(printf '%s' "$expected_sig" | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]')"
    case "$expected_sig" in
        0x[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]) ;;
        *) _gaslux_bios_die "Malformed expected MBR disk signature: $expected_sig (expected 0xXXXXXXXX)" ;;
    esac
    [ -n "$actual_sig" ] && [ "$actual_sig" = "$expected_sig" ] || \
        _gaslux_bios_die "MBR disk signature mismatch on $disk: expected=$expected_sig actual=${actual_sig:-unknown}"

    if [ -n "$expected_size_bytes" ]; then
        actual_size="$(blockdev --getsize64 "$disk" 2>/dev/null || echo 0)"
        [ "$actual_size" = "$expected_size_bytes" ] || \
            _gaslux_bios_die "Disk size mismatch on $disk: expected=$expected_size_bytes actual=$actual_size"
    fi

    primary_count="$(parted -sm "$disk" print 2>/dev/null | awk -F: 'NR > 2 && $1 ~ /^[1-4]$/ { c++ } END { print c + 0 }')"
    [ "$primary_count" -ge 1 ] && [ "$primary_count" -le 4 ] || \
        _gaslux_bios_die "Invalid MBR primary partition count ($primary_count) on $disk"

    # Verify a non-overlapping post-MBR embedding gap exists before grub-install i386-pc.
    first_start="$(parted -sm "$disk" unit s print 2>/dev/null | awk -F: 'NR > 2 && $1 ~ /^[0-9]+$/ { s=$2; sub(/s$/, "", s); if (min == "" || s + 0 < min) min = s + 0 } END { print min }')"
    [ -n "$first_start" ] && [ "$first_start" -ge 64 ] || \
        _gaslux_bios_die "Insufficient post-MBR embedding gap on $disk (first partition starts at sector ${first_start:-unknown})"
}

gaslux_bios_verify_target_mount_or_die() {
    local target_root="$1"
    local expected_part="$2"
    local actual_src expected_real actual_real

    [ -n "$target_root" ] && [ -d "$target_root" ] && [ ! -L "$target_root" ] || \
        _gaslux_bios_die "Target mount root must be a real non-symlink directory: ${target_root:-<empty>}"
    [ -n "$expected_part" ] && [ -b "$expected_part" ] || \
        _gaslux_bios_die "Expected target root partition is not a block device: ${expected_part:-<empty>}"
    actual_src="$(findmnt -rn -M "$target_root" -o SOURCE 2>/dev/null | head -n1 || true)"
    [ -n "$actual_src" ] || _gaslux_bios_die "Target root $target_root is not mounted"
    expected_real="$(readlink -f "$expected_part" 2>/dev/null || echo "$expected_part")"
    actual_real="$(readlink -f "$actual_src" 2>/dev/null || echo "$actual_src")"
    [ "$actual_real" = "$expected_real" ] || \
        _gaslux_bios_die "Target mount ownership mismatch on $target_root: expected=$expected_real actual=$actual_real"
}

gaslux_bios_restore_mbr_bootcode_440_or_die() {
    # Restores ONLY offsets 0..439 (440-byte MBR bootstrap code) from an already
    # verified 512-byte backup, verifying that offsets 440..511 (Windows NT disk
    # signature, reserved bytes, 64-byte partition table, 0x55AA boot signature)
    # match the backup identity before writing and remain identical after writing.
    local disk="$1"
    local backup_bin="$2"
    local expected_sha256="${3:-}"
    local actual_sha256 current_tail backup_tail post_tail

    [ -n "$disk" ] && [ -e "$disk" ] && [ ! -L "$disk" ] || \
        _gaslux_bios_die "Refusing MBR restore: target disk missing or symlink: ${disk:-<empty>}"
    [ -f "$backup_bin" ] && [ ! -L "$backup_bin" ] || \
        _gaslux_bios_die "Refusing MBR restore: backup missing or symlink: ${backup_bin:-<empty>}"
    [ "$(stat -c '%s' "$backup_bin" 2>/dev/null || echo 0)" -eq 512 ] || \
        _gaslux_bios_die "Refusing MBR restore: backup must be exactly 512 bytes"

    if [ -n "$expected_sha256" ]; then
        actual_sha256="$(sha256sum -- "$backup_bin" | awk '{print $1}')"
        [ "$actual_sha256" = "$expected_sha256" ] || \
            _gaslux_bios_die "Refusing MBR restore: backup SHA-256 mismatch"
    fi

    # Offsets 440..443 (4 bytes) are the Windows NT disk signature. Refuse if the
    # target disk signature does not match the backup (guards against same-path substitution).
    backup_tail="$(dd if="$backup_bin" bs=1 skip=440 count=4 status=none | od -An -tx1 | tr -d ' \n')"
    current_tail="$(dd if="$disk" bs=1 skip=440 count=4 status=none | od -An -tx1 | tr -d ' \n')"
    [ -n "$backup_tail" ] && [ "$current_tail" = "$backup_tail" ] || \
        _gaslux_bios_die "Refusing MBR restore: disk signature mismatch (offsets 440-443)"

    # Snapshot full preserved tail (offsets 440..511 = 72 bytes) before writing.
    current_tail="$(dd if="$disk" bs=1 skip=440 count=72 status=none | sha256sum | awk '{print $1}')"

    dd if="$backup_bin" of="$disk" bs=440 count=1 conv=notrunc,fsync status=none || \
        _gaslux_bios_die "Failed to restore 440-byte MBR bootstrap code to $disk"
    sync

    post_tail="$(dd if="$disk" bs=1 skip=440 count=72 status=none | sha256sum | awk '{print $1}')"
    [ "$post_tail" = "$current_tail" ] || \
        _gaslux_bios_die "MBR protected tail (offsets 440-511) changed during bootstrap restore!"
}

gaslux_bios_verify_grub_i386_pc_or_die() {
    local target_root="$1"
    local modinfo_found=""
    for candidate in \
        "$target_root/usr/lib/grub/i386-pc/modinfo.sh" \
        "$target_root/usr/lib64/grub/i386-pc/modinfo.sh"; do
        if [ -f "$candidate" ] && [ ! -L "$candidate" ]; then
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
