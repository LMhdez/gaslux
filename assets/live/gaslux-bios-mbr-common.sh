#!/bin/bash
# Shared fail-closed BIOS/MBR helpers for Gaslux native Linux backends.
#
# Reuses existing Gaslux authoritative infrastructure:
# - Durable MBR backup: prepare_bios_mbr_backup_or_die / load_bios_mbr_backup_for_rollback
#   (assets/live/libertix-live-context.sh).
# - Single authoritative 440-byte restore: gaslux_restore_mbr_bootcode_440
#   (assets/live/libertix-rollback-common.sh).
# - Authoritative storage identity: disk_matches_manifest / resolve_target_disk_from_manifest
#   (assets/live/libertix-storage-common.sh).
# - Never uses /run/ as sole recovery storage.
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
    local required_gap_bytes="${4:-}"
    local table sector_size actual_sig actual_size primary_count first_start gap_bytes resolved_disk

    [ -n "$disk" ] && [ -b "$disk" ] || \
        _gaslux_bios_die "BIOS/MBR target disk is missing or not a block device: ${disk:-<empty>}"

    # Mandatory authoritative manifest identity verification (unique table ID, size,
    # sector size, partition offsets, NTFS/boot partitions) — never rely on device
    # path or MBR signature alone, and never fall back silently when missing.
    declare -F resolve_target_disk_from_manifest >/dev/null 2>&1 || \
        _gaslux_bios_die "Mandatory authoritative helper resolve_target_disk_from_manifest is unavailable"
    declare -F disk_matches_manifest >/dev/null 2>&1 || \
        _gaslux_bios_die "Mandatory authoritative helper disk_matches_manifest is unavailable"
    [ -n "${TARGET_DISK_PARTITION_TABLE_ID:-}" ] || \
        _gaslux_bios_die "Mandatory TARGET_DISK_PARTITION_TABLE_ID is missing"
    resolved_disk="$(resolve_target_disk_from_manifest || true)"
    [ -n "$resolved_disk" ] && [ "$(readlink -f "$resolved_disk")" = "$(readlink -f "$disk")" ] || \
        _gaslux_bios_die "Authoritative manifest target disk mismatch for $disk (resolved=${resolved_disk:-none})"
    disk_matches_manifest "$disk" || \
        _gaslux_bios_die "Authoritative disk_matches_manifest check failed for $disk"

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

    # Measure actual post-MBR embedding gap in bytes (sectors 1 .. first_start-1).
    # Require explicit required_gap_bytes if provided; never treat a 64-sector floor alone
    # as proof of ownership or sufficient space for an arbitrary core.img.
    first_start="$(parted -sm "$disk" unit s print 2>/dev/null | awk -F: 'NR > 2 && $1 ~ /^[0-9]+$/ { s=$2; sub(/s$/, "", s); if (min == "" || s + 0 < min) min = s + 0 } END { print min }')"
    [ -n "$first_start" ] && [ "$first_start" -gt 1 ] || \
        _gaslux_bios_die "No post-MBR embedding gap on $disk (first partition starts at sector ${first_start:-unknown})"
    gap_bytes=$(( (first_start - 1) * sector_size ))
    if [ -n "$required_gap_bytes" ] && [ "$gap_bytes" -lt "$required_gap_bytes" ]; then
        _gaslux_bios_die "Post-MBR gap (${gap_bytes}B) smaller than required embedding size (${required_gap_bytes}B) on $disk"
    fi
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
    local disk="$1"
    local backup_bin="$2"
    local expected_sha256="${3:-}"
    local self_dir rollback_common

    if ! declare -F gaslux_restore_mbr_bootcode_440 >/dev/null 2>&1; then
        self_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
        rollback_common="$self_dir/libertix-rollback-common.sh"
        [ -f "$rollback_common" ] || \
            _gaslux_bios_die "Authoritative rollback helper missing: $rollback_common"
        # shellcheck source=assets/live/libertix-rollback-common.sh
        source "$rollback_common"
    fi
    gaslux_restore_mbr_bootcode_440 "$disk" "$backup_bin" "$expected_sha256" || \
        _gaslux_bios_die "Authoritative 440-byte MBR bootstrap restore failed"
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
