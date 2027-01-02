#!/bin/bash

# Shared rollback engine for BIOS and UEFI live installations.
#
# Firmware adapters supply six small hooks: preparing firmware rollback,
# resolving and validating the transaction partition, cleaning a firmware-
# specific partition container, restoring boot state, and publishing an
# optional failure marker. The destructive geometry changes remain centralized
# here so both firmware paths follow the same safeguards.

cleanup_live_mounts_best_effort() {
    local mount_directory

    cd / 2>/dev/null || true
    sync || true
    umount /mnt/iso 2>/dev/null || true
    umount /mnt/target/dev/pts 2>/dev/null || true
    umount /mnt/target/dev 2>/dev/null || true
    umount /mnt/target/proc 2>/dev/null || true
    umount /mnt/target/sys/firmware/efi/efivars 2>/dev/null || true
    umount /mnt/target/sys 2>/dev/null || true
    umount /mnt/target/boot/efi 2>/dev/null || true
    for mount_directory in /mnt/target/mnt/win_*; do
        [ -d "$mount_directory" ] && umount "$mount_directory" 2>/dev/null || true
    done
    umount /mnt/target 2>/dev/null || true
    umount /mnt/windows 2>/dev/null || true
    umount /mnt/libertix-final-verify 2>/dev/null || true
    umount /mnt/libertix-windows-final-verify 2>/dev/null || true
    umount /mnt/libertix-esp-final-verify 2>/dev/null || true
    rm -f -- "${LOG_DIR:-/run/libertix}-private/windows-preferences.secret.json" \
        2>/dev/null || true
    if [ -n "${WINDOWS_PREFERENCE_BUNDLE_RUNTIME_PATH:-}" ]; then
        rm -f -- "$WINDOWS_PREFERENCE_BUNDLE_RUNTIME_PATH" 2>/dev/null || true
        WINDOWS_PREFERENCE_BUNDLE_RUNTIME_PATH=""
    fi
}

resolve_rollback_storage_best_effort() {
    if [ -z "${TARGET_DISK_SIZE_BYTES:-}" ]; then
        # install-main clears the manifest-derived disk identity to
        # rollback-safe empty defaults at bootstrap and only repopulates them
        # at stage 010-read-config. If rollback fires from an earlier stage
        # (e.g. an unhandled exit during 005-wait-prereqs),
        # disk_matches_manifest would otherwise reject every disk against
        # permanently blank expected values, no matter how many times
        # resolution is retried. The runner already validated and cached the
        # plan at this path before launching this process, so reloading it
        # here is safe.
        echo "ROLLBACK: installation plan not yet loaded in this process; reloading $LOG_DIR/installation-plan.json"
        load_libertix_installation_plan "$LOG_DIR/installation-plan.json" || \
            echo "ROLLBACK: could not reload installation plan"
    fi

    # Re-resolve table identities even when installation cached device names;
    # those names must never be sufficient authority for compensating writes.
    # Early rollback must also allow udev to expose both recorded disks.
    for _ in $(seq 1 10); do
        udevadm settle --timeout=5 2>/dev/null || true
        WINDOWS_DISK=$(resolve_target_disk_from_manifest || true)
        DISK="$WINDOWS_DISK"
        if [ "${SEPARATE_ALLOCATION_DISK:-false}" = true ]; then
            DISK=$(resolve_allocation_disk_from_manifest || true)
        fi
        [ -n "$WINDOWS_DISK" ] && [ -b "$WINDOWS_DISK" ] \
            && [ -n "$DISK" ] && [ -b "$DISK" ] && break
        sleep 1
    done
    if [ "${SEPARATE_ALLOCATION_DISK:-false}" = true ]; then
        [ "$DISK" != "$WINDOWS_DISK" ] || return 1
    fi
    # shellcheck disable=SC2034
    [ -n "$DISK" ] && DISKNAME="$(basename "$DISK")"
    WINDOWS_PART=""
    ALLOCATION_SOURCE_PART=""
    if [ -n "$WINDOWS_DISK" ] && [ -b "$WINDOWS_DISK" ]; then
        WINDOWS_PART="$(partition_at_offset "$WINDOWS_DISK" "$WINDOWS_PARTITION_OFFSET_BYTES" || true)"
        [ -n "$WINDOWS_PART" ] && echo "ROLLBACK: resolved Windows partition as $WINDOWS_PART"
    fi

    [ -n "$DISK" ] && [ -b "$DISK" ] || {
        echo "ROLLBACK: skipped because target disk is unknown"
        return 1
    }
    [ -n "$WINDOWS_PART" ] && [ -b "$WINDOWS_PART" ] || {
        echo "ROLLBACK: skipped because Windows partition is unknown"
        return 1
    }
    ALLOCATION_SOURCE_PART="$(partition_at_offset "$DISK" \
        "${ALLOCATION_SOURCE_OFFSET_BYTES:-$WINDOWS_PARTITION_OFFSET_BYTES}" || true)"
    [ -n "$ALLOCATION_SOURCE_PART" ] && [ -b "$ALLOCATION_SOURCE_PART" ] || {
        echo "ROLLBACK: skipped because allocation source is unknown"
        return 1
    }
}

gaslux_restore_mbr_bootcode_440() {
    # Single authoritative 440-byte MBR bootstrap restore implementation.
    # Preserves offsets 440..511 (Windows NT disk signature 440-443, reserved
    # bytes 444-445, 64-byte partition table 446-509, and 0x55AA signature 510-511).
    local target_disk="$1"
    local backup_bin="$2"
    local expected_sha256="${3:-}"
    local actual_sha256 backup_sig current_sig pre_tail post_tail

    [ -n "$target_disk" ] && [ -e "$target_disk" ] && [ ! -L "$target_disk" ] || {
        echo "ROLLBACK: refusing MBR restore: target disk missing or symlink: ${target_disk:-<empty>}" >&2
        return 1
    }
    [ -f "$backup_bin" ] && [ ! -L "$backup_bin" ] || {
        echo "ROLLBACK: refusing MBR restore: backup missing or symlink: ${backup_bin:-<empty>}" >&2
        return 1
    }
    [ "$(stat -c '%s' "$backup_bin" 2>/dev/null || echo 0)" -eq 512 ] || {
        echo "ROLLBACK: refusing MBR restore: backup must be exactly 512 bytes" >&2
        return 1
    }
    if [ -n "$expected_sha256" ]; then
        actual_sha256="$(sha256sum -- "$backup_bin" | awk '{print $1}')" || return 1
        if [ "$actual_sha256" != "$expected_sha256" ]; then
            echo "ROLLBACK: refusing MBR restore: backup SHA-256 mismatch" >&2
            return 1
        fi
    fi

    # Guard against same-path disk substitution by matching the 4-byte NT disk signature
    # at offsets 440-443, and restore ONLY the 440-byte bootstrap code (offsets 0-439).
    backup_sig="$(dd if="$backup_bin" bs=1 skip=440 count=4 status=none | od -An -tx1 | tr -d ' \n')" || return 1
    current_sig="$(dd if="$target_disk" bs=1 skip=440 count=4 status=none | od -An -tx1 | tr -d ' \n')" || return 1
    if [ -z "$backup_sig" ] || [ "$current_sig" != "$backup_sig" ]; then
        echo "ROLLBACK: refusing MBR restore because disk signature mismatch (offsets 440-443)" >&2
        return 1
    fi
    pre_tail="$(dd if="$target_disk" bs=1 skip=440 count=72 status=none | sha256sum | awk '{print $1}')" || return 1

    echo "ROLLBACK: restoring pre-GRUB MBR 440-byte boot code from $backup_bin"
    dd if="$backup_bin" of="$target_disk" bs=440 count=1 conv=notrunc,fsync status=none || return 1
    sync || return 1

    post_tail="$(dd if="$target_disk" bs=1 skip=440 count=72 status=none | sha256sum | awk '{print $1}')" || return 1
    if [ "$post_tail" != "$pre_tail" ]; then
        echo "ROLLBACK: MBR protected tail (offsets 440-511) changed unexpectedly during restore" >&2
        return 1
    fi
}

gaslux_backup_mbr_and_gap() {
    # Ownership-bound backup of sector 0 (512B MBR) AND the post-MBR GRUB embedding
    # gap (sectors 1 .. first_start_sector-1). Never reads or overlaps partition 1.
    # Immutable across retries: refuses to overwrite an existing backup.
    local target_disk="$1"
    local backup_dir="$2"
    local expected_sig="$3"
    local first_start_sector="$4"
    local sector_size="$5"
    local run_id="${6:-${RECOVERY_RUN_ID:-}}"
    local gap_sectors gap_bytes gap_bin gap_sha meta_file actual_sig

    [ -n "$target_disk" ] && [ -e "$target_disk" ] && [ ! -L "$target_disk" ] || {
        echo "ROLLBACK: gap backup target disk missing or symlink: ${target_disk:-<empty>}" >&2
        return 1
    }
    [ -n "$backup_dir" ] && [ ! -L "$backup_dir" ] || {
        echo "ROLLBACK: gap backup directory missing or symlink: ${backup_dir:-<empty>}" >&2
        return 1
    }
    [ -n "$run_id" ] || {
        echo "ROLLBACK: gap backup requires a non-empty transaction run ID" >&2
        return 1
    }
    case "$sector_size" in
        512|4096) ;;
        *) echo "ROLLBACK: unsupported logical sector size for gap backup: $sector_size" >&2; return 1 ;;
    esac
    [[ "$first_start_sector" =~ ^[0-9]+$ ]] && [ "$first_start_sector" -gt 1 ] || {
        echo "ROLLBACK: invalid first_start_sector for gap backup: ${first_start_sector:-<empty>}" >&2
        return 1
    }
    # Cap post-MBR gap backup to 16 MiB to avoid runaway reads on unusual layouts.
    gap_sectors=$((first_start_sector - 1))
    gap_bytes=$((gap_sectors * sector_size))
    if [ "$gap_bytes" -le 0 ] || [ "$gap_bytes" -gt $((16 * 1024 * 1024)) ]; then
        echo "ROLLBACK: post-MBR gap byte size out of safe bounds: $gap_bytes" >&2
        return 1
    fi

    actual_sig="$(dd if="$target_disk" bs=1 skip=440 count=4 status=none | od -An -tx1 | tr -d ' \n')" || return 1
    [ -n "$expected_sig" ] && [ "$actual_sig" = "$expected_sig" ] || {
        echo "ROLLBACK: gap backup disk signature mismatch (expected=$expected_sig actual=${actual_sig:-unknown})" >&2
        return 1
    }

    mkdir -p "$backup_dir" || return 1
    gap_bin="$backup_dir/mbr-and-gap-before-grub.bin"
    gap_sha="$backup_dir/mbr-and-gap-before-grub.sha256"
    meta_file="$backup_dir/mbr-and-gap-before-grub.meta"
    [ ! -L "$gap_bin" ] && [ ! -L "$gap_sha" ] && [ ! -L "$meta_file" ] || {
        echo "ROLLBACK: refusing gap backup overwrite of symlink" >&2
        return 1
    }
    if [ -e "$gap_bin" ] || [ -e "$gap_sha" ] || [ -e "$meta_file" ]; then
        echo "ROLLBACK: refusing to overwrite existing immutable MBR/gap backup" >&2
        return 1
    fi

    dd if="$target_disk" of="$gap_bin" bs="$sector_size" count="$first_start_sector" iflag=fullblock conv=fsync status=none || return 1
    [ "$(stat -c '%s' "$gap_bin" 2>/dev/null || echo 0)" -eq $((first_start_sector * sector_size)) ] || {
        echo "ROLLBACK: gap backup size verification failed" >&2
        return 1
    }
    (cd "$backup_dir" && sha256sum mbr-and-gap-before-grub.bin > mbr-and-gap-before-grub.sha256) || return 1
    printf 'run_id=%s\nsig=%s\nfirst_start_sector=%s\nsector_size=%s\ntotal_bytes=%s\n' \
        "$run_id" "$actual_sig" "$first_start_sector" "$sector_size" "$((first_start_sector * sector_size))" > "$meta_file" || return 1
    printf 'mbr-and-gap\n' > "$backup_dir/recovery-mode" || return 1
    chmod 0600 "$gap_bin" "$gap_sha" "$meta_file" "$backup_dir/recovery-mode" || return 1
    sync
}

gaslux_restore_mbr_and_gap() {
    # Validate EVERYTHING BEFORE modifying the first byte (BIOS-781-02):
    #   1) target & backup integrity (non-symlink, SHA-256, exact size)
    #   2) transaction binding (run_id matches RECOVERY_RUN_ID when set)
    #   3) authoritative disk identity & current logical sector size (block devs)
    #   4) current disk signature (offsets 440..443) matches metadata & backup
    #   5) current partition boundaries start >= meta_start (write extent outside partitions)
    # Only then restore offsets 0..439 and sectors 1..meta_start-1, and independently
    # verify readback SHA-256 of both restored regions and the 72-byte protected tail.
    local target_disk="$1"
    local backup_dir="$2"
    local expected_run_id="${3:-${RECOVERY_RUN_ID:-}}"
    local gap_bin="$backup_dir/mbr-and-gap-before-grub.bin"
    local gap_sha="$backup_dir/mbr-and-gap-before-grub.sha256"
    local meta_file="$backup_dir/mbr-and-gap-before-grub.meta"
    local meta_run meta_sig meta_start meta_ss meta_bytes gap_sectors
    local current_sig current_ss current_first_start

    [ -n "$target_disk" ] && [ -e "$target_disk" ] && [ ! -L "$target_disk" ] || return 1
    [ -d "$backup_dir" ] && [ ! -L "$backup_dir" ] || return 1
    [ -f "$gap_bin" ] && [ ! -L "$gap_bin" ] || return 1
    [ -f "$gap_sha" ] && [ ! -L "$gap_sha" ] || return 1
    [ -f "$meta_file" ] && [ ! -L "$meta_file" ] || return 1

    # 1. Verify gap backup hash and metadata shape.
    (cd "$backup_dir" && sha256sum -c mbr-and-gap-before-grub.sha256 >/dev/null 2>&1) || {
        echo "ROLLBACK: refusing gap restore: SHA-256 verification failed" >&2
        return 1
    }
    meta_run="$(awk -F= '$1=="run_id"{print $2}' "$meta_file")"
    meta_sig="$(awk -F= '$1=="sig"{print $2}' "$meta_file")"
    meta_start="$(awk -F= '$1=="first_start_sector"{print $2}' "$meta_file")"
    meta_ss="$(awk -F= '$1=="sector_size"{print $2}' "$meta_file")"
    meta_bytes="$(awk -F= '$1=="total_bytes"{print $2}' "$meta_file")"

    [ -n "$meta_run" ] || { echo "ROLLBACK: gap metadata missing run_id" >&2; return 1; }
    [[ "$meta_start" =~ ^[0-9]+$ ]] && [ "$meta_start" -gt 1 ] || return 1
    case "$meta_ss" in 512|4096) ;; *) return 1 ;; esac
    [ "$meta_bytes" = "$((meta_start * meta_ss))" ] || return 1
    [ "$(stat -c '%s' "$gap_bin" 2>/dev/null || echo 0)" -eq "$meta_bytes" ] || return 1

    # 2. Mandatory transaction binding (expected_run_id must be non-empty and match).
    if [ -z "$expected_run_id" ] || [ "$meta_run" != "$expected_run_id" ]; then
        echo "ROLLBACK: refusing gap restore: transaction run_id mismatch (meta=$meta_run expected=${expected_run_id:-<empty>})" >&2
        return 1
    fi

    # 3. For real block devices, require authoritative manifest identity, sector size,
    #    and that no partition overlaps sectors 1..meta_start-1 BEFORE any write.
    if [ -b "$target_disk" ]; then
        declare -F disk_matches_manifest >/dev/null 2>&1 || {
            echo "ROLLBACK: refusing gap restore: mandatory disk_matches_manifest helper is unavailable" >&2
            return 1
        }
        [ -n "${TARGET_DISK_PARTITION_TABLE_ID:-}" ] || {
            echo "ROLLBACK: refusing gap restore: mandatory TARGET_DISK_PARTITION_TABLE_ID is missing" >&2
            return 1
        }
        disk_matches_manifest "$target_disk" || {
            echo "ROLLBACK: refusing gap restore: disk_matches_manifest failed for $target_disk" >&2
            return 1
        }
        current_ss="$(blockdev --getss "$target_disk" 2>/dev/null || echo 0)"
        if [ "$current_ss" != "$meta_ss" ]; then
            echo "ROLLBACK: refusing gap restore: logical sector size changed (current=$current_ss meta=$meta_ss)" >&2
            return 1
        fi
        current_first_start="$(parted -sm "$target_disk" unit s print 2>/dev/null | awk -F: 'NR > 2 && $1 ~ /^[0-9]+$/ { s=$2; sub(/s$/, "", s); if (min == "" || s + 0 < min) min = s + 0 } END { print min }')"
        if [ -z "$current_first_start" ] || [ "$current_first_start" -lt "$meta_start" ]; then
            echo "ROLLBACK: refusing gap restore: partition boundary overlaps embedding gap (current=$current_first_start meta=$meta_start)" >&2
            return 1
        fi
    fi

    # 4. Verify current NT disk signature matches metadata BEFORE first write.
    current_sig="$(dd if="$target_disk" bs=1 skip=440 count=4 status=none | od -An -tx1 | tr -d ' \n')" || return 1
    [ -n "$meta_sig" ] && [ "$current_sig" = "$meta_sig" ] || {
        echo "ROLLBACK: refusing gap restore: metadata disk signature mismatch (current=${current_sig:-unknown} meta=$meta_sig)" >&2
        return 1
    }

    # 5. All pre-write validations passed; restore sector 0 (offsets 0..439) via
    #    the single authoritative function, then restore sectors 1..meta_start-1.
    local sector0_tmp sector0_sha
    sector0_tmp="$(mktemp)" || return 1
    if ! dd if="$gap_bin" of="$sector0_tmp" bs=512 count=1 iflag=fullblock status=none; then
        rm -f -- "$sector0_tmp"
        return 1
    fi
    if ! sector0_sha="$(sha256sum -- "$sector0_tmp" | awk '{print $1}')" \
        || ! gaslux_restore_mbr_bootcode_440 "$target_disk" "$sector0_tmp" "$sector0_sha"; then
        rm -f -- "$sector0_tmp"
        return 1
    fi
    rm -f -- "$sector0_tmp"

    gap_sectors=$((meta_start - 1))
    dd if="$gap_bin" of="$target_disk" bs="$meta_ss" skip=1 seek=1 count="$gap_sectors" conv=notrunc,fsync status=none || return 1
    sync || return 1

    # Independent readback verification of restored bootstrap (0..439) and gap (sectors 1..meta_start-1).
    local expected_boot_sha actual_boot_sha expected_gap_sha actual_gap_sha
    expected_boot_sha="$(dd if="$gap_bin" bs=440 count=1 status=none | sha256sum | awk '{print $1}')" || return 1
    actual_boot_sha="$(dd if="$target_disk" bs=440 count=1 status=none | sha256sum | awk '{print $1}')" || return 1
    if [ "$actual_boot_sha" != "$expected_boot_sha" ]; then
        echo "ROLLBACK: independent readback mismatch for restored 440-byte MBR bootstrap" >&2
        return 1
    fi
    expected_gap_sha="$(dd if="$gap_bin" bs="$meta_ss" skip=1 count="$gap_sectors" status=none | sha256sum | awk '{print $1}')" || return 1
    actual_gap_sha="$(dd if="$target_disk" bs="$meta_ss" skip=1 count="$gap_sectors" status=none | sha256sum | awk '{print $1}')" || return 1
    if [ "$actual_gap_sha" != "$expected_gap_sha" ]; then
        echo "ROLLBACK: independent readback mismatch for restored post-MBR embedding gap" >&2
        return 1
    fi
}

gaslux_persist_bootloader_write_intent() {
    # Persist explicit transaction-bound write intent strictly AFTER verified
    # durable backup and IMMEDIATELY BEFORE the first bootloader mutation.
    local intent_dir="$1"
    local run_id="${2:-${RECOVERY_RUN_ID:-}}"
    local intent_file="$intent_dir/bootloader-write-intent"
    local tmp_file

    [ -d "$intent_dir" ] && [ ! -L "$intent_dir" ] || return 1
    [ -n "$run_id" ] || return 1
    [ ! -L "$intent_file" ] || return 1
    tmp_file="$(mktemp "$intent_dir/.bootloader-write-intent.XXXXXX")" || return 1
    if ! printf '%s\n' "$run_id" > "$tmp_file"; then
        rm -f -- "$tmp_file"
        return 1
    fi
    chmod 0600 "$tmp_file" || { rm -f -- "$tmp_file"; return 1; }
    sync "$tmp_file" 2>/dev/null || sync || { rm -f -- "$tmp_file"; return 1; }
    mv -f "$tmp_file" "$intent_file" || { rm -f -- "$tmp_file"; return 1; }
    sync || return 1
}

gaslux_persisted_bootloader_write_armed() {
    # Derive recovery authorization from explicit transaction-bound evidence:
    #   1) durable bootloader-write-intent marker matching RECOVERY_RUN_ID, OR
    #   2) canonical installation-state.json with target.bootloader-installed in
    #      activeStep, completedSteps, or compensatedSteps (never inferred from
    #      unrelated earlier steps like target.system-configured).
    local state_path="${INSTALLATION_STATE_PATH:-}"
    local expected_plan_id="${RECOVERY_RUN_ID:-}"
    local intent_dir="${MBR_GAP_BACKUP_DIR:-}"

    if [ -n "$intent_dir" ] && [ -f "$intent_dir/bootloader-write-intent" ] && [ ! -L "$intent_dir/bootloader-write-intent" ]; then
        local recorded_id
        recorded_id="$(head -n1 "$intent_dir/bootloader-write-intent" 2>/dev/null || true)"
        if [ -n "$expected_plan_id" ] && [ "$recorded_id" = "$expected_plan_id" ]; then
            return 0
        fi
    fi

    [ -n "$state_path" ] && [ -f "$state_path" ] && [ ! -L "$state_path" ] || return 1
    python3 - "$state_path" "$expected_plan_id" <<'PY'
import json, sys
try:
    with open(sys.argv[1], "r", encoding="utf-8") as fh:
        data = json.load(fh)
except Exception:
    raise SystemExit(1)
if not isinstance(data, dict) or data.get("schemaVersion") != 1:
    raise SystemExit(1)
expected_plan_id = sys.argv[2]
if expected_plan_id and data.get("planId") != expected_plan_id:
    raise SystemExit(1)
active = data.get("activeStep")
completed = data.get("completedSteps")
compensated = data.get("compensatedSteps")
if not isinstance(completed, list) or not isinstance(compensated, list):
    raise SystemExit(1)
target = "target.bootloader-installed"
if active == target or target in completed or target in compensated:
    raise SystemExit(0)
raise SystemExit(1)
PY
}

restore_pre_grub_mbr_best_effort() {
    local target_disk="${WINDOWS_DISK:-$DISK}"
    local load_rc=0

    [ "$LIBERTIX_FIRMWARE_MODE" = bios ] || return 0

    # BIOS-781-01/10: ALWAYS load and validate durable backup BEFORE deciding
    # whether restoration is required. Failure to access or validate durable
    # recovery evidence (rc != 0 && rc != 3) is ALWAYS RECOVERY_REQUIRED, never
    # treated as NOT_REQUIRED merely because volatile BOOTLOADER_WRITE_STARTED=false.
    load_bios_mbr_backup_for_rollback || load_rc=$?
    if [ "$load_rc" -eq 3 ]; then
        if [ "${BOOTLOADER_WRITE_STARTED:-false}" = true ] || gaslux_persisted_bootloader_write_armed; then
            echo "ROLLBACK_STATUS=RECOVERY_REQUIRED reason=durable_backup_absent_while_armed" >&2
            return 1
        fi
        echo "ROLLBACK_STATUS=NOT_REQUIRED reason=no_durable_backup_and_unarmed"
        return 0
    elif [ "$load_rc" -ne 0 ]; then
        echo "ROLLBACK_STATUS=RECOVERY_REQUIRED reason=durable_backup_load_failed rc=$load_rc" >&2
        return 1
    fi

    if [ "${BOOTLOADER_WRITE_STARTED:-false}" != true ] && ! gaslux_persisted_bootloader_write_armed; then
        echo "ROLLBACK_STATUS=NOT_REQUIRED reason=unarmed_transaction"
        return 0
    fi

    case "${MBR_BACKUP_MODE:-}" in
        mbr-and-gap)
            [ -n "${MBR_GAP_BACKUP_DIR:-}" ] && [ -f "$MBR_GAP_BACKUP_DIR/mbr-and-gap-before-grub.bin" ] || {
                echo "ROLLBACK_STATUS=RECOVERY_REQUIRED reason=required_gap_backup_missing" >&2
                return 1
            }
            if gaslux_restore_mbr_and_gap "$target_disk" "$MBR_GAP_BACKUP_DIR" "${RECOVERY_RUN_ID:-}"; then
                echo "ROLLBACK_STATUS=RESTORED mode=mbr-and-gap"
                return 0
            fi
            echo "ROLLBACK_STATUS=RECOVERY_REQUIRED reason=gap_restore_failed" >&2
            return 1
            ;;
        legacy-mbr-only)
            if gaslux_restore_mbr_bootcode_440 "$target_disk" "$MBR_BACKUP"; then
                echo "ROLLBACK_STATUS=RESTORED mode=legacy-mbr-only"
                return 0
            fi
            echo "ROLLBACK_STATUS=RECOVERY_REQUIRED reason=legacy_mbr_restore_failed" >&2
            return 1
            ;;
        *)
            echo "ROLLBACK_STATUS=RECOVERY_REQUIRED reason=unknown_backup_mode mode=${MBR_BACKUP_MODE:-<empty>}" >&2
            return 1
            ;;
    esac
}

delete_transaction_partition_best_effort() {
    local holders fuser_output=""

    firmware_resolve_rollback_partition
    if [ -n "$NEW_PART" ] && [ -b "$NEW_PART" ]; then
        NEW_PART_NUM="${NEW_PART_NUM:-$(partition_number "$NEW_PART")}"
        if firmware_rollback_partition_is_owned "$NEW_PART"; then
            for _ in $(seq 1 10); do
                holders="$(find "/sys/class/block/$(basename "$NEW_PART")/holders" \
                    -mindepth 1 -maxdepth 1 -printf '%f ' 2>/dev/null || true)"
                if ! findmnt -rn -S "$NEW_PART" | grep -q . \
                    && [ -z "$holders" ] \
                    && ! fuser_output=$(fuser "$NEW_PART" 2>&1); then
                    break
                fi
                sleep 1
            done

            holders="$(find "/sys/class/block/$(basename "$NEW_PART")/holders" \
                -mindepth 1 -maxdepth 1 -printf '%f ' 2>/dev/null || true)"
            if findmnt -rn -S "$NEW_PART" | grep -q .; then
                echo "ROLLBACK: cannot delete $NEW_PART because it is still mounted"
            elif [ -n "$holders" ]; then
                echo "ROLLBACK: cannot delete $NEW_PART because kernel holders remain: $holders"
            elif fuser_output=$(fuser "$NEW_PART" 2>&1); then
                echo "ROLLBACK: cannot delete $NEW_PART because direct device users remain"
                [ -z "$fuser_output" ] || printf '%s\n' "$fuser_output"
            else
                echo "ROLLBACK: deleting temporary Linux partition $NEW_PART"
                if parted -s "$DISK" rm "$NEW_PART_NUM"; then
                    sync || true
                    partprobe "$DISK" 2>/dev/null || true
                    udevadm settle 2>/dev/null || true
                else
                    echo "ROLLBACK: deleting $NEW_PART failed"
                fi
            fi
        else
            echo "ROLLBACK: refusing to delete unexpected partition $NEW_PART"
        fi
    fi

    if [ -n "$NEW_PART_NUM" ] \
        && parted -sm "$DISK" print 2>/dev/null \
            | awk -F: -v n="$NEW_PART_NUM" '$1==n{found=1} END{exit !found}'; then
        echo "ROLLBACK: skipping Windows resize because transaction partition $NEW_PART_NUM is still present"
        debug_disk_state || true
        return 1
    fi
}

assert_source_restore_extent_is_free() {
    local disk="$1" source_number="$2" source_offset="$3" original_size="$4"
    local layout number start end rest found=0 original_end
    original_end=$((source_offset + original_size))
    layout="$(parted -sm "$disk" unit B print 2>/dev/null)" || return 1
    while IFS=: read -r number start end rest; do
        [[ "$number" =~ ^[0-9]+$ ]] || continue
        start="${start%B}"
        end="${end%B}"
        [[ "$start" =~ ^[0-9]+$ && "$end" =~ ^[0-9]+$ ]] || return 1
        [ "$end" -ge "$start" ] || return 1
        if [ "$number" -eq "$source_number" ]; then
            [ "$start" -eq "$source_offset" ] && [ "$end" -lt "$original_end" ] || return 1
            found=$((found + 1))
        elif [ "$start" -lt "$original_end" ] && [ "$end" -ge "$source_offset" ]; then
            echo "ROLLBACK: original source extent overlaps partition $number" >&2
            return 1
        fi
    done <<< "$layout"
    [ "$found" -eq 1 ]
}

restore_windows_partition_best_effort() {
    local source_part="${ALLOCATION_SOURCE_PART:-$WINDOWS_PART}"
    local source_offset="${ALLOCATION_SOURCE_OFFSET_BYTES:-$WINDOWS_PARTITION_OFFSET_BYTES}"
    local source_size="${ALLOCATION_SOURCE_SIZE_BYTES:-$WINDOWS_PARTITION_SIZE_BYTES}"
    local logical_sector original_end_bytes original_end_sector
    local recovery_start_sector windows_number

    allocation_source_filesystem_matches_manifest "$source_part" || {
        echo "ROLLBACK: source NTFS identity cannot be verified before restoring its extent"
        return 1
    }

    windows_number="$(partition_number "$source_part")"
    logical_sector="$(blockdev --getss "$DISK" 2>/dev/null || echo 0)"
    [ "$logical_sector" -eq 512 ] || [ "$logical_sector" -eq 4096 ] || {
        echo "ROLLBACK: unsupported logical sector size: $logical_sector"
        return 1
    }
    [ "${source_offset:-0}" -gt 0 ] 2>/dev/null || {
        echo "ROLLBACK: original Windows partition offset is unavailable"
        return 1
    }
    [ "${source_size:-0}" -gt 0 ] 2>/dev/null || {
        echo "ROLLBACK: original Windows partition size is unavailable"
        return 1
    }

    original_end_bytes=$((source_offset + source_size))
    original_end_sector="$(bytes_to_logical_sectors \
        "$original_end_bytes" "$logical_sector")" || {
        echo "ROLLBACK: original Windows partition end is not sector-aligned"
        return 1
    }
    [ "$original_end_sector" -gt 0 ] || {
        echo "ROLLBACK: original Windows partition geometry is invalid"
        return 1
    }
    recovery_start_sector="$(bytes_to_logical_sectors \
        "$RECOVERY_PARTITION_OFFSET_BYTES" "$logical_sector")" || {
        echo "ROLLBACK: recovery partition offset is not sector-aligned"
        return 1
    }
    if [ "${SEPARATE_ALLOCATION_DISK:-false}" != true ] && \
        [ "$original_end_sector" -gt "$recovery_start_sector" ] && \
        { [ "$LIBERTIX_FIRMWARE_MODE" = "bios" ] || \
          [ $((RECOVERY_PARTITION_OFFSET_BYTES + RECOVERY_PARTITION_SIZE_BYTES)) -gt \
              "$source_offset" ]; }; then
        echo "ROLLBACK: original Windows partition would overlap Recovery"
        return 1
    fi

    # Recovery must reproduce the captured geometry, not consume every sector
    # before Recovery. Cloned layouts may intentionally contain a pre-existing
    # gap, and growing C: into that gap would make rollback non-reversible.
    assert_source_restore_extent_is_free "$DISK" "$windows_number" \
        "$source_offset" "$source_size" || {
        echo "ROLLBACK: source identity or free extent cannot be verified before resize"
        return 1
    }
    echo "ROLLBACK: restoring source partition $source_part to its original end"
    resize_partition_size_sectors \
        "$DISK" "$windows_number" \
        "$((source_size / logical_sector))" || {
        echo "ROLLBACK: partition resize failed"
        return 1
    }

    partprobe "$DISK" 2>/dev/null || true
    udevadm settle 2>/dev/null || true
    [ "$(partition_start_bytes "$DISK" "$source_part" || true)" = \
        "$source_offset" ] || {
        echo "ROLLBACK: Windows partition start changed unexpectedly"
        return 1
    }
    [ "$(blockdev --getsize64 "$source_part" 2>/dev/null || echo 0)" = \
        "$source_size" ] || {
        echo "ROLLBACK: Windows partition size was not restored"
        return 1
    }
    echo "ROLLBACK: growing NTFS filesystem"
    ntfsresize -f "$source_part" <<< "y" && ntfsfix -d "$source_part" || {
        echo "ROLLBACK: NTFS growth or verification failed"
        return 1
    }
}

rollback_windows_layout_best_effort() {
    local rollback_ok=false boot_restore_ok=true state_rollback_ok=true

    [ "$INSTALL_SUCCESS" = false ] || return 0
    [ "$ROLLBACK_ATTEMPTED" = false ] || return 0
    ROLLBACK_ATTEMPTED=true

    echo "=== ROLLBACK: best-effort Windows layout restore ==="
    resolve_rollback_storage_best_effort || return 1
    # Beginning rollback mirrors the state to the resolved Windows partition.
    begin_installation_state_rollback || state_rollback_ok=false
    cleanup_live_mounts_best_effort
    swapoff -a 2>/dev/null || true

    restore_pre_grub_mbr_best_effort || boot_restore_ok=false
    firmware_prepare_rollback_best_effort || boot_restore_ok=false
    delete_transaction_partition_best_effort || return 1
    firmware_cleanup_partition_container_best_effort || return 1
    if restore_windows_partition_best_effort; then
        [ "$boot_restore_ok" = true ] && rollback_ok=true
    fi
    firmware_restore_boot_state_best_effort || rollback_ok=false

    if [ -n "$RECOVERY_GEOMETRY_BEFORE" ]; then
        echo "ROLLBACK: recovery before=$RECOVERY_GEOMETRY_BEFORE"
        echo "ROLLBACK: recovery after=$(recovery_geometry "${WINDOWS_DISK:-$DISK}")"
    fi
    debug_disk_state || true

    if [ "$rollback_ok" = true ]; then
        for rollback_step in \
            "target.bootloader-installed" \
            "target.system-configured" \
            "live.distribution-extracted" \
            "live.target-filesystem-created" \
            "live.installer-partition-expanded" \
            "windows.temporary-boot-prepared" \
            "windows.live-media-prepared" \
            "windows.installer-partition-created" \
            "windows.system-volume-shrunk" \
            "windows.recovery-armed"; do
            compensate_installation_state_step "$rollback_step" || state_rollback_ok=false
        done
        if [ "$state_rollback_ok" = true ]; then
            complete_installation_state_rollback || state_rollback_ok=false
        fi
        if [ "$state_rollback_ok" = true ]; then
            echo "ROLLBACK: completed best-effort Windows layout restore"
            return 0
        fi
        echo "ROLLBACK: physical restore completed but durable rollback state is incomplete"
    fi
    return 1
}

fail_and_exit() {
    local rc="$1"
    local message="$2"

    trap - ERR
    set +e
    echo "ERROR: $message"
    # Release the ISO loop and NTFS mounts before persisting the failed state.
    # The durable state mirror must never race an existing read-only mount.
    cleanup_live_mounts_best_effort
    fail_installation_state_best_effort "$rc" "$message"
    debug_disk_state || true
    if rollback_windows_layout_best_effort; then
        emit_install_result false "$rc" "completed"
    else
        emit_install_result false "$rc" "skipped-or-failed"
    fi
    firmware_write_failure_marker_best_effort "$rc"
    # A shutdown may continue as soon as the transactional child exits. Flush
    # the durable ledger, rollback markers, filesystem metadata, and logs first.
    sync || true
    exit "$rc"
}
