#!/bin/bash
set -Eeuo pipefail

# Q4OS 6.11 r2 UEFI/GPT native Calamares-guarded installation backend for Gaslux.
#
# Reuses gaslux_q4os_calamares_adapter.py (enforces installEFIFallback=false,
# preserves shared EFI/BOOT/BOOTX64.EFI and EFI/Microsoft/Boot/bootmgfw.efi,
# uses Debian 13 + APT + update-initramfs + GRUB with --no-nvram).

readonly Q4OS_LIB_DIR="${GASLUX_LIB_DIR:-/usr/local/lib/libertix}"
readonly Q4OS_EFI_OWNER_DIR="/mnt/target/boot/efi/EFI/Gaslux-Q4OS"
readonly Q4OS_EFI_OWNER_MARKER="$Q4OS_EFI_OWNER_DIR/.gaslux-owner"
readonly Q4OS_BOOT_DESC="Gaslux-Q4OS"
readonly Q4OS_BOOT_LOADER='\EFI\Gaslux-Q4OS\grubx64.efi'

die() { printf '%s\n' "GASLUX_Q4OS_ERROR: $*" >&2; exit 1; }

verify_q4os_lab_authorization_or_die() {
    [ "${GASLUX_DISPOSABLE_VM:-}" = "I_ACCEPT_DISPOSABLE_VM_ONLY" ] || \
        die "Q4OS native execution requires GASLUX_DISPOSABLE_VM=I_ACCEPT_DISPOSABLE_VM_ONLY"
    command -v systemd-detect-virt >/dev/null 2>&1 || \
        die "Cannot verify virtualization environment"
    case "$(systemd-detect-virt --vm 2>/dev/null || true)" in
        kvm|qemu) ;;
        *) die "Refusing Q4OS native execution outside QEMU/KVM disposable VM" ;;
    esac
}

verify_q4os_live_host_or_die() {
    [ -r /etc/os-release ] || die "Missing /etc/os-release; Q4OS live host required"
    grep -qxE 'ID="?debian"?' /etc/os-release || \
        die "Q4OS 6.11 live host must report ID=debian"
    grep -qxE 'VERSION_ID="?13"?' /etc/os-release || \
        die "Q4OS 6.11 live host must report VERSION_ID=13"
    [ -r /etc/q4os_version ] || die "Missing /etc/q4os_version marker on live host"
    [ -d /sys/firmware/efi/efivars ] || die "Q4OS native UEFI backend requires UEFI boot"
    python3 - <<'PY' || die "Secure Boot not provably disabled"
from pathlib import Path
p = list(Path('/sys/firmware/efi/efivars').glob('SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c'))
if len(p) != 1 or len(p[0].read_bytes()) != 5 or p[0].read_bytes()[4] != 0:
    raise SystemExit('Secure Boot enabled or unknown')
PY
}

rollback_q4os_efi_or_die() {
    local expected_run_id="${1:-${RECOVERY_RUN_ID:-}}"
    local win_bootmgfw="/mnt/target/boot/efi/EFI/Microsoft/Boot/bootmgfw.efi"
    local shared_fallback="/mnt/target/boot/efi/EFI/BOOT/BOOTX64.EFI"
    local bootentries_py="$Q4OS_LIB_DIR/libertix-uefi-bootentries.py"
    local owner_run owner_bootnum owner_esp_num owner_esp_guid owner_loader
    local nvram_before matched_nums current_bootnext win_sha_before win_sha_after fb_sha_before fb_sha_after

    [ -n "$expected_run_id" ] || die "rollback requires recovery run ID"
    [ -d "$Q4OS_EFI_OWNER_DIR" ] && [ ! -L "$Q4OS_EFI_OWNER_DIR" ] || return 0
    [ -f "$Q4OS_EFI_OWNER_MARKER" ] && [ ! -L "$Q4OS_EFI_OWNER_MARKER" ] || \
        die "Refusing Q4OS EFI rollback: missing .gaslux-owner marker"

    mapfile -t _owner_lines < "$Q4OS_EFI_OWNER_MARKER"
    owner_run="${_owner_lines[0]:-}"
    owner_bootnum="${_owner_lines[1]:-}"
    owner_esp_num="${_owner_lines[2]:-}"
    owner_esp_guid="${_owner_lines[3]:-}"
    owner_loader="${_owner_lines[4]:-}"
    [ "$owner_run" = "$expected_run_id" ] || \
        die "Refusing Q4OS EFI rollback: owner run ID mismatch"
    [ "$owner_loader" = "$Q4OS_BOOT_LOADER" ] || \
        die "Refusing Q4OS EFI rollback: owner loader path mismatch"

    win_sha_before="$(sha256sum -- "$win_bootmgfw" | awk '{print $1}')"
    fb_sha_before=""
    [ -f "$shared_fallback" ] && fb_sha_before="$(sha256sum -- "$shared_fallback" | awk '{print $1}')"

    if [ -n "$owner_bootnum" ] && command -v efibootmgr >/dev/null 2>&1 && [ -f "$bootentries_py" ]; then
        nvram_before="$(efibootmgr -v 2>/dev/null || true)"
        matched_nums="$(printf '%s\n' "$nvram_before" | python3 "$bootentries_py" \
            --description "$Q4OS_BOOT_DESC" \
            --loader-path "$Q4OS_BOOT_LOADER" \
            --partition-number "$owner_esp_num" \
            --partition-guid "$owner_esp_guid" || true)"
        if printf '%s\n' "$matched_nums" | grep -Fxqi "$owner_bootnum"; then
            run_logged efibootmgr -b "$owner_bootnum" -B
            current_bootnext="$(printf '%s\n' "$nvram_before" | awk '/^BootNext:/{print $2; exit}')"
            if [ -n "$current_bootnext" ] && [ "${current_bootnext^^}" = "${owner_bootnum^^}" ]; then
                run_logged efibootmgr -N
            fi
        else
            die "Refusing to delete Boot$owner_bootnum: does not match owned Gaslux-Q4OS entry"
        fi
    fi

    rm -rf -- "$Q4OS_EFI_OWNER_DIR"
    [ ! -e "$Q4OS_EFI_OWNER_DIR" ] && [ ! -L "$Q4OS_EFI_OWNER_DIR" ] || \
        die "Owned $Q4OS_EFI_OWNER_DIR still exists after rollback"

    win_sha_after="$(sha256sum -- "$win_bootmgfw" | awk '{print $1}')"
    [ "$win_sha_before" = "$win_sha_after" ] || \
        die "Windows Boot Manager changed during Q4OS EFI rollback"
    if [ -n "$fb_sha_before" ]; then
        fb_sha_after="$(sha256sum -- "$shared_fallback" | awk '{print $1}')"
        [ "$fb_sha_before" = "$fb_sha_after" ] || \
            die "Shared EFI/BOOT/BOOTX64.EFI fallback changed during Q4OS EFI rollback"
    fi
    sync
}

install_q4os_target_and_bootloader_or_die() {
    local squashfs_path root_uuid esp_part esp_num esp_guid esp_uuid
    local win_bootmgfw win_sha_before win_sha_after shared_fallback fb_sha_before fb_sha_after q4os_bootnum

    verify_q4os_lab_authorization_or_die
    verify_q4os_live_host_or_die
    [ "${LIBERTIX_FIRMWARE_MODE:-}" = "uefi" ] || \
        die "Q4OS native executor currently supports UEFI/GPT only"
    [ "${SECURE_BOOT_ENABLED:-false}" = "false" ] || \
        die "Q4OS requires Secure Boot disabled"

    # Guard against Calamares installEFIFallback=true risk by installing GRUB strictly
    # into our isolated EFI/Gaslux-Q4OS directory with --no-nvram (never touching EFI/BOOT).
    if [ -f /etc/calamares/modules/bootloader.conf ]; then
        echo "Calamares bootloader.conf detected:"
        grep -iE 'installEFIFallback|efiBootLoader' /etc/calamares/modules/bootloader.conf || true
    fi

    esp_part="$(find_esp_partition)"
    [ -n "$esp_part" ] && [ -b "$esp_part" ] || die "UEFI ESP not found"
    esp_num="$(partition_number "$esp_part")"
    esp_guid="$(blkid -s PARTUUID -o value "$esp_part" | tr '[:upper:]' '[:lower:]')"
    esp_uuid="$(blkid -s UUID -o value "$esp_part" | tr '[:lower:]' '[:upper:]')"
    root_uuid="$(blkid -s UUID -o value "$NEW_PART" | tr '[:upper:]' '[:lower:]')"
    [ -n "$root_uuid" ] && [ -n "$esp_guid" ] && [ -n "$esp_uuid" ] || \
        die "Missing root/ESP UUIDs"

    # Validate Q4OS Calamares adapter target plan (installEfiFallback=False).
    PYTHONPATH="$Q4OS_LIB_DIR" \
    TX_ID="$RECOVERY_RUN_ID" \
    ROOT_UUID="$root_uuid" \
    DISK_GUID="$(blkid -s PTUUID -o value "$WINDOWS_DISK" | tr '[:upper:]' '[:lower:]')" \
    python3 - <<'PY' || die "Q4OS Calamares adapter target plan rejected"
import os
from gaslux_q4os_calamares_adapter import validate_calamares_target_plan

validate_calamares_target_plan({
    "sourceKind": "native-live-calamares",
    "transactionId": os.environ["TX_ID"],
    "diskIdentity": f"gpt-disk-guid:{os.environ['DISK_GUID']}",
    "secureBootEnabled": False,
    "eraseDisk": False,
    "interactivePartitioning": False,
    "formatWindowsEsp": False,
    "grubInstallForce": False,
    "installEfiFallback": False,
    "firmware": "uefi",
    "partitionStyle": "gpt",
    "logicalSectorSize": 512,
    "espWritePaths": ["efi/gaslux-q4os/grubx64.efi"],
    "partitions": [
        {
            "mountPoint": "/",
            "role": "linux-root",
            "filesystem": "ext4",
            "uuid": os.environ["ROOT_UUID"],
            "ownedByTransaction": True,
            "startByte": 1024 * 1024 * 1024 * 2,
            "sizeBytes": 1024 * 1024 * 1024 * 20,
        }
    ],
})
PY

    mapfile -t squash_list < <(find /run/live/medium/live /cdrom/live -maxdepth 2 -type f -name '*.squashfs' 2>/dev/null | sort -u)
    [ "${#squash_list[@]}" -eq 1 ] || die "Expected exactly one Q4OS live squashfs (found ${#squash_list[@]})"
    squashfs_path="${squash_list[0]}"

    mkdir -p /mnt/target
    mountpoint -q /mnt/target || run_logged mount "$NEW_PART" /mnt/target
    run_logged unsquashfs -f -d /mnt/target "$squashfs_path"

    mkdir -p /mnt/target/boot/efi
    mountpoint -q /mnt/target/boot/efi || run_logged mount -t vfat "$esp_part" /mnt/target/boot/efi
    win_bootmgfw="/mnt/target/boot/efi/EFI/Microsoft/Boot/bootmgfw.efi"
    shared_fallback="/mnt/target/boot/efi/EFI/BOOT/BOOTX64.EFI"
    [ -f "$win_bootmgfw" ] && [ ! -L "$win_bootmgfw" ] || die "Windows Boot Manager missing on ESP"
    win_sha_before="$(sha256sum -- "$win_bootmgfw" | awk '{print $1}')"
    fb_sha_before=""
    [ -f "$shared_fallback" ] && fb_sha_before="$(sha256sum -- "$shared_fallback" | awk '{print $1}')"

    # Configure target fstab, hostname, user, initramfs, and isolated GRUB.
    cat > /mnt/target/etc/fstab <<EOF
UUID=$root_uuid / ext4 defaults 0 1
UUID=$esp_uuid /boot/efi vfat umask=0077 0 2
EOF
    printf '%s\n' "$COMPUTER_NAME" > /mnt/target/etc/hostname
    printf '127.0.0.1 localhost\n127.0.1.1 %s\n' "$COMPUTER_NAME" > /mnt/target/etc/hosts

    for mp in dev dev/pts proc sys run; do
        mountpoint -q "/mnt/target/$mp" || mount --bind "/$mp" "/mnt/target/$mp"
    done
    if ! chroot /mnt/target id "$USERNAME" >/dev/null 2>&1; then
        run_logged chroot /mnt/target useradd -m -s /bin/bash -G sudo "$USERNAME"
    fi
    printf '%s:%s\n' "$USERNAME" "$PASSWORD_HASH" | chroot /mnt/target chpasswd --encrypted
    printf '%%sudo ALL=(ALL:ALL) ALL\n' > /mnt/target/etc/sudoers.d/10-gaslux-sudo
    chmod 0440 /mnt/target/etc/sudoers.d/10-gaslux-sudo
    if [ ! -f /mnt/target/usr/lib/grub/x86_64-efi/modinfo.sh ]; then
        if [ -r /etc/resolv.conf ]; then
            rm -f /mnt/target/etc/resolv.conf
            cp /etc/resolv.conf /mnt/target/etc/resolv.conf
        fi
        run_logged env DEBIAN_FRONTEND=noninteractive chroot /mnt/target apt-get update || \
            die "apt-get update failed inside Q4OS target"
        run_logged env DEBIAN_FRONTEND=noninteractive chroot /mnt/target apt-get install -y --no-install-recommends grub-efi-amd64 grub-efi-amd64-bin efibootmgr || \
            die "Failed to install grub-efi-amd64-bin into Q4OS target"
    fi
    if [ -x /mnt/target/usr/sbin/update-initramfs.distrib ]; then
        run_logged chroot /mnt/target /usr/sbin/update-initramfs.distrib -u -k all
    else
        run_logged chroot /mnt/target update-initramfs -u -k all
    fi

    # Isolated EFI/Gaslux-Q4OS install with --no-nvram and NO removable/fallback flag!
    mkdir -p "$Q4OS_EFI_OWNER_DIR"
    printf '%s\n' "$RECOVERY_RUN_ID" > "$Q4OS_EFI_OWNER_MARKER"
    run_logged chroot /mnt/target grub-install \
        --target=x86_64-efi \
        --efi-directory=/boot/efi \
        --bootloader-id="$Q4OS_BOOT_DESC" \
        --no-nvram \
        --recheck
    [ -f "$Q4OS_EFI_OWNER_DIR/grubx64.efi" ] || \
        die "grub-install did not produce $Q4OS_EFI_OWNER_DIR/grubx64.efi"
    if [ "${GASLUX_Q4OS_SERIAL_CONSOLE:-0}" = "1" ]; then
        mkdir -p /mnt/target/etc/default/grub.d
        cat > /mnt/target/etc/default/grub.d/99-gaslux-serial.cfg <<'EOF'
GRUB_CMDLINE_LINUX_DEFAULT="quiet console=tty0 console=ttyS0,115200n8"
GRUB_TERMINAL="console serial"
GRUB_SERIAL_COMMAND="serial --speed=115200 --unit=0 --word=8 --parity=no --stop=1"
EOF
        chroot /mnt/target systemctl enable serial-getty@ttyS0.service >/dev/null 2>&1 || true
    fi
    run_logged chroot /mnt/target update-grub

    win_sha_after="$(sha256sum -- "$win_bootmgfw" | awk '{print $1}')"
    [ "$win_sha_before" = "$win_sha_after" ] || \
        die "Windows Boot Manager changed during Q4OS GRUB install"
    if [ -n "$fb_sha_before" ]; then
        fb_sha_after="$(sha256sum -- "$shared_fallback" | awk '{print $1}')"
        [ "$fb_sha_before" = "$fb_sha_after" ] || \
            die "Shared EFI/BOOT/BOOTX64.EFI fallback changed during Q4OS GRUB install"
    fi

    run_logged efibootmgr -c -d "$WINDOWS_DISK" -p "$esp_num" \
        -L "$Q4OS_BOOT_DESC" -l "$Q4OS_BOOT_LOADER"
    q4os_bootnum="$(efibootmgr -v 2>/dev/null | python3 "$Q4OS_LIB_DIR/libertix-uefi-bootentries.py" \
        --description "$Q4OS_BOOT_DESC" \
        --loader-path "$Q4OS_BOOT_LOADER" \
        --partition-number "$esp_num" \
        --partition-guid "$esp_guid" | head -n1 || true)"
    [ -n "$q4os_bootnum" ] || die "Failed to verify registered Gaslux-Q4OS NVRAM entry"
    printf '%s\n%s\n%s\n%s\n%s\n' \
        "$RECOVERY_RUN_ID" \
        "$q4os_bootnum" \
        "$esp_num" \
        "$esp_guid" \
        "$Q4OS_BOOT_LOADER" > "$Q4OS_EFI_OWNER_MARKER"
    sync
}

rollback_q4os_bios_mbr_or_die() {
    # Reuse durable Windows-volume MBR backup and 440-byte restore without deleting
    # recovery evidence prior to independent restoration verification.
    # shellcheck source=assets/live/gaslux-bios-mbr-common.sh
    source "$Q4OS_LIB_DIR/gaslux-bios-mbr-common.sh"
    declare -F restore_pre_grub_mbr_best_effort >/dev/null 2>&1 || \
        die "Durable rollback helper restore_pre_grub_mbr_best_effort is unavailable"
    restore_pre_grub_mbr_best_effort || \
        die "Q4OS BIOS/MBR durable 440-byte MBR restore failed"
}

install_q4os_bios_mbr_target_and_bootloader_or_die() {
    local squashfs_path root_uuid q4os_ver start_sectors start_bytes size_bytes primary_count free_slots
    # shellcheck source=assets/live/gaslux-bios-mbr-common.sh
    source "$Q4OS_LIB_DIR/gaslux-bios-mbr-common.sh"

    verify_q4os_lab_authorization_or_die
    [ -r /etc/os-release ] || die "Missing /etc/os-release; Q4OS live host required"
    grep -qxE 'ID="?debian"?' /etc/os-release || \
        die "Q4OS 6.11 live host must report ID=debian"
    grep -qxE 'VERSION_ID="?13"?' /etc/os-release || \
        die "Q4OS 6.11 live host must report VERSION_ID=13"
    [ -r /etc/q4os_version ] || die "Missing /etc/q4os_version marker on live host"
    q4os_ver="$(head -n1 /etc/q4os_version | tr -d '[:space:]')"
    [ -n "$q4os_ver" ] || die "Empty /etc/q4os_version marker on live host"
    [ -f /etc/calamares/modules/bootloader.conf ] || \
        die "Missing Calamares /etc/calamares/modules/bootloader.conf on Q4OS live host"
    gaslux_bios_verify_host_not_uefi_or_die
    [ "${LIBERTIX_FIRMWARE_MODE:-}" = "bios" ] || \
        die "Q4OS BIOS/MBR path requires LIBERTIX_FIRMWARE_MODE=bios"
    [ "${SECURE_BOOT_ENABLED:-false}" = "false" ] || \
        die "Q4OS BIOS/MBR requires Secure Boot disabled"

    gaslux_bios_verify_mbr_disk_or_die "$WINDOWS_DISK" "${EXPECTED_MBR_DISK_SIG:-}" "${TARGET_DISK_SIZE_BYTES:-}"
    declare -F prepare_bios_mbr_backup_or_die >/dev/null 2>&1 || \
        die "Durable backup helper prepare_bios_mbr_backup_or_die is unavailable"

    root_uuid="$(blkid -s UUID -o value "$NEW_PART" | tr '[:upper:]' '[:lower:]')"
    [ -n "$root_uuid" ] || die "Missing Q4OS target root UUID on $NEW_PART"
    start_sectors="$(cat "/sys/class/block/$(basename "$NEW_PART")/start" 2>/dev/null || echo "")"
    [[ "$start_sectors" =~ ^[0-9]+$ ]] || die "Cannot read start sector for $NEW_PART"
    start_bytes="$((start_sectors * 512))"
    size_bytes="$(blockdev --getsize64 "$NEW_PART" 2>/dev/null || echo 0)"
    [ "$size_bytes" -gt 0 ] || die "Invalid target root partition size on $NEW_PART"
    local parted_out sfdisk_out
    parted_out="$(parted -sm "$WINDOWS_DISK" print 2>&1)" || \
        die "Cannot inspect partition table of $WINDOWS_DISK (parted failed); failing closed"
    sfdisk_out="$(sfdisk -d "$WINDOWS_DISK" 2>&1)" || \
        die "Cannot dump partition table of $WINDOWS_DISK (sfdisk failed); failing closed"
    [ -n "$parted_out" ] && [ -n "$sfdisk_out" ] || die "Empty partition-table inspection output; failing closed"
    primary_count="$(awk -F: 'NR > 2 && $1 ~ /^[1-4]$/ { c++ } END { print c + 0 }' <<<"$parted_out")"
    free_slots="$((4 - primary_count))"
    [ "$free_slots" -ge 1 ] && [ "$free_slots" -le 4 ] || \
        die "Q4OS BIOS/MBR requires 1..4 free primary MBR slots (found $free_slots)"
    local uses_ext="false"
    if awk -F: 'NR > 2 && ($1 ~ /^[0-9]+$/ && $1 + 0 > 4) { found=1 } END { exit found ? 0 : 1 }' <<<"$parted_out"; then
        uses_ext="true"
    fi
    if grep -qiE 'type=(5|f|05|0f)([[:space:],]|$)' <<<"$sfdisk_out"; then
        uses_ext="true"
    fi

    # Validate Q4OS native Calamares adapter target plan with measured host values.
    PYTHONPATH="$Q4OS_LIB_DIR" \
    TX_ID="$RECOVERY_RUN_ID" \
    DISK_SIG="$EXPECTED_MBR_DISK_SIG" \
    ROOT_UUID="$root_uuid" \
    ROOT_START="$start_bytes" \
    ROOT_SIZE="$size_bytes" \
    FREE_SLOTS="$free_slots" \
    USES_EXT="$uses_ext" \
    python3 - <<'PY' || die "Q4OS BIOS/MBR Calamares adapter target plan rejected"
import os
from gaslux_q4os_calamares_adapter import validate_calamares_target_plan

validate_calamares_target_plan({
    "sourceKind": "native-live-calamares",
    "transactionId": os.environ["TX_ID"],
    "diskIdentity": f"mbr-disk-sig:{os.environ['DISK_SIG'].lower()}",
    "secureBootEnabled": False,
    "eraseDisk": False,
    "interactivePartitioning": False,
    "formatWindowsEsp": False,
    "grubInstallForce": False,
    "usesExtendedLogicalChain": os.environ["USES_EXT"] == "true",
    "firmware": "bios",
    "partitionStyle": "mbr",
    "logicalSectorSize": 512,
    "mbrFreePrimarySlots": int(os.environ["FREE_SLOTS"]),
    "partitions": [
        {
            "mountPoint": "/",
            "role": "linux-root",
            "filesystem": "ext4",
            "uuid": os.environ["ROOT_UUID"],
            "ownedByTransaction": True,
            "startByte": int(os.environ["ROOT_START"]),
            "sizeBytes": int(os.environ["ROOT_SIZE"]),
        }
    ],
})
PY

    mapfile -t squash_list < <(find /run/live/medium/live /cdrom/live -maxdepth 2 -type f -name '*.squashfs' 2>/dev/null | sort -u)
    [ "${#squash_list[@]}" -eq 1 ] || die "Expected exactly one Q4OS live squashfs (found ${#squash_list[@]})"
    squashfs_path="${squash_list[0]}"

    # Persist verified durable MBR-and-gap backup strictly BEFORE any target or bootloader write.
    prepare_bios_mbr_backup_or_die || \
        die "Pre-GRUB durable MBR backup could not be persisted and verified"

    mkdir -p /mnt/target
    mountpoint -q /mnt/target || run_logged mount "$NEW_PART" /mnt/target
    gaslux_bios_verify_target_mount_or_die /mnt/target "$NEW_PART"
    run_logged unsquashfs -f -d /mnt/target "$squashfs_path"
    complete_installation_state_step "live.distribution-extracted" || \
        die "Failed to complete live.distribution-extracted for Q4OS BIOS/MBR"

    start_installation_state_step "target.system-configured" || \
        die "Failed to start target.system-configured for Q4OS BIOS/MBR"
    gaslux_bios_write_root_only_fstab_or_die /mnt/target "$root_uuid" ext4
    printf '%s\n' "$COMPUTER_NAME" > /mnt/target/etc/hostname
    printf '127.0.0.1 localhost\n127.0.1.1 %s\n' "$COMPUTER_NAME" > /mnt/target/etc/hosts

    for mp in dev dev/pts proc sys run; do
        mountpoint -q "/mnt/target/$mp" || mount --bind "/$mp" "/mnt/target/$mp"
    done
    if ! chroot /mnt/target id "$USERNAME" >/dev/null 2>&1; then
        run_logged chroot /mnt/target useradd -m -s /bin/bash -G sudo "$USERNAME"
    fi
    printf '%s:%s\n' "$USERNAME" "$PASSWORD_HASH" | chroot /mnt/target chpasswd --encrypted
    printf '%%sudo ALL=(ALL:ALL) ALL\n' > /mnt/target/etc/sudoers.d/10-gaslux-sudo
    chmod 0440 /mnt/target/etc/sudoers.d/10-gaslux-sudo

    if [ "${GASLUX_Q4OS_SERIAL_CONSOLE:-0}" = "1" ]; then
        mkdir -p /mnt/target/etc/default/grub.d
        cat > /mnt/target/etc/default/grub.d/99-gaslux-serial.cfg <<'EOF'
GRUB_CMDLINE_LINUX_DEFAULT="console=tty0 console=ttyS0,115200n8 systemd.wants=serial-getty@ttyS0.service"
GRUB_TERMINAL="console serial"
GRUB_SERIAL_COMMAND="serial --speed=115200 --unit=0 --word=8 --parity=no --stop=1"
EOF
        chroot /mnt/target systemctl enable serial-getty@ttyS0.service >/dev/null 2>&1 || true
    fi
    complete_installation_state_step "target.system-configured" || \
        die "Failed to complete target.system-configured for Q4OS BIOS/MBR"

    # Verify GRUB i386-pc modules and persist durable write intent strictly before grub-install.
    gaslux_bios_verify_grub_i386_pc_or_die /mnt/target
    with_windows_mounted_for_mbr_backup persist-intent "$MBR_BACKUP" || \
        die "Durable bootloader write intent could not be persisted before Q4OS GRUB write"
    start_installation_state_step "target.bootloader-installed" || \
        die "Failed to persist armed target.bootloader-installed rollback state before Q4OS GRUB write"
    BOOTLOADER_WRITE_STARTED=true

    run_logged chroot /mnt/target update-initramfs -u
    run_logged chroot /mnt/target grub-install --target=i386-pc --recheck "$WINDOWS_DISK"
    run_logged chroot /mnt/target update-grub
    gaslux_bios_verify_grub_cfg_or_die /mnt/target boot/grub/grub.cfg
    sync
    complete_installation_state_step "target.bootloader-installed" || \
        die "Failed to complete target.bootloader-installed for Q4OS BIOS/MBR"
}

