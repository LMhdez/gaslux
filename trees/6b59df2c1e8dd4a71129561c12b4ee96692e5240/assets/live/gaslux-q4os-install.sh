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
<<<<<<< HEAD
readonly Q4OS_SHIM_LOADER='\EFI\Gaslux-Q4OS\shimx64.efi'
=======
>>>>>>> origin/main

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
<<<<<<< HEAD
    Q4OS_EXPECT_SECURE_BOOT="${SECURE_BOOT_ENABLED:-false}" \
    Q4OS_SIGNED_CHAIN="${GASLUX_Q4OS_SIGNED_CHAIN:-${SECURE_BOOT_ENABLED:-false}}" \
    python3 - <<'PY' || die "Secure Boot firmware state is unknown or contradicts the plan"
import os
from pathlib import Path
p = list(Path('/sys/firmware/efi/efivars').glob('SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c'))
if len(p) != 1 or len(p[0].read_bytes()) != 5:
    raise SystemExit('Secure Boot variable missing or unknown')
actual = p[0].read_bytes()[4]
if actual not in (0, 1):
    raise SystemExit('Secure Boot variable has invalid value')
expected = os.environ['Q4OS_EXPECT_SECURE_BOOT']
if expected not in ('true', 'false'):
    raise SystemExit('SECURE_BOOT_ENABLED must be true or false')
if actual != (1 if expected == 'true' else 0):
    raise SystemExit('Secure Boot firmware state contradicts the installation plan; refusing to change firmware')
# Preparing signed artifacts while Secure Boot is off is a lab-only preinstallation
# step; it never disables Secure Boot or changes firmware keys.
if os.environ.get('Q4OS_SIGNED_CHAIN') not in ('true', 'false'):
    raise SystemExit('GASLUX_Q4OS_SIGNED_CHAIN must be true or false')
PY
}

# Prints partn|partuuid|disk-ptuuid|start-sector|size-bytes for a partition (GUIDs lowercased).
q4os_esp_identity() {
    local partn partuuid ptuuid start size extra
    read -r partn partuuid ptuuid start size extra < <(lsblk -bdnr -o PARTN,PARTUUID,PTUUID,START,SIZE -- "$1" 2>/dev/null) || return 1
    [[ "$partn" =~ ^[0-9]+$ && "$start" =~ ^[0-9]+$ && "$size" =~ ^[0-9]+$ && -n "$partuuid" && -n "$ptuuid" && -z "$extra" ]] || return 1
    printf '%s|%s|%s|%s|%s\n' "$partn" "${partuuid,,}" "${ptuuid,,}" "$start" "$size"
}

=======
    python3 - <<'PY' || die "Secure Boot not provably disabled"
from pathlib import Path
p = list(Path('/sys/firmware/efi/efivars').glob('SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c'))
if len(p) != 1 or len(p[0].read_bytes()) != 5 or p[0].read_bytes()[4] != 0:
    raise SystemExit('Secure Boot enabled or unknown')
PY
}

>>>>>>> origin/main
rollback_q4os_efi_or_die() {
    local expected_run_id="${1:-${RECOVERY_RUN_ID:-}}"
    local win_bootmgfw="/mnt/target/boot/efi/EFI/Microsoft/Boot/bootmgfw.efi"
    local shared_fallback="/mnt/target/boot/efi/EFI/BOOT/BOOTX64.EFI"
    local bootentries_py="$Q4OS_LIB_DIR/libertix-uefi-bootentries.py"
<<<<<<< HEAD
    local owner_run owner_bootnum owner_esp_num owner_esp_guid owner_loader owner_disk_guid owner_esp_start owner_esp_size
=======
    local owner_run owner_bootnum owner_esp_num owner_esp_guid owner_loader
>>>>>>> origin/main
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
<<<<<<< HEAD
    owner_disk_guid="${_owner_lines[5]:-}"
    owner_esp_start="${_owner_lines[6]:-}"
    owner_esp_size="${_owner_lines[7]:-}"
    [ "$owner_run" = "$expected_run_id" ] || \
        die "Refusing Q4OS EFI rollback: owner run ID mismatch"
    [ "$owner_loader" = "$Q4OS_BOOT_LOADER" ] || [ "$owner_loader" = "$Q4OS_SHIM_LOADER" ] || \
        die "Refusing Q4OS EFI rollback: owner loader path mismatch"

    # The marker is only a claim: resolve the ESP actually mounted at the rollback
    # target, re-measure its full identity (partition number, PARTUUID, disk GPT GUID,
    # start sector, size) and require it to equal the install-time record. A block-level
    # clone preserves all of these, so also require the PARTUUID and disk GUID to each
    # resolve to exactly one device; an ambiguous identity refuses before any mutation.
    local esp_mnt esp_dev live_identity owner_identity partuuid_devs disk_matches
    esp_mnt="$(realpath -e -- /mnt/target/boot/efi 2>/dev/null)" || \
        die "Refusing Q4OS EFI rollback: ESP mount path cannot be resolved"
    esp_dev="$(findmnt -n -o SOURCE --mountpoint "$esp_mnt" 2>/dev/null || true)"
    [ -n "$esp_dev" ] || die "Refusing Q4OS EFI rollback: no ESP mounted at $esp_mnt"
    live_identity="$(q4os_esp_identity "$esp_dev")" || \
        die "Refusing Q4OS EFI rollback: cannot measure identity of mounted ESP $esp_dev"
    owner_identity="${owner_esp_num}|${owner_esp_guid,,}|${owner_disk_guid,,}|${owner_esp_start}|${owner_esp_size}"
    [ "${#_owner_lines[@]}" -eq 8 ] && [ "$live_identity" = "$owner_identity" ] || \
        die "Refusing Q4OS EFI rollback: owner marker ESP ($owner_identity) does not match mounted ESP $esp_dev ($live_identity)"
    partuuid_devs="$(blkid -c /dev/null -o device -t "PARTUUID=${owner_esp_guid,,}" 2>/dev/null || true)"
    [ "$(printf '%s\n' "$partuuid_devs" | grep -c .)" -eq 1 ] && \
        [ "$(realpath -e -- "$partuuid_devs" 2>/dev/null)" = "$(realpath -e -- "$esp_dev" 2>/dev/null)" ] || \
        die "Refusing Q4OS EFI rollback: ESP PARTUUID is not uniquely identifiable (devices: ${partuuid_devs//$'\n'/ })"
    disk_matches="$(lsblk -dnr -o PTUUID 2>/dev/null | tr '[:upper:]' '[:lower:]' | grep -cFx -- "${owner_disk_guid,,}" || true)"
    [ "$disk_matches" = 1 ] || \
        die "Refusing Q4OS EFI rollback: disk GPT GUID $owner_disk_guid is not uniquely identifiable ($disk_matches disks)"

=======
    [ "$owner_run" = "$expected_run_id" ] || \
        die "Refusing Q4OS EFI rollback: owner run ID mismatch"
    [ "$owner_loader" = "$Q4OS_BOOT_LOADER" ] || \
        die "Refusing Q4OS EFI rollback: owner loader path mismatch"

>>>>>>> origin/main
    win_sha_before="$(sha256sum -- "$win_bootmgfw" | awk '{print $1}')"
    fb_sha_before=""
    [ -f "$shared_fallback" ] && fb_sha_before="$(sha256sum -- "$shared_fallback" | awk '{print $1}')"

    if [ -n "$owner_bootnum" ] && command -v efibootmgr >/dev/null 2>&1 && [ -f "$bootentries_py" ]; then
        nvram_before="$(efibootmgr -v 2>/dev/null || true)"
        matched_nums="$(printf '%s\n' "$nvram_before" | python3 "$bootentries_py" \
            --description "$Q4OS_BOOT_DESC" \
<<<<<<< HEAD
            --loader-path "$owner_loader" \
=======
            --loader-path "$Q4OS_BOOT_LOADER" \
>>>>>>> origin/main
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
<<<<<<< HEAD
    local esp_identity windows_disk_guid esp_start esp_size _id_num _id_guid _id_disk
    local win_bootmgfw win_sha_before win_sha_after shared_fallback fb_sha_before fb_sha_after q4os_bootnum
    local signed_chain boot_loader kernel_path kernel_ver
=======
    local win_bootmgfw win_sha_before win_sha_after shared_fallback fb_sha_before fb_sha_after q4os_bootnum
>>>>>>> origin/main

    verify_q4os_lab_authorization_or_die
    verify_q4os_live_host_or_die
    [ "${LIBERTIX_FIRMWARE_MODE:-}" = "uefi" ] || \
        die "Q4OS native executor currently supports UEFI/GPT only"
<<<<<<< HEAD
    signed_chain="${GASLUX_Q4OS_SIGNED_CHAIN:-${SECURE_BOOT_ENABLED:-false}}"
    case "$signed_chain" in
        true|false) ;;
        *) die "GASLUX_Q4OS_SIGNED_CHAIN must be true or false" ;;
    esac
    if [ "$signed_chain" = true ]; then
        boot_loader="$Q4OS_SHIM_LOADER"
    else
        boot_loader="$Q4OS_BOOT_LOADER"
    fi
=======
    [ "${SECURE_BOOT_ENABLED:-false}" = "false" ] || \
        die "Q4OS requires Secure Boot disabled"
>>>>>>> origin/main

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

<<<<<<< HEAD
    # Record the ESP identity on the preflight-selected Windows disk for rollback revalidation.
    esp_identity="$(q4os_esp_identity "$esp_part")" || die "Cannot measure ESP identity for $esp_part"
    windows_disk_guid="$(blkid -s PTUUID -o value "$WINDOWS_DISK" | tr '[:upper:]' '[:lower:]')"
    IFS='|' read -r _id_num _id_guid _id_disk esp_start esp_size <<<"$esp_identity"
    [ "$_id_num" = "$esp_num" ] && [ "$_id_guid" = "$esp_guid" ] && [ -n "$windows_disk_guid" ] && \
        [ "$_id_disk" = "$windows_disk_guid" ] || \
        die "ESP identity $esp_identity is not on Windows disk $WINDOWS_DISK ($windows_disk_guid)"

=======
>>>>>>> origin/main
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

<<<<<<< HEAD
    for mp in dev dev/pts proc sys; do
=======
    for mp in dev dev/pts proc sys run; do
>>>>>>> origin/main
        mountpoint -q "/mnt/target/$mp" || mount --bind "/$mp" "/mnt/target/$mp"
    done
    if ! chroot /mnt/target id "$USERNAME" >/dev/null 2>&1; then
        run_logged chroot /mnt/target useradd -m -s /bin/bash -G sudo "$USERNAME"
    fi
    printf '%s:%s\n' "$USERNAME" "$PASSWORD_HASH" | chroot /mnt/target chpasswd --encrypted
    printf '%%sudo ALL=(ALL:ALL) ALL\n' > /mnt/target/etc/sudoers.d/10-gaslux-sudo
    chmod 0440 /mnt/target/etc/sudoers.d/10-gaslux-sudo
<<<<<<< HEAD
    if [ -r /etc/resolv.conf ]; then
        rm -f /mnt/target/etc/resolv.conf
        cp /etc/resolv.conf /mnt/target/etc/resolv.conf
    fi
    if [ ! -f /mnt/target/usr/lib/grub/x86_64-efi/modinfo.sh ] || [ "$signed_chain" = true ]; then
        run_logged env DEBIAN_FRONTEND=noninteractive chroot /mnt/target apt-get update || \
            die "apt-get update failed inside Q4OS target"
        if [ "$signed_chain" = true ]; then
            run_logged env DEBIAN_FRONTEND=noninteractive chroot /mnt/target \
                apt-get install -y --no-install-recommends \
                grub-efi-amd64 grub-efi-amd64-bin grub-efi-amd64-signed \
                shim-signed linux-image-cloud-amd64 efibootmgr || \
                die "Failed to install signed Debian shim/GRUB/kernel into Q4OS target"
        else
            run_logged env DEBIAN_FRONTEND=noninteractive chroot /mnt/target \
                apt-get install -y --no-install-recommends grub-efi-amd64 grub-efi-amd64-bin efibootmgr || \
                die "Failed to install grub-efi-amd64-bin into Q4OS target"
        fi
    fi
    # Q4OS keeps Debian live-tools' update-initramfs wrapper, which no-ops
    # whenever boot=live is on the visible /proc/cmdline. Call the real
    # initramfs-tools script explicitly for the installed signed cloud kernel;
    # "-k all" picks up the live kernel version when /proc is the live one.
    if [ "$signed_chain" = true ]; then
        kernel_path="$(find /mnt/target/boot -maxdepth 1 -type f -size +0c \
            -name 'vmlinuz-*-cloud-amd64' -print | sort -V | tail -n1)"
        [ -n "$kernel_path" ] || \
            die "Signed Debian cloud kernel is missing from Q4OS target"
        kernel_ver="${kernel_path##*/vmlinuz-}"
    fi
    if [ -x /mnt/target/usr/sbin/update-initramfs.orig.initramfs-tools ]; then
        run_logged chroot /mnt/target /usr/sbin/update-initramfs.orig.initramfs-tools -u -k "${kernel_ver:-all}"
    elif [ -x /mnt/target/usr/sbin/update-initramfs.distrib ]; then
        run_logged chroot /mnt/target /usr/sbin/update-initramfs.distrib -u -k "${kernel_ver:-all}"
    else
        run_logged chroot /mnt/target update-initramfs -u -k "${kernel_ver:-all}"
=======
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
>>>>>>> origin/main
    fi

    # Isolated EFI/Gaslux-Q4OS install with --no-nvram and NO removable/fallback flag!
    mkdir -p "$Q4OS_EFI_OWNER_DIR"
    printf '%s\n' "$RECOVERY_RUN_ID" > "$Q4OS_EFI_OWNER_MARKER"
<<<<<<< HEAD
    if [ "$signed_chain" = true ]; then
        run_logged chroot /mnt/target grub-install \
            --target=x86_64-efi \
            --efi-directory=/boot/efi \
            --bootloader-id="$Q4OS_BOOT_DESC" \
            --no-nvram \
            --uefi-secure-boot \
            --recheck
        [ -f /mnt/target/usr/lib/shim/shimx64.efi.signed ] || \
            die "Official Debian signed shimx64.efi.signed is missing from target"
        [ -f /mnt/target/usr/lib/grub/x86_64-efi-signed/grubx64.efi.signed ] || \
            die "Official Debian signed grubx64.efi.signed is missing from target"
        run_logged cp -f /mnt/target/usr/lib/shim/shimx64.efi.signed \
            "$Q4OS_EFI_OWNER_DIR/shimx64.efi"
        run_logged cp -f /mnt/target/usr/lib/grub/x86_64-efi-signed/grubx64.efi.signed \
            "$Q4OS_EFI_OWNER_DIR/grubx64.efi"
        [ -f "$Q4OS_EFI_OWNER_DIR/shimx64.efi" ] || \
            die "Failed to install signed shim into $Q4OS_EFI_OWNER_DIR"
        if [ -f /mnt/target/usr/lib/shim/mmx64.efi.signed ]; then
            run_logged cp -f /mnt/target/usr/lib/shim/mmx64.efi.signed \
                "$Q4OS_EFI_OWNER_DIR/mmx64.efi"
        fi
    else
        run_logged chroot /mnt/target grub-install \
            --target=x86_64-efi \
            --efi-directory=/boot/efi \
            --bootloader-id="$Q4OS_BOOT_DESC" \
            --no-nvram \
            --recheck
    fi
    [ -f "$Q4OS_EFI_OWNER_DIR/grubx64.efi" ] || \
        die "grub-install did not produce $Q4OS_EFI_OWNER_DIR/grubx64.efi"
    if [ "$signed_chain" = true ]; then
        [ -s "/mnt/target/boot/initrd.img-$kernel_ver" ] || \
            die "Initramfs for signed Debian cloud kernel is missing from Q4OS target"
    fi
=======
    run_logged chroot /mnt/target grub-install \
        --target=x86_64-efi \
        --efi-directory=/boot/efi \
        --bootloader-id="$Q4OS_BOOT_DESC" \
        --no-nvram \
        --recheck
    [ -f "$Q4OS_EFI_OWNER_DIR/grubx64.efi" ] || \
        die "grub-install did not produce $Q4OS_EFI_OWNER_DIR/grubx64.efi"
>>>>>>> origin/main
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
<<<<<<< HEAD
        -L "$Q4OS_BOOT_DESC" -l "$boot_loader"
    q4os_bootnum="$(efibootmgr -v 2>/dev/null | python3 "$Q4OS_LIB_DIR/libertix-uefi-bootentries.py" \
        --description "$Q4OS_BOOT_DESC" \
        --loader-path "$boot_loader" \
        --partition-number "$esp_num" \
        --partition-guid "$esp_guid" | head -n1 || true)"
    [ -n "$q4os_bootnum" ] || die "Failed to verify registered Gaslux-Q4OS NVRAM entry"
    printf '%s\n%s\n%s\n%s\n%s\n%s\n%s\n%s\n' \
=======
        -L "$Q4OS_BOOT_DESC" -l "$Q4OS_BOOT_LOADER"
    q4os_bootnum="$(efibootmgr -v 2>/dev/null | python3 "$Q4OS_LIB_DIR/libertix-uefi-bootentries.py" \
        --description "$Q4OS_BOOT_DESC" \
        --loader-path "$Q4OS_BOOT_LOADER" \
        --partition-number "$esp_num" \
        --partition-guid "$esp_guid" | head -n1 || true)"
    [ -n "$q4os_bootnum" ] || die "Failed to verify registered Gaslux-Q4OS NVRAM entry"
    printf '%s\n%s\n%s\n%s\n%s\n' \
>>>>>>> origin/main
        "$RECOVERY_RUN_ID" \
        "$q4os_bootnum" \
        "$esp_num" \
        "$esp_guid" \
<<<<<<< HEAD
        "$boot_loader" \
        "$windows_disk_guid" \
        "$esp_start" \
        "$esp_size" > "$Q4OS_EFI_OWNER_MARKER"
=======
        "$Q4OS_BOOT_LOADER" > "$Q4OS_EFI_OWNER_MARKER"
>>>>>>> origin/main
    sync
}
