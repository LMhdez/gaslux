#!/bin/bash
set -Eeuo pipefail

# Nobara 44 UEFI/GPT transactional installation backend for Gaslux.
#
# Reuses Gaslux's disk/partition/ESP ownership, fstab writer, and
# gaslux_nobara_calamares_adapter.py + gaslux-nobara-efi-adapter.sh.

readonly NOBARA_LIB_DIR="${GASLUX_LIB_DIR:-/usr/local/lib/libertix}"
readonly NOBARA_ADAPTER_PY="${GASLUX_NOBARA_ADAPTER_PY:-$NOBARA_LIB_DIR/gaslux_nobara_calamares_adapter.py}"
readonly NOBARA_EFI_ADAPTER_SH="${GASLUX_NOBARA_EFI_ADAPTER_SH:-$NOBARA_LIB_DIR/gaslux-nobara-efi-adapter.sh}"

stage_nobara_efi_binaries_from_rootfs() {
    local rootfs_dir="$1" stage_dir="$2"
    local fedora_efi="$rootfs_dir/boot/efi/EFI/fedora"
    local boot_efi="$rootfs_dir/boot/efi/EFI/BOOT"
    local shim_src="" grub_src="" mm_src=""

    mkdir -p "$stage_dir"
    for candidate in "$fedora_efi/shimx64.efi" "$boot_efi/BOOTX64.EFI"; do
        if [ -s "$candidate" ]; then
            shim_src="$candidate"
            break
        fi
    done
    for candidate in "$fedora_efi/grubx64.efi" "$fedora_efi/gcdx64.efi" "$boot_efi/grubx64.efi"; do
        if [ -s "$candidate" ]; then
            grub_src="$candidate"
            break
        fi
    done
    for candidate in "$fedora_efi/mmx64.efi" "$boot_efi/mmx64.efi"; do
        if [ -s "$candidate" ]; then
            mm_src="$candidate"
            break
        fi
    done

    [ -n "$shim_src" ] || die "Nobara signed shimx64.efi is missing from $rootfs_dir"
    [ -n "$grub_src" ] || die "Nobara signed grubx64.efi is missing from $rootfs_dir"
    install -m 0644 "$shim_src" "$stage_dir/shimx64.efi"
    install -m 0644 "$grub_src" "$stage_dir/grubx64.efi"
    if [ -n "$mm_src" ]; then
        install -m 0644 "$mm_src" "$stage_dir/mmx64.efi"
    fi
}

extract_nobara_rootfs_to_target() {
    local source_dir="$1"

    assert_nobara_rootfs_compatible_or_die "$source_dir" || \
        die "Nobara rootfs payload failed compatibility check"

    if [ "${GASLUX_NOBARA_VERIFY_PINNED_CALAMARES:-1}" = "1" ]; then
        PYTHONPATH="$NOBARA_LIB_DIR" python3 - "$NOBARA_ADAPTER_PY" "$source_dir" <<'PY'
import sys
from pathlib import Path
from gaslux_nobara_calamares_adapter import verify_nobara_calamares_iso_files

verify_nobara_calamares_iso_files(Path(sys.argv[2]))
PY
    fi

    echo "Extracting Nobara root filesystem from $source_dir to /mnt/target..."
    if command -v rsync >/dev/null 2>&1; then
        run_logged rsync -aHAX --info=progress2 \
            --exclude=/usr/lib/nobara-desktops/ \
            --exclude=/boot/efi/* \
            "$source_dir/" /mnt/target/
    else
        run_logged cp -a "$source_dir/." /mnt/target/
        rm -rf /mnt/target/usr/lib/nobara-desktops /mnt/target/boot/efi/*
    fi
}

install_nobara_from_iso_or_live() {
    local iso_source="$1"
    local squash_mnt="/mnt/nobara-squashfs"
    local root_img_mnt="/mnt/nobara-rootfs"
    local live_root="/run/rootfsbase"

    if [ -d "$live_root" ] && [ -f "$live_root/etc/os-release" ]; then
        extract_nobara_rootfs_to_target "$live_root"
        return 0
    fi

    mkdir -p /mnt/iso "$squash_mnt" "$root_img_mnt"
    run_logged mount -o loop,ro "$iso_source" /mnt/iso
    [ -s /mnt/iso/LiveOS/squashfs.img ] || {
        umount /mnt/iso 2>/dev/null || true
        die "Nobara ISO is missing LiveOS/squashfs.img"
    }
    run_logged mount -t squashfs -o loop,ro /mnt/iso/LiveOS/squashfs.img "$squash_mnt"
    if [ -s "$squash_mnt/LiveOS/rootfs.img" ]; then
        run_logged mount -o loop,ro "$squash_mnt/LiveOS/rootfs.img" "$root_img_mnt"
        extract_nobara_rootfs_to_target "$root_img_mnt"
        umount "$root_img_mnt"
    else
        extract_nobara_rootfs_to_target "$squash_mnt"
    fi
    umount "$squash_mnt"
    umount /mnt/iso
}

render_and_validate_nobara_calamares_plan() {
    local root_uuid="$1" esp_uuid="$2" override_dir="$3"
    local secure_boot_py="False"

    [ "${SECURE_BOOT_ENABLED:-false}" = "true" ] && secure_boot_py="True"
    mkdir -p "$override_dir/modules" "$override_dir/efi/Libertix"

    PYTHONPATH="$NOBARA_LIB_DIR" \
    GASLUX_ROOT_UUID="$root_uuid" \
    GASLUX_ESP_UUID="$esp_uuid" \
    GASLUX_OVERRIDE_DIR="$override_dir" \
    GASLUX_SB_ENABLED="$secure_boot_py" \
    GASLUX_DISK_GIB="${LINUX_SIZE_GB:-64}" \
    python3 - <<'PY'
import os
from pathlib import Path
from gaslux_nobara_calamares_adapter import (
    render_nobara_calamares_overrides,
    validate_nobara_geometry,
    verify_nobara_premounted_target,
)

root_uuid = os.environ["GASLUX_ROOT_UUID"]
esp_uuid = os.environ["GASLUX_ESP_UUID"]
override_dir = Path(os.environ["GASLUX_OVERRIDE_DIR"])
sb_enabled = os.environ["GASLUX_SB_ENABLED"] == "True"
disk_gib = max(64, int(os.environ.get("GASLUX_DISK_GIB", "64")))

partitions = [
    {"mountPoint": "/", "fs": "ext4", "uuid": root_uuid},
    {"mountPoint": "/boot/efi", "fs": "vfat", "uuid": esp_uuid},
]
geometry = validate_nobara_geometry(
    partitions,
    firmware_layout="uefi/gpt",
    os_release_id="nobara",
    secure_boot_enabled=sb_enabled,
    ram_mib=4096,
    disk_gib=disk_gib,
)
verify_nobara_premounted_target(
    [
        {"mountPoint": "/", "fs": "ext4", "uuid": root_uuid, "readOnly": False},
        {"mountPoint": "/boot/efi", "fs": "vfat", "uuid": esp_uuid, "readOnly": False},
    ],
    geometry,
)
rendered = render_nobara_calamares_overrides(geometry)
for rel_path, content in rendered.items():
    target = override_dir / rel_path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
PY
}

configure_nobara_target_system() {
    local kver

    mark "130-target-system-config"
    mount_target_runtime_filesystems
    write_target_fstab_or_die

    install -d -m 0755 /mnt/target/etc/libertix /mnt/target/usr/local/lib/libertix /mnt/target/usr/local/sbin
    install -m 0644 "$INSTALLATION_PLAN_PATH" /mnt/target/etc/libertix/installation-plan.json
    if [ -f "$NOBARA_LIB_DIR/Libertix.InstallationPolicy.json" ]; then
        install -m 0644 "$NOBARA_LIB_DIR/Libertix.InstallationPolicy.json" \
            /mnt/target/etc/libertix/Libertix.InstallationPolicy.json
    fi
    for helper in \
        libertix-validate-grub.sh \
        libertix-update-grub.sh \
        libertix-sync-efi.sh \
        libertix-uefi-bootentries.py \
        gaslux_nobara_calamares_adapter.py \
        gaslux-nobara-efi-adapter.sh; do
        if [ -f "$NOBARA_LIB_DIR/$helper" ]; then
            install -m 0755 "$NOBARA_LIB_DIR/$helper" "/mnt/target/usr/local/lib/libertix/$helper"
        fi
    done

    if chroot /mnt/target id "$USERNAME" >/dev/null 2>&1; then
        [ "$(chroot /mnt/target id -u "$USERNAME")" -ne 0 ] || die "Refusing UID 0 desktop account"
        chroot /mnt/target usermod -s /bin/bash -a -G wheel "$USERNAME"
    else
        chroot /mnt/target useradd -m -s /bin/bash -G wheel "$USERNAME"
    fi
    [[ "$PASSWORD_HASH" == \$6\$* ]] || die "Invalid Linux password hash"
    printf '%s:%s\n' "$USERNAME" "$PASSWORD_HASH" | chroot /mnt/target chpasswd -e
    chroot /mnt/target passwd -S "$USERNAME" | grep -Eq "^[^ ]+ (P|PS) " || \
        die "Nobara user password verification failed"
    printf '%s\n' "$COMPUTER_NAME" > /mnt/target/etc/hostname
    if [ -n "${SYSTEM_LANG:-}" ]; then
        printf 'LANG=%s\n' "$SYSTEM_LANG" > /mnt/target/etc/locale.conf
    fi

    chroot /mnt/target systemd-machine-id-setup || true
    rm -rf /mnt/target/boot/loader/entries/*.conf
    if [ "${GASLUX_NOBARA_SERIAL_CONSOLE:-0}" = "1" ] \
        && [ "${GASLUX_NOBARA_LAB_VM_WRITE_OPT_IN:-0}" = "1" ] \
        && [ -f /mnt/target/etc/default/grub ]; then
        if ! grep -q 'console=ttyS0,115200n8' /mnt/target/etc/default/grub; then
            sed -i 's/^GRUB_CMDLINE_LINUX="\([^"]*\)"/GRUB_CMDLINE_LINUX="\1 console=tty0 console=ttyS0,115200n8 systemd.wants=serial-getty@ttyS0.service"/' \
                /mnt/target/etc/default/grub
        fi
    fi
    kver="$(ls -1 /mnt/target/lib/modules | sort -V | tail -n 1)"
    [ -n "$kver" ] && [ -s "/mnt/target/lib/modules/$kver/vmlinuz" ] || \
        die "Nobara kernel image missing in /lib/modules"

    run_logged chroot /mnt/target /bin/kernel-install add "$kver" "/lib/modules/$kver/vmlinuz"
    run_logged chroot /mnt/target /usr/bin/dracut -f --kver "$kver"
    run_logged chroot /mnt/target /usr/sbin/grub2-mkconfig -o /boot/grub2/grub.cfg
    mkdir -p /mnt/target/etc/nobara
    printf 'yes\n' > /mnt/target/etc/nobara/newinstall
    rm -rf /mnt/target/home/liveuser
}

install_nobara_target_and_bootloader_or_die() {
    local esp_part esp_num esp_guid esp_uuid root_uuid
    local efi_stage_dir="$LOG_DIR/nobara-efi-stage"
    local calamares_override_dir="$LOG_DIR/nobara-calamares"

    [ "$LIBERTIX_FIRMWARE_MODE" = "uefi" ] || \
        die "Nobara backend supports UEFI/GPT only"
    [ -n "${NOBARA_ADAPTER_PY:-}" ] && [ -f "$NOBARA_ADAPTER_PY" ] || \
        die "Missing Nobara Calamares adapter: $NOBARA_ADAPTER_PY"
    [ -f "$NOBARA_EFI_ADAPTER_SH" ] || \
        die "Missing Nobara EFI adapter: $NOBARA_EFI_ADAPTER_SH"

    root_uuid="$(blkid -s UUID -o value "$NEW_PART" 2>/dev/null || true)"
    [ -n "$root_uuid" ] || die "Nobara root ext4 UUID is missing"

    esp_part="$(find_esp_partition || true)"
    [ -n "$esp_part" ] && [ -b "$esp_part" ] || die "UEFI ESP not found for Nobara"
    esp_num="$(partition_number "$esp_part")"
    esp_guid="$(blkid -s PARTUUID -o value "$esp_part" 2>/dev/null | tr '[:upper:]' '[:lower:]')"
    esp_uuid="$(blkid -s UUID -o value "$esp_part" 2>/dev/null || true)"
    [ -n "$esp_uuid" ] || die "UEFI ESP filesystem UUID is missing"

    # Stage signed Fedora/Nobara EFI binaries before mounting ESP over /boot/efi.
    if [ -d /run/rootfsbase/boot/efi/EFI ]; then
        stage_nobara_efi_binaries_from_rootfs /run/rootfsbase "$efi_stage_dir"
    fi

    start_installation_state_step "live.distribution-extracted"
    if [ -n "${GASLUX_ISO_SOURCE_OVERRIDE:-}" ]; then
        ISO_SOURCE="$GASLUX_ISO_SOURCE_OVERRIDE"
    else
        mount_windows_ro_with_retry "$WINDOWS_PART" /mnt/windows
        wait_for_iso_source_or_die "$ISO_SOURCE" "$ISO_WINDOWS_REL"
    fi
    mark "105-verify-installer-iso"
    verify_file_sha256 "$ISO_SOURCE" "$ISO_SHA256" || \
        die "Nobara installer ISO SHA-256 does not match the validated plan"
    mark "110-loop-mount-installer-iso"
    mark "120-unsquashfs"
    install_nobara_from_iso_or_live "$ISO_SOURCE"
    if mountpoint -q /mnt/windows; then
        umount /mnt/windows
    fi
    if [ ! -s "$efi_stage_dir/shimx64.efi" ]; then
        stage_nobara_efi_binaries_from_rootfs /mnt/target "$efi_stage_dir"
    fi
    complete_installation_state_step "live.distribution-extracted"

    mkdir -p /mnt/target/boot/efi
    mountpoint -q /mnt/target/boot/efi || run_logged mount -t vfat "$esp_part" /mnt/target/boot/efi

    render_and_validate_nobara_calamares_plan "$root_uuid" "$esp_uuid" "$calamares_override_dir"

    start_installation_state_step "target.system-configured"
    configure_nobara_target_system
    complete_installation_state_step "target.system-configured"

    start_installation_state_step "target.bootloader-installed"
    mark "140-install-bootloader"
    BOOTLOADER_WRITE_STARTED=true
    mkdir -p /mnt/target/boot/efi/EFI/Libertix
    install -m 0644 "$efi_stage_dir/shimx64.efi" /mnt/target/boot/efi/EFI/Libertix/shimx64.efi
    install -m 0644 "$efi_stage_dir/grubx64.efi" /mnt/target/boot/efi/EFI/Libertix/grubx64.efi
    if [ -s "$efi_stage_dir/mmx64.efi" ]; then
        install -m 0644 "$efi_stage_dir/mmx64.efi" /mnt/target/boot/efi/EFI/Libertix/mmx64.efi
    fi

    GASLUX_NOBARA_LAB_VM_WRITE_OPT_IN="${GASLUX_NOBARA_LAB_VM_WRITE_OPT_IN:-0}" \
    GASLUX_NOBARA_ADAPTER_PY="$NOBARA_ADAPTER_PY" \
    GASLUX_UEFI_ADAPTER_SH="$NOBARA_LIB_DIR/libertix-uefi-adapter.sh" \
    DISK="$DISK" \
    WINDOWS_DISK="$WINDOWS_DISK" \
    bash "$NOBARA_EFI_ADAPTER_SH" \
        --apply-lab-vm \
        --esp-mount /mnt/target/boot/efi \
        --root-uuid "$root_uuid" \
        --recovery-run-id "$RECOVERY_RUN_ID" \
        --esp-num "$esp_num" \
        --esp-guid "$esp_guid" \
        --calamares-script "$calamares_override_dir/modules/shellprocess.conf"
    complete_installation_state_step "target.bootloader-installed"
}
