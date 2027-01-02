#!/bin/bash
set -Eeuo pipefail

# Nobara 44 UEFI/GPT transactional installation backend for Gaslux.
#
# Reuses Gaslux's disk/partition/ESP ownership, fstab writer, and
# gaslux_nobara_calamares_adapter.py + gaslux-nobara-efi-adapter.sh.
# Nobara's KaOS-derived Calamares 3.3.14 binary requires interactive Qt GUI
# viewsteps and its bootloader/main.py unconditionally mutates NVRAM, so Gaslux
# executes the applicable Fedora/Nobara target jobs directly on pre-validated,
# Gaslux-owned mounts.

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
        if [ -s "$candidate" ] && [ ! -L "$candidate" ]; then
            shim_src="$candidate"
            break
        fi
    done
    for candidate in "$fedora_efi/grubx64.efi" "$fedora_efi/gcdx64.efi" "$boot_efi/grubx64.efi"; do
        if [ -s "$candidate" ] && [ ! -L "$candidate" ]; then
            grub_src="$candidate"
            break
        fi
    done
    for candidate in "$fedora_efi/mmx64.efi" "$boot_efi/mmx64.efi"; do
        if [ -s "$candidate" ] && [ ! -L "$candidate" ]; then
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

validate_nobara_real_state_or_die() {
    local target_dev="$1" esp_dev="$2" expected_root_uuid="$3" expected_esp_uuid="$4" expected_esp_guid="$5"
    local real_ram_mib real_disk_bytes real_part_bytes real_part_gib
    local root_src root_fs root_uuid root_opts esp_src esp_fs esp_uuid esp_opts esp_partuuid
    local sb_enabled_py="False"

    real_ram_mib="$(awk '/^MemTotal:/ {print int($2 / 1024); exit}' /proc/meminfo 2>/dev/null || echo 0)"
    real_disk_bytes="$(blockdev --getsize64 "$DISK" 2>/dev/null || echo 0)"
    real_part_bytes="$(blockdev --getsize64 "$target_dev" 2>/dev/null || echo 0)"
    real_part_gib=$((real_part_bytes / 1024 / 1024 / 1024))
    [ "$real_disk_bytes" -gt 0 ] || die "Cannot read target disk capacity"
    [ "$real_part_bytes" -gt 0 ] || die "Cannot read target partition capacity"

    root_src="$(findmnt -rn -M /mnt/target -o SOURCE 2>/dev/null || true)"
    root_fs="$(findmnt -rn -M /mnt/target -o FSTYPE 2>/dev/null || true)"
    root_uuid="$(findmnt -rn -M /mnt/target -o UUID 2>/dev/null || true)"
    root_opts="$(findmnt -rn -M /mnt/target -o OPTIONS 2>/dev/null || true)"
    [ "$(realpath -e "$root_src" 2>/dev/null || true)" = "$(realpath -e "$target_dev")" ] || \
        die "Mounted /mnt/target device ($root_src) diverges from authorized partition ($target_dev)"

    esp_src="$(findmnt -rn -M /mnt/target/boot/efi -o SOURCE 2>/dev/null || true)"
    esp_fs="$(findmnt -rn -M /mnt/target/boot/efi -o FSTYPE 2>/dev/null || true)"
    esp_uuid="$(findmnt -rn -M /mnt/target/boot/efi -o UUID 2>/dev/null || true)"
    esp_opts="$(findmnt -rn -M /mnt/target/boot/efi -o OPTIONS 2>/dev/null || true)"
    esp_partuuid="$(blkid -s PARTUUID -o value "$esp_dev" 2>/dev/null | tr '[:upper:]' '[:lower:]' || true)"
    [ "$(realpath -e "$esp_src" 2>/dev/null || true)" = "$(realpath -e "$esp_dev")" ] || \
        die "Mounted /mnt/target/boot/efi device ($esp_src) diverges from authorized ESP ($esp_dev)"
    [ "$esp_partuuid" = "$expected_esp_guid" ] || \
        die "ESP PARTUUID ($esp_partuuid) diverges from authorized ESP ($expected_esp_guid)"

    [ "${SECURE_BOOT_ENABLED:-false}" = "true" ] && sb_enabled_py="True"

    PYTHONPATH="$NOBARA_LIB_DIR" \
    GASLUX_ROOT_FS="$root_fs" \
    GASLUX_ROOT_UUID="$root_uuid" \
    GASLUX_EXPECTED_ROOT_UUID="$expected_root_uuid" \
    GASLUX_ROOT_OPTS="$root_opts" \
    GASLUX_ESP_FS="$esp_fs" \
    GASLUX_ESP_UUID="$esp_uuid" \
    GASLUX_EXPECTED_ESP_UUID="$expected_esp_uuid" \
    GASLUX_ESP_OPTS="$esp_opts" \
    GASLUX_SB_ENABLED="$sb_enabled_py" \
    GASLUX_RAM_MIB="$real_ram_mib" \
    GASLUX_DISK_GIB="$real_part_gib" \
    python3 - <<'PY'
import os
from gaslux_nobara_calamares_adapter import (
    ProbeRefusal,
    validate_nobara_geometry,
    verify_nobara_premounted_target,
)

def is_readonly(opts: str) -> bool:
    tokens = [t.strip() for t in opts.split(",") if t.strip()]
    return "ro" in tokens or "rw" not in tokens

root_uuid = os.environ["GASLUX_ROOT_UUID"]
esp_uuid = os.environ["GASLUX_ESP_UUID"]
if root_uuid != os.environ["GASLUX_EXPECTED_ROOT_UUID"]:
    raise ProbeRefusal("Real mounted root UUID does not match authorized target partition")
if esp_uuid != os.environ["GASLUX_EXPECTED_ESP_UUID"]:
    raise ProbeRefusal("Real mounted ESP UUID does not match authorized ESP partition")

geometry = validate_nobara_geometry(
    [
        {"mountPoint": "/", "fs": os.environ["GASLUX_ROOT_FS"], "uuid": root_uuid},
        {"mountPoint": "/boot/efi", "fs": os.environ["GASLUX_ESP_FS"], "uuid": esp_uuid},
    ],
    firmware_layout="uefi/gpt",
    os_release_id="nobara",
    secure_boot_enabled=(os.environ["GASLUX_SB_ENABLED"] == "True"),
    ram_mib=int(os.environ["GASLUX_RAM_MIB"]),
    disk_gib=int(os.environ["GASLUX_DISK_GIB"]),
)
verify_nobara_premounted_target(
    [
        {
            "mountPoint": "/",
            "fs": os.environ["GASLUX_ROOT_FS"],
            "uuid": root_uuid,
            "readOnly": is_readonly(os.environ["GASLUX_ROOT_OPTS"]),
        },
        {
            "mountPoint": "/boot/efi",
            "fs": os.environ["GASLUX_ESP_FS"],
            "uuid": esp_uuid,
            "readOnly": is_readonly(os.environ["GASLUX_ESP_OPTS"]),
        },
    ],
    geometry,
)
PY
}

assert_nobara_rootfs_compatible_or_die() {
    local source_dir="$1"
    local os_release="$source_dir/etc/os-release"
    local actual_id

    [ -d "$source_dir" ] || die "Nobara rootfs directory missing: $source_dir"
    [ -f "$os_release" ] || die "Nobara rootfs missing etc/os-release"
    actual_id="$(awk -F= '$1=="ID"{v=substr($0,index($0,"=")+1); gsub(/^["\047]|["\047]$/,"",v); print v; exit}' "$os_release")"
    [ "$actual_id" = "nobara" ] || die "Expected Nobara rootfs (ID=nobara), found ID=${actual_id:-missing}"
    [ -x "$source_dir/usr/bin/rpm" ] || die "Nobara rootfs missing usr/bin/rpm"
    [ -x "$source_dir/usr/bin/dracut" ] || die "Nobara rootfs missing usr/bin/dracut"
    if [ ! -x "$source_dir/usr/sbin/grub2-mkconfig" ] && [ ! -x "$source_dir/usr/bin/grub2-mkconfig" ]; then
        die "Nobara rootfs missing grub2-mkconfig"
    fi
}

extract_nobara_rootfs_to_target() {
    local source_dir="$1"

    assert_nobara_rootfs_compatible_or_die "$source_dir" || \
        die "Nobara rootfs payload failed compatibility check"

    if [ "${GASLUX_NOBARA_VERIFY_PINNED_CALAMARES:-1}" = "1" ]; then
        PYTHONPATH="$NOBARA_LIB_DIR" python3 - "$source_dir" <<'PY'
import sys
from pathlib import Path
from gaslux_nobara_calamares_adapter import (
    verify_nobara_calamares_iso_files,
    verify_nobara_rpm_gpg_policy,
)

rootfs = Path(sys.argv[1])
verify_nobara_calamares_iso_files(rootfs)
verify_nobara_rpm_gpg_policy(rootfs)
PY
    fi

    echo "Extracting Nobara root filesystem from $source_dir to /mnt/target..."
    if command -v rsync >/dev/null 2>&1; then
        run_logged rsync -aHAX --stats \
            --exclude=/usr/lib/nobara-desktops/ \
            --exclude=/boot/efi \
            "$source_dir/" /mnt/target/
    else
        (cd "$source_dir" && tar --xattrs --acls --selinux --exclude='./usr/lib/nobara-desktops/*' --exclude='./boot/efi' -cf - .) | \
            (cd /mnt/target && tar --xattrs --acls --selinux -xpf -)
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

install_nobara_boot_maintenance_hooks() {
    local root_uuid="$1"

    install -d -m 0755 /mnt/target/usr/local/sbin /mnt/target/etc/kernel/install.d
    cat > /mnt/target/usr/local/sbin/update-grub <<'EOF'
#!/bin/bash
set -Eeuo pipefail
export LIBERTIX_GRUB_CONFIG="/boot/grub2/grub.cfg"
export LIBERTIX_GRUB_MKCONFIG="/usr/sbin/grub2-mkconfig"
export LIBERTIX_GRUB_VALIDATOR="/usr/local/lib/libertix/libertix-validate-grub-nobara"
exec /usr/local/lib/libertix/libertix-update-grub.sh "$@"
EOF
    chmod 0755 /mnt/target/usr/local/sbin/update-grub

    cat > /mnt/target/usr/local/lib/libertix/libertix-validate-grub-nobara <<EOF
#!/bin/bash
set -Eeuo pipefail
cfg="\${1:-/boot/grub2/grub.cfg}"
[ -s "\$cfg" ] || { echo "Missing Nobara grub.cfg: \$cfg" >&2; exit 1; }
grub2-script-check "\$cfg"
grep -Eq 'blscfg|linux' "\$cfg" || { echo "Invalid Nobara grub.cfg content" >&2; exit 1; }
if [ -f /boot/efi/EFI/Libertix/grub.cfg ]; then
    grep -Fq "$root_uuid" /boot/efi/EFI/Libertix/grub.cfg || {
        echo "EFI/Libertix/grub.cfg drifted from target root UUID" >&2
        exit 1
    }
fi
EOF
    chmod 0755 /mnt/target/usr/local/lib/libertix/libertix-validate-grub-nobara

    cat > /mnt/target/etc/kernel/install.d/95-libertix-grub.install <<'EOF'
#!/bin/bash
set -Eeuo pipefail
COMMAND="${1:-}"
case "$COMMAND" in
    add|remove)
        if [ -x /usr/local/sbin/update-grub ]; then
            /usr/local/sbin/update-grub
        fi
        ;;
esac
EOF
    chmod 0755 /mnt/target/etc/kernel/install.d/95-libertix-grub.install
}

configure_nobara_target_system() {
    local root_uuid="$1"
    local kver

    mark "130-target-system-config"
    mount_target_runtime_filesystems
    if [ "${LIBERTIX_FIRMWARE_MODE:-}" = "bios" ]; then
        gaslux_bios_write_root_only_fstab_or_die /mnt/target "$root_uuid" ext4
    else
        write_target_fstab_or_die
    fi

    install -d -m 0755 /mnt/target/etc/libertix /mnt/target/usr/local/lib/libertix /mnt/target/usr/local/sbin
    printf '%s\n' "$RECOVERY_RUN_ID" > /mnt/target/.gaslux-stage-owner
    chmod 0644 /mnt/target/.gaslux-stage-owner
    install -m 0644 "$INSTALLATION_PLAN_PATH" /mnt/target/etc/libertix/installation-plan.json
    if [ -f "$NOBARA_LIB_DIR/Libertix.InstallationPolicy.json" ]; then
        install -m 0644 "$NOBARA_LIB_DIR/Libertix.InstallationPolicy.json" \
            /mnt/target/etc/libertix/Libertix.InstallationPolicy.json
    fi
    for helper in \
        libertix-validate-grub.sh \
        libertix-update-grub.sh \
        libertix-sync-efi.sh \
        libertix-uefi-adapter.sh \
        libertix-uefi-bootentries.py \
        gaslux_contract_utils.py \
        gaslux_backend_provisioning.py \
        gaslux_lab_media_probe.py \
        gaslux_candidate_target_audit.py \
        gaslux_nobara_calamares_adapter.py \
        gaslux-nobara-efi-adapter.sh; do
        if [ -f "$NOBARA_LIB_DIR/$helper" ]; then
            install -m 0755 "$NOBARA_LIB_DIR/$helper" "/mnt/target/usr/local/lib/libertix/$helper"
        fi
    done
    install_nobara_boot_maintenance_hooks "$root_uuid"

    # Remove liveuser account and live autologin configuration cleanly (N06).
    if chroot /mnt/target id liveuser >/dev/null 2>&1; then
        chroot /mnt/target userdel -r liveuser || \
            die "Failed to remove liveuser account from installed Nobara target"
        ! chroot /mnt/target id liveuser >/dev/null 2>&1 || \
            die "liveuser account still present after removal"
    else
        rm -rf /mnt/target/home/liveuser
    fi
    rm -f /mnt/target/etc/sddm.conf.d/autologin.conf \
        /mnt/target/etc/sddm.conf.d/*live*.conf \
        /mnt/target/etc/xdg/autostart/calamares*.desktop
    if [ -f /mnt/target/etc/gdm/custom.conf ]; then
        sed -i '/^AutomaticLogin/d' /mnt/target/etc/gdm/custom.conf
    fi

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
    if [ -n "${KEYBOARD_LAYOUT:-}" ]; then
        printf 'KEYMAP=%s\n' "$KEYBOARD_LAYOUT" > /mnt/target/etc/vconsole.conf
    fi

    chroot /mnt/target systemd-machine-id-setup || true
    rm -rf /mnt/target/boot/loader/entries/*.conf
    if [ "${GASLUX_NOBARA_SERIAL_CONSOLE:-0}" = "1" ] \
        && [ "${GASLUX_NOBARA_LAB_VM_WRITE_OPT_IN:-0}" = "1" ] \
        && [ -f /mnt/target/etc/default/grub ]; then
        if ! grep -q 'console=ttyS0,115200n8' /mnt/target/etc/default/grub; then
            if grep -q '^GRUB_CMDLINE_LINUX="' /mnt/target/etc/default/grub; then
                sed -i 's/^GRUB_CMDLINE_LINUX="\([^"]*\)"/GRUB_CMDLINE_LINUX="\1 console=tty0 console=ttyS0,115200n8 systemd.wants=serial-getty@ttyS0.service"/' \
                    /mnt/target/etc/default/grub
            else
                printf 'GRUB_CMDLINE_LINUX="console=tty0 console=ttyS0,115200n8 systemd.wants=serial-getty@ttyS0.service"\n' \
                    >> /mnt/target/etc/default/grub
            fi
        fi
        if ! grep -q '^GRUB_TERMINAL=' /mnt/target/etc/default/grub; then
            printf 'GRUB_TERMINAL="console serial"\nGRUB_SERIAL_COMMAND="serial --unit=0 --speed=115200"\n' \
                >> /mnt/target/etc/default/grub
        fi
    fi
    kver="$(ls -1 /mnt/target/lib/modules | sort -V | tail -n 1)"
    [ -n "$kver" ] && [ -s "/mnt/target/lib/modules/$kver/vmlinuz" ] || \
        die "Nobara kernel image missing in /lib/modules"

    run_logged chroot /mnt/target /bin/kernel-install add "$kver" "/lib/modules/$kver/vmlinuz"
    run_logged chroot /mnt/target /usr/bin/dracut -f --kver "$kver"
    run_logged chroot /mnt/target /usr/sbin/grub2-mkconfig -o /boot/grub2/grub.cfg
    if [ "${GASLUX_NOBARA_SERIAL_CONSOLE:-0}" = "1" ] \
        && [ "${GASLUX_NOBARA_LAB_VM_WRITE_OPT_IN:-0}" = "1" ]; then
        for bls_entry in /mnt/target/boot/loader/entries/*.conf; do
            [ -f "$bls_entry" ] || continue
            if ! grep -q 'console=ttyS0,115200n8' "$bls_entry"; then
                sed -i '/^options / s|$| console=tty0 console=ttyS0,115200n8 systemd.wants=serial-getty@ttyS0.service|' "$bls_entry"
            fi
        done
        cat /mnt/target/boot/loader/entries/*.conf || true
    fi
    mkdir -p /mnt/target/etc/nobara
    printf 'yes\n' > /mnt/target/etc/nobara/newinstall

    # Preserve SELinux (never disable it); relabel modified target paths if policy/tools exist.
    if [ -f /mnt/target/etc/selinux/config ] \
        && ! grep -Eq '^SELINUX=disabled' /mnt/target/etc/selinux/config \
        && chroot /mnt/target command -v restorecon >/dev/null 2>&1; then
        run_logged chroot /mnt/target restorecon -RF /boot /etc /home /usr/local || \
            die "SELinux restorecon failed on installed Nobara target"
    fi
}

install_nobara_target_and_bootloader_or_die() {
    local esp_part esp_num esp_guid esp_uuid root_uuid
    local efi_stage_dir="$LOG_DIR/nobara-efi-stage"
    local caller_owns_extraction="${GASLUX_CALLER_OWNS_EXTRACTION:-0}"
    local mounted_windows_here=false
    local efi_apply_flag="--apply-authorized-tx"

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

    # Mount ESP and validate real OS state (RAM, disk capacity, rw mounts, UUIDs) BEFORE extraction (N03).
    mkdir -p /mnt/target/boot/efi
    mountpoint -q /mnt/target/boot/efi || run_logged mount -t vfat "$esp_part" /mnt/target/boot/efi
    validate_nobara_real_state_or_die "$NEW_PART" "$esp_part" "$root_uuid" "$esp_uuid" "$esp_guid"

    # Stage signed Fedora/Nobara EFI binaries before extraction/mount shadowing.
    if [ -d /run/rootfsbase/boot/efi/EFI ]; then
        stage_nobara_efi_binaries_from_rootfs /run/rootfsbase "$efi_stage_dir"
    fi

    if [ "$caller_owns_extraction" != "1" ]; then
        start_installation_state_step "live.distribution-extracted"
        if [ -n "${GASLUX_ISO_SOURCE_OVERRIDE:-}" ]; then
            ISO_SOURCE="$GASLUX_ISO_SOURCE_OVERRIDE"
        elif ! mountpoint -q /mnt/windows; then
            mount_windows_ro_with_retry "$WINDOWS_PART" /mnt/windows
            mounted_windows_here=true
            wait_for_iso_source_or_die "$ISO_SOURCE" "$ISO_WINDOWS_REL"
        fi
        mark "105-verify-installer-iso"
        verify_file_sha256 "$ISO_SOURCE" "$ISO_SHA256" || \
            die "Nobara installer ISO SHA-256 does not match the validated plan"
        mark "110-loop-mount-installer-iso"
    fi
    mark "120-unsquashfs"
    install_nobara_from_iso_or_live "$ISO_SOURCE"
    if [ "$mounted_windows_here" = true ] && mountpoint -q /mnt/windows; then
        umount /mnt/windows
    fi
    if [ ! -s "$efi_stage_dir/shimx64.efi" ]; then
        stage_nobara_efi_binaries_from_rootfs /mnt/target "$efi_stage_dir"
    fi
    complete_installation_state_step "live.distribution-extracted"

    start_installation_state_step "target.system-configured"
    configure_nobara_target_system "$root_uuid"
    complete_installation_state_step "target.system-configured"

    start_installation_state_step "target.bootloader-installed"
    mark "140-install-bootloader"
    BOOTLOADER_WRITE_STARTED=true

    # Reconcile lab VM opt-in and production transaction state authorization without weakening either gate.
    if [ "${GASLUX_NOBARA_LAB_VM_WRITE_OPT_IN:-0}" = "1" ]; then
        efi_apply_flag="--apply-lab-vm"
    fi
    INSTALLATION_PLAN_PATH="$INSTALLATION_PLAN_PATH" \
    INSTALLATION_STATE_PATH="${INSTALLATION_STATE_PATH:-}" \
    GASLUX_NOBARA_LAB_VM_WRITE_OPT_IN="${GASLUX_NOBARA_LAB_VM_WRITE_OPT_IN:-0}" \
    GASLUX_NOBARA_ADAPTER_PY="$NOBARA_ADAPTER_PY" \
    GASLUX_UEFI_ADAPTER_SH="$NOBARA_LIB_DIR/libertix-uefi-adapter.sh" \
    DISK="$DISK" \
    WINDOWS_DISK="$WINDOWS_DISK" \
    bash "$NOBARA_EFI_ADAPTER_SH" \
        "$efi_apply_flag" \
        --esp-mount /mnt/target/boot/efi \
        --root-uuid "$root_uuid" \
        --recovery-run-id "$RECOVERY_RUN_ID" \
        --esp-num "$esp_num" \
        --esp-guid "$esp_guid" \
        --efi-stage-dir "$efi_stage_dir"
    complete_installation_state_step "target.bootloader-installed"
}

validate_nobara_bios_real_state_or_die() {
    local target_dev="$1"
    local expected_root_uuid="$2"
    local real_ram_mib real_disk_bytes real_part_bytes real_part_gib
    local root_src root_fs root_uuid root_opts
    local sb_enabled_py="False"

    real_ram_mib="$(awk '/^MemTotal:/ {print int($2 / 1024); exit}' /proc/meminfo 2>/dev/null || echo 0)"
    real_disk_bytes="$(blockdev --getsize64 "$DISK" 2>/dev/null || echo 0)"
    real_part_bytes="$(blockdev --getsize64 "$target_dev" 2>/dev/null || echo 0)"
    real_part_gib=$((real_part_bytes / 1024 / 1024 / 1024))
    [ "$real_disk_bytes" -gt 0 ] || die "Cannot read target disk capacity"
    [ "$real_part_bytes" -gt 0 ] || die "Cannot read target partition capacity"

    root_src="$(findmnt -rn -M /mnt/target -o SOURCE 2>/dev/null || true)"
    root_fs="$(findmnt -rn -M /mnt/target -o FSTYPE 2>/dev/null || true)"
    root_uuid="$(findmnt -rn -M /mnt/target -o UUID 2>/dev/null || true)"
    root_opts="$(findmnt -rn -M /mnt/target -o OPTIONS 2>/dev/null || true)"
    [ "$(realpath -e "$root_src" 2>/dev/null || true)" = "$(realpath -e "$target_dev")" ] || \
        die "Mounted /mnt/target device ($root_src) diverges from authorized partition ($target_dev)"

    [ "${SECURE_BOOT_ENABLED:-false}" = "true" ] && sb_enabled_py="True"

    PYTHONPATH="$NOBARA_LIB_DIR" \
    GASLUX_ROOT_FS="$root_fs" \
    GASLUX_ROOT_UUID="$root_uuid" \
    GASLUX_EXPECTED_ROOT_UUID="$expected_root_uuid" \
    GASLUX_ROOT_OPTS="$root_opts" \
    GASLUX_SB_ENABLED="$sb_enabled_py" \
    GASLUX_RAM_MIB="$real_ram_mib" \
    GASLUX_DISK_GIB="$real_part_gib" \
    python3 - <<'PY'
import os
from gaslux_nobara_calamares_adapter import (
    ProbeRefusal,
    validate_nobara_geometry,
    verify_nobara_premounted_target,
)

def is_readonly(opts: str) -> bool:
    tokens = [t.strip() for t in opts.split(",") if t.strip()]
    return "ro" in tokens or "rw" not in tokens

root_uuid = os.environ["GASLUX_ROOT_UUID"]
if root_uuid != os.environ["GASLUX_EXPECTED_ROOT_UUID"]:
    raise ProbeRefusal("Real mounted root UUID does not match authorized target partition")
if is_readonly(os.environ["GASLUX_ROOT_OPTS"]):
    raise ProbeRefusal("Target root is not mounted read-write")

geometry = validate_nobara_geometry(
    [{"mountPoint": "/", "fs": os.environ["GASLUX_ROOT_FS"], "uuid": root_uuid}],
    firmware_layout="bios/mbr",
    ram_mib=int(os.environ["GASLUX_RAM_MIB"]),
    disk_gib=int(os.environ["GASLUX_DISK_GIB"]),
)
verify_nobara_premounted_target(
    [{"mountPoint": "/", "fs": os.environ["GASLUX_ROOT_FS"], "uuid": root_uuid}],
    geometry,
)
PY
}

verify_nobara_bios_write_authorization_or_die() {
    if [ "${GASLUX_NOBARA_LAB_VM_WRITE_OPT_IN:-0}" = "1" ]; then
        [ "${GASLUX_DISPOSABLE_VM:-}" = "I_ACCEPT_DISPOSABLE_VM_ONLY" ] || \
            die "Nobara BIOS/MBR lab execution requires GASLUX_DISPOSABLE_VM=I_ACCEPT_DISPOSABLE_VM_ONLY"
        command -v systemd-detect-virt >/dev/null 2>&1 || \
            die "Cannot verify virtualization environment"
        case "$(systemd-detect-virt --vm 2>/dev/null || true)" in
            kvm|qemu) ;;
            *) die "Refusing Nobara BIOS/MBR execution outside QEMU/KVM disposable VM" ;;
        esac
        return 0
    fi
    [ -n "${INSTALLATION_PLAN_PATH:-}" ] && [ -f "$INSTALLATION_PLAN_PATH" ] && [ ! -L "$INSTALLATION_PLAN_PATH" ] || \
        die "Refusing Nobara BIOS/MBR writes: verified INSTALLATION_PLAN_PATH is required"
    [ -n "${INSTALLATION_STATE_PATH:-}" ] && [ -f "$INSTALLATION_STATE_PATH" ] && [ ! -L "$INSTALLATION_STATE_PATH" ] || \
        die "Refusing Nobara BIOS/MBR writes: verified INSTALLATION_STATE_PATH is required"
    PYTHONPATH="$NOBARA_LIB_DIR" \
    INSTALLATION_PLAN_PATH="$INSTALLATION_PLAN_PATH" \
    INSTALLATION_STATE_PATH="$INSTALLATION_STATE_PATH" \
    RECOVERY_RUN_ID="${RECOVERY_RUN_ID:-}" \
    python3 - <<'PY'
import json
import os
from pathlib import Path

plan_path = Path(os.environ["INSTALLATION_PLAN_PATH"])
state_path = Path(os.environ["INSTALLATION_STATE_PATH"])
plan = json.loads(plan_path.read_text(encoding="utf-8"))
state = json.loads(state_path.read_text(encoding="utf-8"))
if plan.get("distribution", {}).get("id") != "nobara":
    raise SystemExit("Refusing Nobara BIOS/MBR writes: plan is not Nobara")
if plan.get("runtime", {}).get("firmwareMode") != "bios":
    raise SystemExit("Refusing Nobara BIOS/MBR writes: plan is not BIOS")
if plan.get("runtime", {}).get("recoveryRunId") != os.environ["RECOVERY_RUN_ID"]:
    raise SystemExit("Refusing Nobara BIOS/MBR writes: run ID mismatch")
if not state.get("activeStep"):
    raise SystemExit("Refusing Nobara BIOS/MBR writes: installation state is not active")
PY
}

rollback_nobara_bios_mbr_or_die() {
    # Reuse durable Windows-volume MBR backup and 440-byte restore without deleting
    # recovery evidence prior to independent restoration verification.
    # shellcheck source=assets/live/gaslux-bios-mbr-common.sh
    source "$NOBARA_LIB_DIR/gaslux-bios-mbr-common.sh"
    declare -F restore_pre_grub_mbr_best_effort >/dev/null 2>&1 || \
        die "Durable rollback helper restore_pre_grub_mbr_best_effort is unavailable"
    restore_pre_grub_mbr_best_effort || \
        die "Nobara BIOS/MBR durable 440-byte MBR restore failed"
}

install_nobara_bios_mbr_target_and_bootloader_or_die() {
    local root_uuid
    local caller_owns_extraction="${GASLUX_CALLER_OWNS_EXTRACTION:-0}"

    # shellcheck source=assets/live/gaslux-bios-mbr-common.sh
    source "$NOBARA_LIB_DIR/gaslux-bios-mbr-common.sh"

    verify_nobara_bios_write_authorization_or_die
    verify_nobara_rootfs_compatible_or_die "$NEW_PART" >/dev/null 2>&1 || true
    gaslux_bios_verify_host_not_uefi_or_die
    [ "${LIBERTIX_FIRMWARE_MODE:-}" = "bios" ] || \
        die "Nobara BIOS/MBR path requires LIBERTIX_FIRMWARE_MODE=bios"
    [ "${SECURE_BOOT_ENABLED:-false}" = "false" ] || \
        die "Nobara BIOS/MBR refuses Secure Boot enabled"
    [ -f "$NOBARA_LIB_DIR/gaslux-nobara-install.sh" ] || die "Missing Nobara backend"

    gaslux_bios_verify_mbr_disk_or_die "$WINDOWS_DISK" "${EXPECTED_MBR_DISK_SIG:-}" "${TARGET_DISK_SIZE_BYTES:-}"
    declare -F prepare_bios_mbr_backup_or_die >/dev/null 2>&1 || \
        die "Durable backup helper prepare_bios_mbr_backup_or_die is unavailable"
    declare -F start_installation_state_step >/dev/null 2>&1 || \
        die "Mandatory durable transaction helper start_installation_state_step is unavailable"
    declare -F complete_installation_state_step >/dev/null 2>&1 || \
        die "Mandatory durable transaction helper complete_installation_state_step is unavailable"

    root_uuid="$(blkid -s UUID -o value "$NEW_PART" 2>/dev/null || true)"
    [ -n "$root_uuid" ] || die "Nobara root ext4 UUID is missing"

    # Persist verified durable MBR backup on the Windows recovery root BEFORE any mutation.
    prepare_bios_mbr_backup_or_die || \
        die "Pre-GRUB durable MBR backup could not be persisted and verified"
    gaslux_bios_verify_target_mount_or_die /mnt/target "$NEW_PART"

    # Extract and configure the Nobara rootfs.
    if [ "$caller_owns_extraction" != "1" ]; then
        start_installation_state_step "live.distribution-extracted"
        if [ -n "${GASLUX_ISO_SOURCE_OVERRIDE:-}" ]; then
            ISO_SOURCE="$GASLUX_ISO_SOURCE_OVERRIDE"
        fi
        mark "105-verify-installer-iso"
        if [ -n "${ISO_SOURCE:-}" ] && [ -f "${ISO_SOURCE}" ]; then
            verify_file_sha256 "$ISO_SOURCE" "$ISO_SHA256" || \
                die "Nobara installer ISO SHA-256 does not match the validated plan"
        fi
        mark "110-loop-mount-installer-iso"
    fi
    mark "120-unsquashfs"
    install_nobara_from_iso_or_live "${ISO_SOURCE:-/mnt/windows/$(windows_path_to_relative "${ISO_WINDOWS_PATH:-}")}"
    complete_installation_state_step "live.distribution-extracted"

    start_installation_state_step "target.system-configured"
    configure_nobara_target_system "$root_uuid"
    complete_installation_state_step "target.system-configured"

    start_installation_state_step "target.bootloader-installed"
    mark "140-install-bootloader"
    validate_nobara_bios_real_state_or_die "$NEW_PART" "$root_uuid"
    gaslux_bios_verify_grub_i386_pc_or_die /mnt/target
    with_windows_mounted_for_mbr_backup persist-intent "$MBR_BACKUP" || \
        die "Durable bootloader write intent could not be persisted before Nobara GRUB write"
    BOOTLOADER_WRITE_STARTED=true

    run_logged chroot /mnt/target grub2-install --target=i386-pc --recheck "$WINDOWS_DISK"
    run_logged chroot /mnt/target /usr/sbin/grub2-mkconfig -o /boot/grub2/grub.cfg
    gaslux_bios_verify_grub_cfg_or_die /mnt/target boot/grub2/grub.cfg
    sync
    complete_installation_state_step "target.bootloader-installed"
}
