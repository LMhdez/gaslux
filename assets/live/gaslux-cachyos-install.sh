#!/bin/bash
set -Eeuo pipefail

# CachyOS UEFI/GPT native pacstrap installation backend for Gaslux.
#
# Reuses Gaslux's disk/partition/ESP ownership, verified transaction state,
# gaslux_cachyos_pacman_policy.py, and recovered native CachyOS helpers
# (cachyos-stage-target.sh and cachyos-uefi-config.py from PR #248).
#
# CACHY-761-01..05 guarantees:
# - Preserves disposable-VM lab authorization until production authorization exists.
# - Verifies genuine CachyOS Archiso host environment (never Debian mini-ISO).
# - Avoids Python pipe/heredoc stdin collision by staging UEFI config JSON to a file.
# - Reuses gaslux_cachyos_pacman_policy.verify_siglevel_tokens before pacstrap.
# - Owns /boot/efi/EFI/Gaslux-CachyOS/.gaslux-owner, runs grub-install --no-nvram,
#   preserves Windows bootmgfw.efi byte-for-byte, and supports owned EFI rollback.

readonly CACHYOS_LIB_DIR="${GASLUX_LIB_DIR:-/usr/local/lib/libertix}"
readonly CACHYOS_STAGE_SH="${GASLUX_CACHYOS_STAGE_SH:-$CACHYOS_LIB_DIR/cachyos-stage-target.sh}"
readonly CACHYOS_UEFI_CFG_PY="${GASLUX_CACHYOS_UEFI_CFG_PY:-$CACHYOS_LIB_DIR/cachyos-uefi-config.py}"
readonly CACHYOS_EFI_OWNER_DIR="/mnt/target/boot/efi/EFI/Gaslux-CachyOS"
readonly CACHYOS_EFI_OWNER_MARKER="$CACHYOS_EFI_OWNER_DIR/.gaslux-owner"
readonly CACHYOS_BOOT_DESC="Gaslux-CachyOS"
readonly CACHYOS_BOOT_LOADER='\EFI\Gaslux-CachyOS\grubx64.efi'
readonly CACHYOS_SBCTL_AUTH_TOKEN='I_AUTHORIZE_CACHYOS_SBCTL_ENROLLMENT'

die() { printf '%s\n' "GASLUX_CACHYOS_ERROR: $*" >&2; exit 1; }

verify_cachyos_lab_authorization_or_die() {
    # CACHY-761-01: keep lab gate strictly intact until equivalent production tx auth exists.
    [ "${GASLUX_DISPOSABLE_VM:-}" = "I_ACCEPT_DISPOSABLE_VM_ONLY" ] || \
        die "CachyOS native execution requires GASLUX_DISPOSABLE_VM=I_ACCEPT_DISPOSABLE_VM_ONLY"
    command -v systemd-detect-virt >/dev/null 2>&1 || \
        die "Cannot verify virtualization environment (systemd-detect-virt missing)"
    case "$(systemd-detect-virt --vm 2>/dev/null || true)" in
        kvm|qemu) ;;
        *) die "Refusing CachyOS native execution outside QEMU/KVM disposable VM" ;;
    esac
}

verify_cachyos_archiso_host_or_die() {
    # CACHY-761-02: packaging pacstrap scripts into a Debian mini-ISO is insufficient.
    [ -r /etc/os-release ] || die "Missing /etc/os-release; authenticated CachyOS Archiso host required"
    grep -qxE 'ID="?cachyos"?' /etc/os-release || \
        die "Current host is not CachyOS Archiso (ID!=cachyos); refusing Debian mini-ISO fallback"
    grep -qxE 'ID_LIKE="?arch"?' /etc/os-release || \
        die "Current host lacks ID_LIKE=arch"
    grep -qxE 'IMAGE_ID="?cachyos"?' /etc/os-release || \
        die "Current host lacks IMAGE_ID=cachyos"
    command -v pacstrap >/dev/null 2>&1 || \
        die "pacstrap is required; copying the Archiso live root is forbidden"
    command -v pacman-conf >/dev/null 2>&1 || \
        die "pacman-conf is required to enforce gaslux_cachyos_pacman_policy.py"
}

verify_cachyos_pacman_policy_or_die() {
    # CACHY-761-04: reuse full TOCTOU-safe assess_pacman_policy before pacstrap.
    PYTHONPATH="$CACHYOS_LIB_DIR" python3 - <<'PY' || die "CachyOS pacman policy rejected"
from pathlib import Path
from gaslux_cachyos_pacman_policy import assess_pacman_policy

result = assess_pacman_policy(Path("/etc/pacman.conf"))
if not result.get("ok") or not result.get("packageSignaturesMandatory"):
    raise SystemExit("assess_pacman_policy did not confirm mandatory package signatures")
PY
}

verify_cachyos_handoff_or_die() {
    local root_uuid="$1"
    local expected_firmware="${2:-uefi}"
    local expected_partition_style="${3:-gpt}"
    local env_path="${GASLUX_CACHYOS_HANDOFF_ENVELOPE:-}"
    local sig_path="${GASLUX_CACHYOS_HANDOFF_SIG:-}"
    local key_path="${GASLUX_CACHYOS_HANDOFF_PUBKEY:-}"
    local cmdline_text

    case "${expected_firmware}/${expected_partition_style}" in
        uefi/gpt|bios/mbr) ;;
        *) die "Unsupported expected CachyOS handoff layout: ${expected_firmware}/${expected_partition_style}" ;;
    esac

    # Mandatory fail-closed authenticated Archiso handoff: missing material always aborts.
    [ -n "$env_path" ] && [ -n "$sig_path" ] && [ -n "$key_path" ] || \
        die "Mandatory Archiso signed handoff material missing (envelope/signature/public key)"
    cmdline_text="$(cat /proc/cmdline 2>/dev/null || true)"
    PYTHONPATH="$CACHYOS_LIB_DIR" \
    ENV_PATH="$env_path" \
    SIG_PATH="$sig_path" \
    KEY_PATH="$key_path" \
    CMDLINE_TEXT="$cmdline_text" \
    RUN_ID="$RECOVERY_RUN_ID" \
    ROOT_UUID="$root_uuid" \
    EXP_FW="$expected_firmware" \
    EXP_PT="$expected_partition_style" \
    python3 - <<'PY' || die "Authenticated Archiso handoff verification failed"
import os
from pathlib import Path
from gaslux_cachyos_handoff_auth import verify_signed_handoff

verify_signed_handoff(
    Path(os.environ["ENV_PATH"]),
    Path(os.environ["SIG_PATH"]),
    Path(os.environ["KEY_PATH"]),
    os.environ["CMDLINE_TEXT"],
    expected_run_id=os.environ["RUN_ID"],
    expected_root_uuid=os.environ["ROOT_UUID"],
    expected_firmware=os.environ["EXP_FW"],
    expected_partition_style=os.environ["EXP_PT"],
)
PY
}

verify_cachyos_esp_ownership_and_writeset_or_die() {
    local esp_part="$1"
    local esp_num="$2"
    local esp_guid="$3"
    local actual_start_sectors actual_start_bytes actual_pk actual_disk actual_ptuuid

    # Verify real block-device geometry matches the validated installation plan
    # (check_esp_write_proposal is a deny-only classifier with authorization=False).
    actual_start_sectors="$(cat "/sys/class/block/$(basename "$esp_part")/start" 2>/dev/null || echo "")"
    [[ "$actual_start_sectors" =~ ^[0-9]+$ ]] || \
        die "Cannot read ESP start sector for $esp_part"
    actual_start_bytes="$((actual_start_sectors * 512))"
    actual_pk="$(lsblk -dnro PKNAME "$esp_part" 2>/dev/null | head -n1 || true)"
    [ -n "$actual_pk" ] || die "Cannot resolve parent disk for $esp_part"
    actual_disk="$(readlink -f "/dev/$actual_pk" 2>/dev/null || true)"
    [ -b "$actual_disk" ] || die "Parent disk is not a block device: /dev/$actual_pk"
    actual_ptuuid="$(blkid -s PTUUID -o value "$actual_disk" 2>/dev/null | tr '[:upper:]' '[:lower:]' || true)"
    [ -n "$actual_ptuuid" ] || die "Cannot read GPT PTUUID for $actual_disk"

    PYTHONPATH="$CACHYOS_LIB_DIR" \
    PLAN_PATH="$INSTALLATION_PLAN_PATH" \
    TX_ID="$RECOVERY_RUN_ID" \
    ESP_NUM="$esp_num" \
    ESP_START="$actual_start_bytes" \
    ESP_GUID="$esp_guid" \
    DISK_PTUUID="$actual_ptuuid" \
    python3 - <<'PY' || die "CachyOS ESP ownership or write-set verification failed"
import json
import os
from gaslux_cachyos_uefi_writeset import check_esp_write_proposal

with open(os.environ["PLAN_PATH"], encoding="utf-8") as fh:
    plan = json.load(fh)
tx_id = os.environ["TX_ID"]
esp_guid = os.environ["ESP_GUID"]
boot = plan["disk"]["boot"]
if int(boot["number"]) != int(os.environ["ESP_NUM"]):
    raise SystemExit("disk.boot.number mismatch against live ESP")
if int(boot["offsetBytes"]) != int(os.environ["ESP_START"]):
    raise SystemExit("disk.boot.offsetBytes mismatch against live ESP")
expected_table = f"gpt:{os.environ['DISK_PTUUID'].lower()}"
if str(plan["disk"]["partitionTableId"]).lower() != expected_table:
    raise SystemExit("disk.partitionTableId mismatch against live GPT disk")
for op, path in (
    ("CREATE_DIRECTORY", "/boot/efi/EFI/Gaslux-CachyOS"),
    ("CREATE", "/boot/efi/EFI/Gaslux-CachyOS/.gaslux-owner"),
    ("GRUB_EFI_INSTALL", "/boot/efi/EFI/Gaslux-CachyOS/grubx64.efi"),
):
    check_esp_write_proposal(
        transaction_id=tx_id,
        esp_partuuid=esp_guid,
        proposal={
            "operation": op,
            "path": path,
            "scope": "WINDOWS_ESP",
            "transactionId": tx_id,
            "espPartuuid": esp_guid,
        },
    )
PY
}

verify_cachyos_transaction_state_or_die() {
    local expected_step="$1"
    local plan_path="${INSTALLATION_PLAN_PATH:-}"
    local state_path="${INSTALLATION_STATE_PATH:-}"

    [ -n "$plan_path" ] && [ -f "$plan_path" ] && [ ! -L "$plan_path" ] && [ -r "$plan_path" ] || \
        die "Verified INSTALLATION_PLAN_PATH is required for CachyOS native install"
    [ -n "$state_path" ] && [ -f "$state_path" ] && [ ! -L "$state_path" ] && [ -r "$state_path" ] || \
        die "Verified INSTALLATION_STATE_PATH is required for CachyOS native install"

    PLAN_PATH="$plan_path" \
    STATE_PATH="$state_path" \
    EXPECTED_STEP="$expected_step" \
    EXPECTED_RUN_ID="${RECOVERY_RUN_ID:-}" \
    python3 - <<'PY' || die "CachyOS transaction state verification failed"
import json
import os

with open(os.environ["PLAN_PATH"], encoding="utf-8") as pfh:
    plan = json.load(pfh)
with open(os.environ["STATE_PATH"], encoding="utf-8") as sfh:
    state = json.load(sfh)

if state.get("planId") != plan.get("planId"):
    raise SystemExit("installation-state planId does not match installation plan")
if state.get("status") != "running":
    raise SystemExit("installation-state status must be running")
if state.get("activeStep") != os.environ["EXPECTED_STEP"]:
    raise SystemExit(f"installation-state activeStep must be {os.environ['EXPECTED_STEP']}")
if plan["runtime"].get("recoveryRunId") != os.environ["EXPECTED_RUN_ID"]:
    raise SystemExit("runtime.recoveryRunId mismatch")
dist = plan.get("distribution") or {}
if str(dist.get("id") or "").lower() != "cachyos":
    raise SystemExit("distribution.id must be cachyos")
if bool(plan["runtime"].get("secureBootEnabled", False)):
    raise SystemExit("CachyOS native backend requires Secure Boot disabled")
PY
}

render_cachyos_uefi_configs_from_json_file() {
    # CACHY-761-03: avoid pipe + heredoc stdin collision by reading output from a file argument.
    local cfg_json="$1"
    local uefi_out_json="$2"
    local target_root="${3:-/mnt/target}"

    python3 "$CACHYOS_UEFI_CFG_PY" "$cfg_json" > "$uefi_out_json"
    python3 - "$uefi_out_json" "$target_root" <<'PY'
import json
import sys
from pathlib import Path

payload = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
if not payload.get("ok"):
    raise SystemExit(payload.get("error") or "cachyos-uefi-config failed")
target = Path(sys.argv[2])
(target / "etc").mkdir(parents=True, exist_ok=True)
(target / "etc" / "fstab").write_text(payload["fstab"], encoding="utf-8")
(target / "etc" / "default").mkdir(parents=True, exist_ok=True)
(target / "etc" / "default" / "grub").write_text(payload["grubDefaults"], encoding="utf-8")
custom = target / "etc" / "grub.d" / "40_custom"
custom.parent.mkdir(parents=True, exist_ok=True)
custom.write_text("#!/bin/sh\nexec tail -n +3 $0\n" + payload["windowsGrubEntry"], encoding="utf-8")
custom.chmod(0o755)
PY
}

rollback_cachyos_efi_or_die() {
    local expected_run_id="${1:-${RECOVERY_RUN_ID:-}}"
    local win_bootmgfw="/mnt/target/boot/efi/EFI/Microsoft/Boot/bootmgfw.efi"
    local bootentries_py="$CACHYOS_LIB_DIR/libertix-uefi-bootentries.py"
    local owner_run owner_bootnum owner_esp_num owner_esp_guid owner_loader
    local nvram_before matched_nums current_bootnext win_sha_before win_sha_after

    [ -n "$expected_run_id" ] || die "rollback requires recovery run ID"
    [ -d "$CACHYOS_EFI_OWNER_DIR" ] && [ ! -L "$CACHYOS_EFI_OWNER_DIR" ] || return 0
    [ -f "$CACHYOS_EFI_OWNER_MARKER" ] && [ ! -L "$CACHYOS_EFI_OWNER_MARKER" ] || \
        die "Refusing CachyOS EFI rollback: missing .gaslux-owner marker"

    mapfile -t _owner_lines < "$CACHYOS_EFI_OWNER_MARKER"
    owner_run="${_owner_lines[0]:-}"
    owner_bootnum="${_owner_lines[1]:-}"
    owner_esp_num="${_owner_lines[2]:-}"
    owner_esp_guid="${_owner_lines[3]:-}"
    owner_loader="${_owner_lines[4]:-}"
    [ "$owner_run" = "$expected_run_id" ] || \
        die "Refusing CachyOS EFI rollback: owner run ID mismatch"
    [ "$owner_loader" = "$CACHYOS_BOOT_LOADER" ] || \
        die "Refusing CachyOS EFI rollback: owner loader path mismatch"

    win_sha_before="$(sha256sum -- "$win_bootmgfw" | awk '{print $1}')"
    if [ -n "$owner_bootnum" ] && command -v efibootmgr >/dev/null 2>&1 && [ -f "$bootentries_py" ]; then
        nvram_before="$(efibootmgr -v 2>/dev/null || true)"
        matched_nums="$(printf '%s\n' "$nvram_before" | python3 "$bootentries_py" \
            --description "$CACHYOS_BOOT_DESC" \
            --loader-path "$CACHYOS_BOOT_LOADER" \
            --partition-number "$owner_esp_num" \
            --partition-guid "$owner_esp_guid" || true)"
        if [ -z "$matched_nums" ]; then
            matched_nums="$(EFIV="$nvram_before" DESC="$CACHYOS_BOOT_DESC" LOADER="$CACHYOS_BOOT_LOADER" PNUM="$owner_esp_num" PGUID="$owner_esp_guid" python3 - <<'PY' || true
import os, re
desc = os.environ["DESC"].casefold()
loader = os.environ["LOADER"].casefold()
pnum = os.environ["PNUM"]
pguid = os.environ["PGUID"].casefold()
for line in os.environ["EFIV"].splitlines():
    m = re.match(r"^Boot([0-9A-Fa-f]{4})\*?\s+(.+?)\t(.+)$", line.strip())
    if not m:
        continue
    bnum, bdesc, spec = m.groups()
    sl = spec.casefold()
    if bdesc.strip().casefold() == desc and f"hd({pnum},gpt,{pguid}," in sl and loader in sl:
        print(bnum.upper())
PY
)"
        fi
        if printf '%s\n' "$matched_nums" | grep -Fxqi "$owner_bootnum"; then
            run_logged efibootmgr -b "$owner_bootnum" -B
            current_bootnext="$(printf '%s\n' "$nvram_before" | awk '/^BootNext:/{print $2; exit}')"
            if [ -n "$current_bootnext" ] && [ "${current_bootnext^^}" = "${owner_bootnum^^}" ]; then
                run_logged efibootmgr -N
            fi
        else
            die "Refusing to delete Boot$owner_bootnum: does not match owned Gaslux-CachyOS entry"
        fi
    fi

    rm -rf -- "$CACHYOS_EFI_OWNER_DIR"
    [ ! -e "$CACHYOS_EFI_OWNER_DIR" ] && [ ! -L "$CACHYOS_EFI_OWNER_DIR" ] || \
        die "Owned $CACHYOS_EFI_OWNER_DIR still exists after rollback"
    win_sha_after="$(sha256sum -- "$win_bootmgfw" | awk '{print $1}')"
    [ "$win_sha_before" = "$win_sha_after" ] || \
        die "Windows Boot Manager changed during CachyOS EFI rollback"
    sync
}

install_cachyos_target_and_bootloader_or_die() {
    local root_uuid esp_part esp_num esp_guid esp_uuid cachyos_bootnum efiv_out win_bootmgfw win_sha_before win_sha_after
    local secret_file cfg_json uefi_out_json sbctl_enabled sbctl_auth setup_mode secure_boot

    verify_cachyos_lab_authorization_or_die
    verify_cachyos_archiso_host_or_die
    [ "${LIBERTIX_FIRMWARE_MODE:-}" = "uefi" ] || \
        die "CachyOS native pacstrap backend currently supports UEFI/GPT only"
    sbctl_auth="${GASLUX_CACHYOS_SBCTL_ENROLLMENT_AUTHORIZATION:-}"
    sbctl_enabled=false
    if [ -n "$sbctl_auth" ]; then
        [ "$sbctl_auth" = "$CACHYOS_SBCTL_AUTH_TOKEN" ] || \
            die "Explicit CachyOS sbctl enrollment authorization token mismatch"
        sbctl_enabled=true
    fi
    if [ "${SECURE_BOOT_ENABLED:-false}" = true ]; then
        [ "$sbctl_auth" = "$CACHYOS_SBCTL_AUTH_TOKEN" ] || \
            die "CachyOS Secure Boot installation requires explicit sbctl enrollment authorization"
        sbctl_enabled=true
    elif [ "${SECURE_BOOT_ENABLED:-false}" != false ]; then
        die "SECURE_BOOT_ENABLED must be true or false"
    fi
    [ -f "$CACHYOS_STAGE_SH" ] || die "Missing CachyOS stage helper: $CACHYOS_STAGE_SH"
    [ -f "$CACHYOS_UEFI_CFG_PY" ] || die "Missing CachyOS UEFI config helper: $CACHYOS_UEFI_CFG_PY"

    verify_cachyos_pacman_policy_or_die
    verify_cachyos_transaction_state_or_die "live.distribution-extracted"

    root_uuid="$(blkid -s UUID -o value "$NEW_PART" 2>/dev/null || true)"
    [ -n "$root_uuid" ] || die "CachyOS root ext4 UUID is missing"
    verify_cachyos_handoff_or_die "$root_uuid" "uefi" "gpt"
    esp_part="$(find_esp_partition || true)"
    [ -n "$esp_part" ] && [ -b "$esp_part" ] || die "UEFI ESP not found for CachyOS"
    esp_num="$(partition_number "$esp_part")"
    esp_guid="$(blkid -s PARTUUID -o value "$esp_part" 2>/dev/null | tr '[:upper:]' '[:lower:]' || true)"
    [ -n "$esp_guid" ] || die "UEFI ESP PARTUUID is missing"
    esp_uuid="$(blkid -s UUID -o value "$esp_part" 2>/dev/null | tr '[:lower:]' '[:upper:]' || true)"
    [ -n "$esp_uuid" ] || die "UEFI ESP UUID is missing"
    verify_cachyos_esp_ownership_and_writeset_or_die "$esp_part" "$esp_num" "$esp_guid"

    secret_file="$(mktemp /run/gaslux-cachyos-hash-XXXXXX)"
    cfg_json="$(mktemp /run/gaslux-cachyos-uefi-XXXXXX.json)"
    uefi_out_json="$(mktemp /run/gaslux-cachyos-uefi-out-XXXXXX.json)"
    trap 'rm -f -- "$secret_file" "$cfg_json" "$uefi_out_json"' RETURN
    chmod 0600 "$secret_file"
    printf '%s\n' "$PASSWORD_HASH" > "$secret_file"
    printf '%s\n' "$RECOVERY_RUN_ID" > /mnt/target/.libertix-stage-owner

    # Execute native pacstrap + signed CachyOS repo preservation + mkinitcpio -P.
    bash "$CACHYOS_STAGE_SH" --install \
        "$USERNAME" \
        "$COMPUTER_NAME" \
        "${SYSTEM_LANG:-en_US.UTF-8}" \
        "${TIMEZONE:-Etc/UTC}" \
        "$secret_file" \
        "$RECOVERY_RUN_ID" \
        "$root_uuid" || die "cachyos-stage-target.sh failed"

    complete_installation_state_step "live.distribution-extracted"
    start_installation_state_step "target.system-configured"
    verify_cachyos_transaction_state_or_die "target.system-configured"

    if [ "$sbctl_enabled" = true ]; then
        run_logged arch-chroot /mnt/target pacman -Sy --noconfirm
        run_logged arch-chroot /mnt/target pacman -S --noconfirm --needed sbctl
        mkdir -p /mnt/target/var/lib/sbctl
        if [ ! -f /mnt/target/var/lib/sbctl/keys/db/db.key ]; then
            run_logged arch-chroot /mnt/target sbctl create-keys
        fi
        chown -R 0:0 /mnt/target/var/lib/sbctl
        chmod 0700 /mnt/target/var/lib/sbctl
        find /mnt/target/var/lib/sbctl -type d -exec chmod 0700 {} +
        find /mnt/target/var/lib/sbctl -type f -exec chmod 0600 {} +
        if find /mnt/target/var/lib/sbctl \( -type d -o -type f -name '*.key' \) -perm /077 -print -quit | grep -q .; then
            die "sbctl private key custody check failed: group/other permissions present"
        fi
        printf '%s\n' "$RECOVERY_RUN_ID" > /mnt/target/var/lib/sbctl/.gaslux-owner
        chmod 0600 /mnt/target/var/lib/sbctl/.gaslux-owner
        setup_mode="$(od -An -tu1 -j4 -N1 /sys/firmware/efi/efivars/SetupMode-8be4df61-93ca-11d2-aa0d-00e098032b8c 2>/dev/null | tr -d ' ' || true)"
        secure_boot="$(od -An -tu1 -j4 -N1 /sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c 2>/dev/null | tr -d ' ' || true)"
        if [ "$secure_boot" != 0 ] || [ "$setup_mode" != 1 ]; then
            die "CachyOS sbctl enrollment requires firmware Setup Mode with Secure Boot off; refusing to reset firmware keys"
        fi
        run_logged arch-chroot /mnt/target sbctl enroll-keys --microsoft
        mkdir -p /mnt/target/etc/pacman.d/hooks
        cat > /mnt/target/etc/pacman.d/hooks/99-gaslux-secureboot.hook <<'EOF'
[Trigger]
Operation = Install
Operation = Upgrade
Type = Path
Target = boot/vmlinuz-*

[Action]
Description = Signing CachyOS kernel and bootloader with local sbctl keys
When = PostTransaction
Exec = /usr/bin/sbctl sign-all
EOF
    fi

    mkdir -p /mnt/target/boot/efi
    mountpoint -q /mnt/target/boot/efi || run_logged mount -t vfat "$esp_part" /mnt/target/boot/efi
    win_bootmgfw="/mnt/target/boot/efi/EFI/Microsoft/Boot/bootmgfw.efi"
    [ -f "$win_bootmgfw" ] && [ ! -L "$win_bootmgfw" ] || \
        die "Windows Boot Manager binary missing on ESP"
    win_sha_before="$(sha256sum -- "$win_bootmgfw" | awk '{print $1}')"

    PLAN_OUT="$cfg_json" \
    RUN_ID="$RECOVERY_RUN_ID" \
    ROOT_UUID="$root_uuid" \
    ESP_UUID="$esp_uuid" \
    WIN_SHA="$win_sha_before" \
    LINUX_LABEL="${GRUB_DISPLAY_NAME:-CachyOS}" \
    python3 - <<'PY'
import json
import os
with open(os.environ["PLAN_OUT"], "w", encoding="utf-8") as fh:
    json.dump({
        "version": 1,
        "firmware": "uefi",
        "secureBootEnabled": False,
        "runId": os.environ["RUN_ID"],
        "rootUuid": os.environ["ROOT_UUID"],
        "espUuid": os.environ["ESP_UUID"],
        "windowsBootUuid": os.environ["ESP_UUID"],
        "windowsBootManagerSha256": os.environ["WIN_SHA"],
        "linuxLabel": os.environ["LINUX_LABEL"],
        "grubResolution": "1920x1080",
    }, fh)
PY
    render_cachyos_uefi_configs_from_json_file "$cfg_json" "$uefi_out_json" /mnt/target
    complete_installation_state_step "target.system-configured"

    # CACHY-761-05: own EFI/Gaslux-CachyOS explicitly, keep --no-nvram on grub-install,
    # preserve Windows bootmgfw.efi, and register owned NVRAM entry separately.
    start_installation_state_step "target.bootloader-installed"
    verify_cachyos_transaction_state_or_die "target.bootloader-installed"
    if [ -L "$CACHYOS_EFI_OWNER_DIR" ]; then
        die "Refusing CachyOS EFI install: $CACHYOS_EFI_OWNER_DIR must not be a symlink"
    fi
    if [ -e "$CACHYOS_EFI_OWNER_DIR" ]; then
        [ -f "$CACHYOS_EFI_OWNER_MARKER" ] && [ ! -L "$CACHYOS_EFI_OWNER_MARKER" ] && \
            [ "$(head -n1 "$CACHYOS_EFI_OWNER_MARKER")" = "$RECOVERY_RUN_ID" ] || \
            die "Refusing to overwrite unowned $CACHYOS_EFI_OWNER_DIR"
    fi
    BOOTLOADER_WRITE_STARTED=true
    mkdir -p "$CACHYOS_EFI_OWNER_DIR"
    printf '%s\n' "$RECOVERY_RUN_ID" > "$CACHYOS_EFI_OWNER_MARKER"
    # A signed GRUB cannot load unsigned modules from /boot/grub under
    # firmware Secure Boot. Embed the modules needed for this ext4 root
    # and generated grub.cfg into the signed GRUB image.
    grub_modules=()
    for grub_module in part_gpt part_msdos ext2 fat tpm normal configfile search search_fs_file search_fs_uuid linux linux16 initrd test echo serial gzio boot; do
        [ -f "/mnt/target/usr/lib/grub/x86_64-efi/$grub_module.mod" ] && grub_modules+=("$grub_module")
    done
    for grub_module in part_gpt ext2 normal linux; do
        [ -f "/mnt/target/usr/lib/grub/x86_64-efi/$grub_module.mod" ] || \
            die "Required CachyOS GRUB module $grub_module is missing"
    done
    if [ "$sbctl_enabled" = true ]; then
        # With shim_lock disabled, GRUB lockdown defers authentication and needs
        # another verifier; the official CachyOS command embeds the tpm module.
        [ -f /mnt/target/usr/lib/grub/x86_64-efi/tpm.mod ] || \
            die "Required CachyOS GRUB tpm module is missing for Secure Boot"
    fi
    for grub_module in part_gpt ext2 normal linux; do
        [ -f "/mnt/target/usr/lib/grub/x86_64-efi/$grub_module.mod" ] || \
            die "Required CachyOS GRUB module $grub_module is missing"
    done
    grub_sb_args=()
    if [ "$sbctl_enabled" = true ]; then
        # Firmware verifies this GRUB image directly against the sbctl db key.
        # The shim_lock verifier needs a shim protocol and otherwise refuses
        # even signed kernels; omit it for the direct signed-GRUB chain.
        grub_sb_args+=(--disable-shim-lock)
    fi
    run_logged arch-chroot /mnt/target grub-install \
        --target=x86_64-efi \
        --efi-directory=/boot/efi \
        --bootloader-id="$CACHYOS_BOOT_DESC" \
        --no-nvram \
        "${grub_sb_args[@]}" \
        --modules="${grub_modules[*]}" \
        --recheck
    if [ "$sbctl_enabled" = true ]; then
        [ -f "$CACHYOS_EFI_OWNER_DIR/grubx64.efi" ] || \
            die "CachyOS GRUB image missing before sbctl signing"
        run_logged arch-chroot /mnt/target sbctl sign -s /boot/efi/EFI/Gaslux-CachyOS/grubx64.efi
        while IFS= read -r kernel; do
            [ -n "$kernel" ] || continue
            run_logged arch-chroot /mnt/target sbctl sign -s "$kernel"
        done < <(find /mnt/target/boot -maxdepth 1 -type f -name 'vmlinuz-*' -printf '/boot/%f\n' | sort)
        run_logged arch-chroot /mnt/target sbctl verify /boot/efi/EFI/Gaslux-CachyOS/grubx64.efi
        while IFS= read -r kernel; do
            [ -n "$kernel" ] || continue
            run_logged arch-chroot /mnt/target sbctl verify "/boot/${kernel##*/}"
        done < <(find /mnt/target/boot -maxdepth 1 -type f -name 'vmlinuz-*' -printf '%p\n' | sort)
    fi
    if [ "${GASLUX_CACHYOS_SERIAL_CONSOLE:-0}" = "1" ]; then
        mkdir -p /mnt/target/etc/default/grub.d
        cat > /mnt/target/etc/default/grub.d/99-gaslux-serial.cfg <<'EOF'
GRUB_CMDLINE_LINUX_DEFAULT="console=tty0 console=ttyS0,115200n8 systemd.wants=serial-getty@ttyS0.service"
GRUB_TERMINAL="console serial"
GRUB_SERIAL_COMMAND="serial --speed=115200 --unit=0 --word=8 --parity=no --stop=1"
EOF
        if ! grep -q '^GRUB_TERMINAL=' /mnt/target/etc/default/grub 2>/dev/null; then
            cat >> /mnt/target/etc/default/grub <<'EOF'
GRUB_CMDLINE_LINUX_DEFAULT="console=tty0 console=ttyS0,115200n8 systemd.wants=serial-getty@ttyS0.service"
GRUB_TERMINAL="console serial"
GRUB_SERIAL_COMMAND="serial --speed=115200 --unit=0 --word=8 --parity=no --stop=1"
EOF
        fi
        arch-chroot /mnt/target systemctl enable serial-getty@ttyS0.service >/dev/null 2>&1 || true
    fi
    run_logged arch-chroot /mnt/target grub-mkconfig -o /boot/grub/grub.cfg
    win_sha_after="$(sha256sum -- "$win_bootmgfw" | awk '{print $1}')"
    [ "$win_sha_before" = "$win_sha_after" ] || \
        die "Windows Boot Manager binary changed during CachyOS GRUB install"
    run_logged efibootmgr -c -d "$WINDOWS_DISK" -p "$esp_num" \
        -L "$CACHYOS_BOOT_DESC" -l "$CACHYOS_BOOT_LOADER"
    cachyos_bootnum="$(efibootmgr -v 2>/dev/null | python3 "$CACHYOS_LIB_DIR/libertix-uefi-bootentries.py" \
        --description "$CACHYOS_BOOT_DESC" \
        --loader-path "$CACHYOS_BOOT_LOADER" \
        --partition-number "$esp_num" \
        --partition-guid "$esp_guid" | head -n1 || true)"
    if [ -z "$cachyos_bootnum" ]; then
        efiv_out="$(efibootmgr -v 2>/dev/null || true)"
        cachyos_bootnum="$(EFIV="$efiv_out" DESC="$CACHYOS_BOOT_DESC" LOADER="$CACHYOS_BOOT_LOADER" PNUM="$esp_num" PGUID="$esp_guid" python3 - <<'PY' || true
import os, re
desc = os.environ["DESC"].casefold()
loader = os.environ["LOADER"].casefold()
pnum = os.environ["PNUM"]
pguid = os.environ["PGUID"].casefold()
for line in os.environ["EFIV"].splitlines():
    m = re.match(r"^Boot([0-9A-Fa-f]{4})\*?\s+(.+?)\t(.+)$", line.strip())
    if not m:
        continue
    bnum, bdesc, spec = m.groups()
    sl = spec.casefold()
    if bdesc.strip().casefold() == desc and f"hd({pnum},gpt,{pguid}," in sl and loader in sl:
        print(bnum.upper())
        break
PY
)"
    fi
    [ -n "$cachyos_bootnum" ] || die "Failed to verify registered Gaslux-CachyOS NVRAM entry"
    printf '%s\n%s\n%s\n%s\n%s\n' \
        "$RECOVERY_RUN_ID" \
        "$cachyos_bootnum" \
        "$esp_num" \
        "$esp_guid" \
        "$CACHYOS_BOOT_LOADER" > "$CACHYOS_EFI_OWNER_MARKER"
    sync
    complete_installation_state_step "target.bootloader-installed"
}

rollback_cachyos_bios_mbr_or_die() {
    # Reuse durable Windows-volume MBR backup and 440-byte restore without deleting
    # recovery evidence prior to independent restoration verification.
    # shellcheck source=assets/live/gaslux-bios-mbr-common.sh
    source "$CACHYOS_LIB_DIR/gaslux-bios-mbr-common.sh"
    declare -F restore_pre_grub_mbr_best_effort >/dev/null 2>&1 || \
        die "Durable rollback helper restore_pre_grub_mbr_best_effort is unavailable"
    restore_pre_grub_mbr_best_effort || \
        die "CachyOS BIOS/MBR durable 440-byte MBR restore failed"
}

install_cachyos_bios_mbr_target_and_bootloader_or_die() {
    local root_uuid secret_file

    # shellcheck source=assets/live/gaslux-bios-mbr-common.sh
    source "$CACHYOS_LIB_DIR/gaslux-bios-mbr-common.sh"

    verify_cachyos_lab_authorization_or_die
    verify_cachyos_archiso_host_or_die
    gaslux_bios_verify_host_not_uefi_or_die
    [ "${LIBERTIX_FIRMWARE_MODE:-}" = "bios" ] || \
        die "CachyOS BIOS/MBR path requires LIBERTIX_FIRMWARE_MODE=bios"
    [ "${SECURE_BOOT_ENABLED:-false}" = "false" ] || \
        die "CachyOS BIOS/MBR refuses Secure Boot enabled"
    [ -f "$CACHYOS_STAGE_SH" ] || die "Missing CachyOS stage helper: $CACHYOS_STAGE_SH"

    gaslux_bios_verify_mbr_disk_or_die "$WINDOWS_DISK" "${EXPECTED_MBR_DISK_SIG:-}" "${TARGET_DISK_SIZE_BYTES:-}"
    declare -F prepare_bios_mbr_backup_or_die >/dev/null 2>&1 || \
        die "Durable backup helper prepare_bios_mbr_backup_or_die is unavailable"
    verify_cachyos_pacman_policy_or_die
    verify_cachyos_transaction_state_or_die "live.distribution-extracted"

    root_uuid="$(blkid -s UUID -o value "$NEW_PART" 2>/dev/null || true)"
    [ -n "$root_uuid" ] || die "CachyOS root ext4 UUID is missing"
    verify_cachyos_handoff_or_die "$root_uuid" "bios" "mbr"

    # Persist verified durable MBR backup on the Windows recovery root BEFORE any mutation.
    prepare_bios_mbr_backup_or_die || \
        die "Pre-GRUB durable MBR backup could not be persisted and verified"
    gaslux_bios_verify_target_mount_or_die /mnt/target "$NEW_PART"

    secret_file="$(mktemp /run/gaslux-cachyos-hash-XXXXXX)"
    trap 'rm -f -- "$secret_file"' RETURN
    chmod 0600 "$secret_file"
    printf '%s\n' "$PASSWORD_HASH" > "$secret_file"
    printf '%s\n' "$RECOVERY_RUN_ID" > /mnt/target/.libertix-stage-owner

    # Execute native pacstrap + signed CachyOS repo preservation + mkinitcpio -P.
    LIBERTIX_FIRMWARE_MODE=bios bash "$CACHYOS_STAGE_SH" --install \
        "$USERNAME" \
        "$COMPUTER_NAME" \
        "${SYSTEM_LANG:-en_US.UTF-8}" \
        "${TIMEZONE:-Etc/UTC}" \
        "$secret_file" \
        "$RECOVERY_RUN_ID" \
        "$root_uuid" || die "cachyos-stage-target.sh failed"

    complete_installation_state_step "live.distribution-extracted"
    start_installation_state_step "target.system-configured"
    verify_cachyos_transaction_state_or_die "target.system-configured"

    gaslux_bios_write_root_only_fstab_or_die /mnt/target "$root_uuid" ext4
    complete_installation_state_step "target.system-configured"

    start_installation_state_step "target.bootloader-installed"
    verify_cachyos_transaction_state_or_die "target.bootloader-installed"
    gaslux_bios_verify_grub_i386_pc_or_die /mnt/target
    with_windows_mounted_for_mbr_backup persist-intent "$MBR_BACKUP" || \
        die "Durable bootloader write intent could not be persisted before CachyOS GRUB write"
    BOOTLOADER_WRITE_STARTED=true

    run_logged arch-chroot /mnt/target grub-install \
        --target=i386-pc \
        --recheck \
        "$WINDOWS_DISK"
    if [ "${GASLUX_CACHYOS_SERIAL_CONSOLE:-0}" = "1" ]; then
        mkdir -p /mnt/target/etc/default/grub.d
        cat > /mnt/target/etc/default/grub.d/99-gaslux-serial.cfg <<'EOF'
GRUB_CMDLINE_LINUX_DEFAULT="console=tty0 console=ttyS0,115200n8 systemd.wants=serial-getty@ttyS0.service"
GRUB_TERMINAL="console serial"
GRUB_SERIAL_COMMAND="serial --speed=115200 --unit=0 --word=8 --parity=no --stop=1"
EOF
        arch-chroot /mnt/target systemctl enable serial-getty@ttyS0.service >/dev/null 2>&1 || true
    fi
    run_logged arch-chroot /mnt/target grub-mkconfig -o /boot/grub/grub.cfg
    gaslux_bios_verify_grub_cfg_or_die /mnt/target boot/grub/grub.cfg
    printf '%s\n' "$RECOVERY_RUN_ID" > /mnt/target/.gaslux-stage-owner
    chmod 0644 /mnt/target/.gaslux-stage-owner
    sync
    complete_installation_state_step "target.bootloader-installed"
}

