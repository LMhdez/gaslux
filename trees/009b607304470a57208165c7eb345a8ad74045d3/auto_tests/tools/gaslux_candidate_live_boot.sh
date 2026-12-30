#!/usr/bin/env bash
<<<<<<< HEAD
# Disposable QEMU/OVMF real live-kernel smoke for Pop!_OS and Q4OS.
# Official ISO is attached read-only through a disposable guest virtio block bus.
# Never exposes a host disk, installs a target OS or starts a Windows VM.
=======
# Disposable QEMU/OVMF live-kernel smoke for candidate distribution media.
# Real ISO stays read-only on an emulated optical or virtio device. This neither
# installs a target OS nor starts a Windows VM.
>>>>>>> origin/dev
set -Eeuo pipefail

die() { printf '%s\n' "GASLUX_LIVE_BOOT_ERROR: $*" >&2; exit 1; }
[[ $# -eq 3 ]] || die 'Usage: gaslux_candidate_live_boot.sh popos|q4os|zorin|mint|nobara ISO PINNED_SHA256'
distro="$1"
# Reject symlink inputs *before* canonicalization; realpath otherwise hides them.
[[ -f "$2" && ! -L "$2" ]] || die 'Refuse symlink/non-regular ISO'
iso="$(realpath -e -- "$2")"
digest="$3"
case "$distro" in
  popos|q4os|zorin|mint|nobara) ;;
  *) die 'Unknown backend' ;;
esac
[[ "$digest" =~ ^[a-f0-9]{64}$ ]] || die 'Missing pinned sha256'
printf '%s  %s\n' "$digest" "$iso" | sha256sum -c --status ||
  die 'Actual ISO bytes differ from independently pinned SHA-256'
for tool in qemu-system-x86_64 grub-mkstandalone mkfs.vfat mcopy mmd sgdisk dd timeout sudo; do
  command -v "$tool" >/dev/null || die "Missing laboratory tool: $tool"
done

work="$(mktemp -d -t gaslux-candidate-live-XXXXXX)"
mounted=0
guest=''
cleanup() {
  if [[ -n "$guest" ]]; then
    kill "$guest" >/dev/null 2>&1 || true
    wait "$guest" >/dev/null 2>&1 || true
  fi
  if [[ "$mounted" -eq 1 ]]; then sudo umount "$work/iso-root" >/dev/null 2>&1 || true; fi
  if [[ -n "${GASLUX_CANDIDATE_BOOT_EVIDENCE_DIR:-}" ]]; then
    mkdir -p "$GASLUX_CANDIDATE_BOOT_EVIDENCE_DIR"
    for path in "$work"/serial.log "$work"/grub.cfg "$work"/qemu.rc; do
      [[ -f "$path" ]] && cp "$path" "$GASLUX_CANDIDATE_BOOT_EVIDENCE_DIR/" || true
    done
    (cd "$GASLUX_CANDIDATE_BOOT_EVIDENCE_DIR" &&
      sha256sum ./*.log ./*.cfg ./*.rc > evidence.sha256 2>/dev/null) || true
  fi
  rm -rf -- "$work"
}
trap cleanup EXIT
mkdir "$work/iso-root"
sudo mount -o loop,ro,nosuid,nodev,noexec "$iso" "$work/iso-root"
mounted=1
mount_type="$(findmnt -rn -M "$work/iso-root" -o FSTYPE)"
[[ "$mount_type" == iso9660 ]] || die 'Guest source is not an ISO9660 mount'

kernel=''
initrd=''
if [[ "$distro" == popos ]]; then
  # Official signed Pop!_OS 24.04 media has a per-build casper directory.
  mapfile -t roots < <(find "$work/iso-root" -mindepth 1 -maxdepth 1 -type d \
    -name 'casper_pop-os_24.04_amd64_intel_*' -printf '%f\n' | sort)
  [[ ${#roots[@]} -eq 1 ]] || die 'Pop ISO has missing or ambiguous live-root directories'
  prefix="${roots[0]}"
  [[ "$prefix" =~ ^casper_pop-os_24[.]04_amd64_intel_[A-Za-z0-9_.-]+$ ]] ||
    die 'Unexpected System76 casper directory name'
  kernel="$prefix/vmlinuz.efi"
  initrd="$prefix/initrd.gz"
  boot="boot=casper live-media-path=/$prefix"
elif [[ "$distro" == zorin || "$distro" == mint ]]; then
  # The exact kernel/initrd naming varies by Ubuntu/Casper image build.
  # Discover both only within the verified ISO's top-level casper directory.
  # Ambiguous or missing candidates fail before creating any VM boot media.
  [[ -d "$work/iso-root/casper" ]] || die 'Pinned Mint/Zorin ISO has no Casper directory'
  mapfile -t kernels < <(
    find -L "$work/iso-root/casper" -mindepth 1 -maxdepth 1 -type f \
      \( -name vmlinuz -o -name vmlinuz.efi \) -printf '%f\n' | sort
  )
  mapfile -t initrds < <(
    find -L "$work/iso-root/casper" -mindepth 1 -maxdepth 1 -type f \
      \( -name initrd -o -name initrd.img -o -name initrd.lz -o -name initrd.gz \
        -o -name initrd.zstd \) \
      -printf '%f\n' | sort
  )
  if [[ "${#kernels[@]}" -ne 1 || "${#initrds[@]}" -ne 1 ]]; then
    echo 'Pinned Mint/Zorin Casper kernel/initramfs candidates:' >&2
    find "$work/iso-root/casper" -mindepth 1 -maxdepth 1 \
      \( -name '*vmlinuz*' -o -name '*initrd*' \) -printf '%f\n' >&2
    die 'Pinned Mint/Zorin ISO has missing or ambiguous kernel/initramfs files'
  fi
  kernel="casper/${kernels[0]}"
  initrd="casper/${initrds[0]}"
  boot="boot=casper live-media-path=/casper"
elif [[ "$distro" == nobara ]]; then
  # Lorax places the kernel and initramfs here. Dracut resolves the live volume
  # by label when the ISO is exposed as a virtio disk.
  kernel='images/pxeboot/vmlinuz'
  initrd='images/pxeboot/initrd.img'
  [[ -s "$work/iso-root/LiveOS/squashfs.img" ]] || die 'Nobara LiveOS payload missing'
  label="$(blkid -p -s LABEL -o value "$iso")" || die 'Cannot read Nobara ISO volume label'
  [[ "$label" == Nobara-44 ]] || die 'Unexpected Nobara 44 ISO volume label'
  boot="root=live:LABEL=$label rd.live.image ro"
else
  # Debian/Q4OS native live media uses release-versioned vmlinuz/initrd pairs.
  mapfile -t kernels < <(find "$work/iso-root/live" -mindepth 1 -maxdepth 1 \
    -type f -name 'vmlinuz-*' -printf '%f\n' | sort)
  [[ ${#kernels[@]} -eq 1 ]] || die 'Q4OS ISO has missing or ambiguous kernel versions'
  suffix="${kernels[0]#vmlinuz}"
  [[ "$suffix" =~ ^-[0-9a-zA-Z.+_-]+$ ]] || die 'Unsafe Q4OS kernel version'
  kernel="live/${kernels[0]}"
  initrd="live/initrd.img$suffix"
  boot='boot=live components'
fi

if [[ -z "$kernel" || -z "$initrd" ]]; then
  echo "Found ISO boot files:" >&2
  find "$work/iso-root" -maxdepth 6 -type f \
    \( -iname '*vmlinuz*' -o -iname '*initrd*' -o -iname '*kernel*' -o -iname '*linux*' -o -iname '*.squashfs' \) \
    2>/dev/null | sed "s|$work/iso-root/||" | head -80 >&2 || true
  die 'Verified ISO boot kernel/initramfs pair not recognized'
fi
[[ "$kernel" =~ ^[A-Za-z0-9._/+\-]+$ && "$initrd" =~ ^[A-Za-z0-9._/+\-]+$ ]] ||
  die 'Unsafe kernel/initramfs path'
[[ -s "$work/iso-root/$kernel" && -s "$work/iso-root/$initrd" ]] ||
  die 'Kernel/initramfs is empty'
sudo umount "$work/iso-root"
mounted=0

code=''
vars=''
for suffix in _4M ''; do
  c="/usr/share/OVMF/OVMF_CODE${suffix}.fd"
  v="/usr/share/OVMF/OVMF_VARS${suffix}.fd"
  if [[ -f "$c" && -f "$v" ]]; then code="$c"; vars="$v"; break; fi
done
[[ -n "$code" && -n "$vars" ]] || die 'OVMF firmware not installed'
cp "$vars" "$work/nvram.fd"

cat > "$work/grub.cfg" <<EOF
serial --unit=0 --speed=115200 --word=8 --parity=no --stop=1
terminal_input serial
terminal_output serial
set timeout=0
set default=0
menuentry 'Gaslux $distro real live-kernel lab boot' {
  insmod iso9660
  insmod part_gpt
<<<<<<< HEAD
  if ! search --no-floppy --file --set=source /$kernel; then
    echo 'Verified live kernel is not visible on any guest block device'
    ls
    halt
  fi
=======
  insmod search_fs_file
  # Capture enumerated GRUB devices if a pinned ISO is not accessible.
  ls
  search --no-floppy --file --set=source /$kernel
>>>>>>> origin/dev
  if [ ! -f (\$source)/$initrd ]; then
    echo 'Pinned guest live initramfs not found'
    halt
  fi
  linux (\$source)/$kernel $boot console=tty0 console=ttyS0,115200n8 systemd.log_target=console systemd.log_level=info systemd.unit=multi-user.target systemd.wants=serial-getty@ttyS0.service
  initrd (\$source)/$initrd
}
EOF
grub-mkstandalone --format=x86_64-efi --output="$work/BOOTX64.EFI" \
  "boot/grub/grub.cfg=$work/grub.cfg"
# Create an actual GPT disk image containing one 128-MiB EFI System Partition.
# Raw FAT "superfloppy" media are not reliably boot-enumerated by QEMU/OVMF.
truncate -s 256M "$work/efi-disk.img"
sgdisk --zap-all --new=1:2048:+128M --typecode=1:EF00 \
  --change-name=1:GASLUX-LAB-ESP "$work/efi-disk.img" >/dev/null
truncate -s 128M "$work/efi-part.img"
mkfs.vfat -F 32 -n GASLUXLAB "$work/efi-part.img" >/dev/null
mmd -i "$work/efi-part.img" ::/EFI
mmd -i "$work/efi-part.img" ::/EFI/BOOT
mcopy -i "$work/efi-part.img" "$work/BOOTX64.EFI" ::/EFI/BOOT/BOOTX64.EFI
dd if="$work/efi-part.img" of="$work/efi-disk.img" bs=512 seek=2048 conv=notrunc status=none

# OVMF exposes the owned ESP as virtio. Use a second strictly read-only
# virtio device for the hybrid images so GRUB and the guest can find them.
iso_drive=(-cdrom "$iso")
if [[ "$distro" != popos ]]; then
  iso_drive=(
    -drive "if=none,id=labiso,format=raw,readonly=on,file=$iso"
    -device virtio-blk-pci,drive=labiso,bootindex=2
  )
fi
efi_access=''
if [[ "$distro" == nobara ]]; then
  # The guest receives no writable block storage or installation target.
  efi_access=',readonly=on'
fi

echo "GASLUX_GUEST_DISTRO=$distro"
echo "GASLUX_GUEST_KERNEL=$kernel"
echo "GASLUX_GUEST_INITRD=$initrd"
<<<<<<< HEAD
echo 'GASLUX_GUEST_MEDIA=isolated-virtio-readonly-iso'
# QEMU/OVMF GRUB does not consistently enumerate the emulated CD-ROM on the
# hosted runner. Attach the independently SHA-256-verified hybrid ISO as a
# second, explicit read-only virtio-blk device instead (same as Pop!_OS lab).
# The first virtio image remains the temporary, guest-only ESP. No host devices.
[[ "$iso" != *,* ]] || die 'Unsafe ISO path delimiter for QEMU drive options'
iso_args=(-drive "if=none,id=officialiso,readonly=on,format=raw,file=$iso"
          -device virtio-blk-pci,drive=officialiso,bootindex=2)
=======
# No host block devices are attached. ISO uses an immutable guest media device.
>>>>>>> origin/dev
timeout --kill-after=5s 320s qemu-system-x86_64 \
  -machine q35,accel=tcg -cpu max -smp 2 -m 4096 \
  -display none -monitor none -no-reboot -net none \
  -drive if=pflash,format=raw,readonly=on,file="$code" \
  -drive if=pflash,format=raw,file="$work/nvram.fd" \
  -drive "if=none,id=labefi,format=raw,file=$work/efi-disk.img$efi_access" \
  -device virtio-blk-pci,drive=labefi,bootindex=1 \
<<<<<<< HEAD
  "${iso_args[@]}" \
=======
  "${iso_drive[@]}" \
>>>>>>> origin/dev
  -boot order=c,menu=off \
  -serial "file:$work/serial.log" &
guest="$!"
guest_verified=0

guest_login_seen() {
  local serial_log="$1"
  if [[ "$distro" == nobara ]]; then
    # Nobara's serial getty prints the kernel identity in its login banner.
    # Its kernel/systemd startup does not emit the generic markers below.
    grep -Eq '^Kernel [A-Za-z0-9._+-]+\.nobara\.fc44\.x86_64 on x86_64 \(ttyS0\)[[:space:]]*$' "$serial_log" &&
      grep -Eq '^localhost-live login:([[:space:]]|$)' "$serial_log"
  else
    grep -Eiq '(^|[^A-Za-z])login:|login: $' "$serial_log" &&
      grep -Eiq 'Linux version|Freeing unused kernel|systemd\[1\]' "$serial_log"
  fi
}

for _ in $(seq 1 62); do
  sleep 5
  if [[ -s "$work/serial.log" ]] && guest_login_seen "$work/serial.log"; then
    guest_verified=1
    break
  fi
  kill -0 "$guest" >/dev/null 2>&1 || break
done
kill "$guest" >/dev/null 2>&1 || true
set +e
wait "$guest"
rc="$?"
set -e
printf '%s\n' "$rc" > "$work/qemu.rc"
if [[ "$guest_verified" -eq 1 ]]; then
  echo "PASS: real $distro live kernel and userspace reached QEMU serial login."
  echo 'NOT TESTED: installed target, Windows boot, updates, uninstall or rollback.'
else
  tail -c 5000 "$work/serial.log" >&2 || true
  die "NO REAL GUEST LOGIN PROOF (QEMU status=$rc); do not report successful live boot"
fi
