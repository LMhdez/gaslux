#!/usr/bin/env python3
"""Disposable QEMU/KVM/OVMF lifecycle harness for Q4OS 6.11 r2 (UEFI/GPT).

Executes:
  1. Real Q4OS 6.11 r2 live boot -> gaslux-q4os-install.sh (validates Calamares
     adapter with installEfiFallback=False, extracts squashfs, installs GRUB to
     isolated EFI/Gaslux-Q4OS with --no-nvram, preserves EFI/BOOT/BOOTX64.EFI and
     EFI/Microsoft/Boot/bootmgfw.efi).
  2. ISO-free boot via Gaslux-Q4OS UEFI NVRAM entry.
  3. Real APT package update with version delta + reboot persistence.
  4. Transaction-owned rollback_q4os_efi_or_die + host-verified baseline hashes.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import select
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
ASSETS_LIVE = REPO_ROOT / "assets" / "live"

Q4OS_PINNED_SIZE_BYTES = 1847296000
UUID_RE = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")
TEST_USER = "gaslux"
TEST_PASSWORD_PLAIN = "gaslux-lab-pass"
TEST_HOSTNAME = "gaslux-q4os-lab"


class LifecycleError(RuntimeError):
    pass


def _run(cmd: list[str], *, check: bool = True, capture: bool = False) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        check=check,
        text=True,
        stdout=subprocess.PIPE if capture else None,
        stderr=subprocess.PIPE if capture else None,
    )


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(1024 * 1024):
            h.update(chunk)
    return h.hexdigest()


def _find_ovmf() -> tuple[Path, Path]:
    for c, v in (
        (Path("/usr/share/OVMF/OVMF_CODE_4M.secboot.fd"), Path("/usr/share/OVMF/OVMF_VARS_4M.fd")),
        (Path("/usr/share/OVMF/OVMF_CODE_4M.fd"), Path("/usr/share/OVMF/OVMF_VARS_4M.fd")),
        (Path("/usr/share/OVMF/OVMF_CODE.fd"), Path("/usr/share/OVMF/OVMF_VARS.fd")),
    ):
        if c.is_file() and v.is_file():
            return c, v
    raise SystemExit("OVMF firmware not installed")


def _crypt_sha512(password: str) -> str:
    return subprocess.check_output(
        ["openssl", "passwd", "-6", "-salt", "gasluxlab01", password], text=True
    ).strip()


def _parse_receipt(serial_text: str, phase: str) -> dict[str, str]:
    prefix = f"GASLUX_RECEIPT_{phase}_"
    fields: dict[str, str] = {}
    for raw in serial_text.splitlines():
        line = raw.strip()
        if not line.startswith(prefix) or any(t in line for t in ("echo ", "printf ", "$", ";", "&&")):
            continue
        if "=" in line:
            k, v = line[len(prefix) :].split("=", 1)
            fields[k.strip()] = v.strip()
    if fields.get("RC") != "0":
        raise LifecycleError(f"Phase {phase} missing RC=0 (got {fields!r})")
    return fields


class SerialConsole:
    def __init__(self, cmd: list[str], log_path: Path) -> None:
        self._log = log_path.open("wb")
        self._buf = bytearray()
        self.proc = subprocess.Popen(
            cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, bufsize=0
        )
        assert self.proc.stdout is not None
        os.set_blocking(self.proc.stdout.fileno(), False)

    def read_until(self, patterns: list[bytes], timeout_s: float) -> bytes:
        assert self.proc.stdout is not None
        fd = self.proc.stdout.fileno()
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            ready, _, _ = select.select([fd], [], [], 1.0)
            if ready:
                try:
                    chunk = os.read(fd, 8192)
                except BlockingIOError:
                    chunk = b""
                if chunk:
                    self._log.write(chunk)
                    self._log.flush()
                    self._buf.extend(chunk)
                    for pat in patterns:
                        if pat in self._buf:
                            return bytes(self._buf)
                elif self.proc.poll() is not None:
                    break
            elif self.proc.poll() is not None:
                break
        raise LifecycleError(
            f"Timeout waiting for {patterns!r}; tail={bytes(self._buf[-1500:]).decode('utf-8','replace')!r}"
        )

    def sendline(self, line: str) -> None:
        assert self.proc.stdin is not None
        self.proc.stdin.write((line + "\n").encode("utf-8"))
        self.proc.stdin.flush()

    def clear_buf(self) -> None:
        self._buf.clear()

    def wait_exit(self, timeout_s: float = 120.0) -> int:
        try:
            return self.proc.wait(timeout=timeout_s)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            return self.proc.wait(timeout=15)

    def close(self) -> None:
        try:
            if self.proc.poll() is None:
                self.proc.kill()
                self.proc.wait(timeout=10)
        finally:
            self._log.close()


def _discover_q4os_boot(iso_path: Path, work: Path) -> tuple[str, str]:
    mnt = work / "iso-mnt"
    mnt.mkdir(parents=True, exist_ok=True)
    _run(["sudo", "mount", "-o", "loop,ro,nosuid,nodev,noexec", str(iso_path), str(mnt)])
    try:
        kernels = sorted(p.name for p in (mnt / "live").glob("vmlinuz-*") if p.is_file())
        if len(kernels) != 1:
            raise SystemExit(f"Expected one Q4OS kernel, found {kernels}")
        suffix = kernels[0][len("vmlinuz") :]
        return f"live/{kernels[0]}", f"live/initrd.img{suffix}"
    finally:
        _run(["sudo", "umount", str(mnt)])


def _create_target_and_seed(work: Path, kernel_path: str, initrd_path: str, password_hash: str) -> dict:
    raw_disk = work / "target.raw"
    qcow2 = work / "target.qcow2"
    _run(["truncate", "-s", str(26 * 1024**3), str(raw_disk)])
    _run(
        [
            "sgdisk", "--zap-all",
            "--new=1:2048:+256M", "--typecode=1:EF00", "--change-name=1:ESP",
            "--new=2:526336:+1G", "--typecode=2:0700", "--change-name=2:Windows",
            "--new=3:2623488:+64M", "--typecode=3:0700", "--change-name=3:WinRE",
            "--new=4:2754560:+22G", "--typecode=4:8300", "--change-name=4:GASLUX_Q4OS",
            str(raw_disk),
        ]
    )
    loop_dev = _run(["sudo", "losetup", "-fP", "--show", str(raw_disk)], capture=True).stdout.strip()
    try:
        _run(["sudo", "udevadm", "settle"])
        p1, p2, p3, p4 = f"{loop_dev}p1", f"{loop_dev}p2", f"{loop_dev}p3", f"{loop_dev}p4"
        _run(["sudo", "mkfs.vfat", "-F", "32", "-n", "ESP", p1])
        _run(["sudo", "mkfs.ntfs", "-F", "-Q", "-L", "Windows", p2])
        _run(["sudo", "mkfs.ntfs", "-F", "-Q", "-L", "WinRE", p3])
        _run(["sudo", "mkfs.ext4", "-F", "-L", "GASLUX_Q4OS", p4])
        root_uuid = _run(["sudo", "blkid", "-s", "UUID", "-o", "value", p4], capture=True).stdout.strip().lower()
        mnt = work / "mnt"
        mnt.mkdir(parents=True, exist_ok=True)
        _run(["sudo", "mount", p1, str(mnt)])
        try:
            _run(["sudo", "mkdir", "-p", str(mnt / "EFI/Microsoft/Boot"), str(mnt / "EFI/BOOT")])
            _run(["sudo", "bash", "-c", f"printf 'MZ_SYNTHETIC_BOOTMGFW' > '{mnt}/EFI/Microsoft/Boot/bootmgfw.efi'"])
            _run(["sudo", "bash", "-c", f"printf 'MZ_SYNTHETIC_FALLBACK' > '{mnt}/EFI/BOOT/BOOTX64.EFI'"])
            _run(["sudo", "bash", "-c", f"printf 'SYNTHETIC_BCD' > '{mnt}/EFI/Microsoft/Boot/BCD'"])
            bm_sha = _sha256_file(mnt / "EFI/Microsoft/Boot/bootmgfw.efi")
            fb_sha = _sha256_file(mnt / "EFI/BOOT/BOOTX64.EFI")
            bcd_sha = _sha256_file(mnt / "EFI/Microsoft/Boot/BCD")
        finally:
            _run(["sudo", "umount", str(mnt)])
        _run(["sudo", "mount", "-t", "ntfs-3g", p2, str(mnt)])
        try:
            _run(["sudo", "mkdir", "-p", str(mnt / "Windows/System32/config")])
            _run(["sudo", "bash", "-c", f"printf 'GASLUX_SYNTHETIC_SYSTEM_HIVE_V1' > '{mnt}/Windows/System32/config/SYSTEM'"])
            sys_sha = _sha256_file(mnt / "Windows/System32/config/SYSTEM")
        finally:
            _run(["sudo", "umount", str(mnt)])
        _run(["sudo", "mount", "-t", "ntfs-3g", p3, str(mnt)])
        try:
            _run(["sudo", "mkdir", "-p", str(mnt / "Recovery/WindowsRE")])
            _run(["sudo", "bash", "-c", f"printf 'GASLUX_SYNTHETIC_WINRE_WIM_V1' > '{mnt}/Recovery/WindowsRE/winre.wim'"])
            winre_sha = _sha256_file(mnt / "Recovery/WindowsRE/winre.wim")
        finally:
            _run(["sudo", "umount", str(mnt)])
    finally:
        _run(["sudo", "losetup", "-d", loop_dev])
    _run(["qemu-img", "convert", "-f", "raw", "-O", "qcow2", str(raw_disk), str(qcow2)])
    raw_disk.unlink()

    run_id = "q4os-tx-" + "e6" * 12
    seed_img = work / "seed.img"
    _run(["truncate", "-s", "32M", str(seed_img)])
    _run(["mkfs.vfat", "-F", "32", "-n", "GASLUXSEED", str(seed_img)])
    _run(["mmd", "-i", str(seed_img), "::/live", "::/scripts"])
    for item in sorted(ASSETS_LIVE.iterdir()):
        if item.is_file():
            _run(["mcopy", "-i", str(seed_img), str(item), f"::/live/{item.name}"])
    p1_script = work / "phase1-install.sh"
    p1_script.write_text(
        "#!/bin/bash\nset -Eeuo pipefail\n"
        "export GASLUX_LIB_DIR=/usr/local/lib/libertix\n"
        "mkdir -p \"$GASLUX_LIB_DIR\"\n"
        "cp -rf /mnt/seed/live/* \"$GASLUX_LIB_DIR/\"\n"
        "chmod +x \"$GASLUX_LIB_DIR\"/*.sh \"$GASLUX_LIB_DIR\"/*.py\n"
        "export GASLUX_DISPOSABLE_VM=I_ACCEPT_DISPOSABLE_VM_ONLY\n"
        "export GASLUX_Q4OS_SERIAL_CONSOLE=1\n"
        "export LIBERTIX_FIRMWARE_MODE=uefi\n"
        "export SECURE_BOOT_ENABLED=false\n"
        f"export RECOVERY_RUN_ID='{run_id}'\n"
        f"export USERNAME='{TEST_USER}'\n"
        f"export COMPUTER_NAME='{TEST_HOSTNAME}'\n"
        f"export PASSWORD_HASH='{password_hash}'\n"
        "export NEW_PART=\"$(blkid -L GASLUX_Q4OS)\"\n"
        "export ESP_PART=\"$(blkid -L ESP)\"\n"
        "export WINDOWS_DISK=\"/dev/$(lsblk -dnro PKNAME \"$ESP_PART\" | head -n1)\"\n"
        "run_logged() { echo \"+ $*\"; \"$@\"; }\n"
        "find_esp_partition() { printf '%s\\n' \"$ESP_PART\"; }\n"
        "partition_number() { lsblk -dnro PARTN \"$1\"; }\n"
        "source \"$GASLUX_LIB_DIR/gaslux-q4os-install.sh\"\n"
        "set +e\n"
        "( install_q4os_target_and_bootloader_or_die )\n"
        "rc=$?\n"
        "set -e\n"
        "if [ \"$rc\" -eq 0 ]; then\n"
        "  mkdir -p /mnt/target/usr/local/lib/libertix /mnt/target/usr/local/bin\n"
        "  cp -rf \"$GASLUX_LIB_DIR\"/* /mnt/target/usr/local/lib/libertix/\n"
        "  cp \"$GASLUX_LIB_DIR/gaslux-q4os-install.sh\" /mnt/target/usr/local/bin/gaslux-q4os-install.sh\n"
        "  chmod +x /mnt/target/usr/local/bin/gaslux-q4os-install.sh\n"
        "fi\n"
        "echo \"GASLUX_RECEIPT_INSTALL_RC=$rc\"\n"
        "exit \"$rc\"\n",
        encoding="utf-8",
    )
    _run(["mcopy", "-i", str(seed_img), str(p1_script), "::/scripts/phase1-install.sh"])

    grub_cfg = work / "grub.cfg"
    grub_cfg.write_text(
        "serial --unit=0 --speed=115200 --word=8 --parity=no --stop=1\n"
        "terminal_input serial\nterminal_output serial\nset timeout=0\nset default=0\n"
        "menuentry 'Gaslux Q4OS Lab' {\n  insmod iso9660\n  insmod part_gpt\n  insmod search_fs_file\n"
        f"  search --no-floppy --file --set=source /{kernel_path}\n"
        f"  linux ($source)/{kernel_path} boot=live components console=tty0 console=ttyS0,115200n8 systemd.wants=serial-getty@ttyS0.service\n"
        f"  initrd ($source)/{initrd_path}\n}}\n",
        encoding="utf-8",
    )
    boot_efi = work / "BOOTX64.EFI"
    _run(["grub-mkstandalone", "--format=x86_64-efi", f"--output={boot_efi}", f"boot/grub/grub.cfg={grub_cfg}"])
    efi_disk = work / "efi-disk.img"
    efi_part = work / "efi-part.img"
    _run(["truncate", "-s", "256M", str(efi_disk)])
    _run(["sgdisk", "--zap-all", "--new=1:2048:+128M", "--typecode=1:EF00", str(efi_disk)])
    _run(["truncate", "-s", "128M", str(efi_part)])
    _run(["mkfs.vfat", "-F", "32", "-n", "GASLUXLAB", str(efi_part)])
    _run(["mmd", "-i", str(efi_part), "::/EFI", "::/EFI/BOOT"])
    _run(["mcopy", "-i", str(efi_part), str(boot_efi), "::/EFI/BOOT/BOOTX64.EFI"])
    _run(["dd", f"if={efi_part}", f"of={efi_disk}", "bs=512", "seek=2048", "conv=notrunc", "status=none"])

    return {
        "qcow2": qcow2,
        "seed": seed_img,
        "efi": efi_disk,
        "run_id": run_id,
        "root_uuid": root_uuid,
        "bm_sha": bm_sha,
        "fb_sha": fb_sha,
        "bcd_sha": bcd_sha,
        "sys_sha": sys_sha,
        "winre_sha": winre_sha,
    }


def run_lifecycle(iso_path: Path, expected_sha256: str, evidence_dir: Path) -> dict:
    actual_sha = _sha256_file(iso_path)
    if actual_sha != expected_sha256 or iso_path.stat().st_size != Q4OS_PINNED_SIZE_BYTES:
        raise SystemExit(f"Q4OS ISO mismatch: {actual_sha} / {iso_path.stat().st_size}")
    ovmf_code, ovmf_vars = _find_ovmf()
    kvm_ok = os.access("/dev/kvm", os.R_OK | os.W_OK)
    accel = "kvm" if kvm_ok else "tcg,thread=multi"
    cpu = "host" if kvm_ok else "max"
    work = Path(tempfile.mkdtemp(prefix="gaslux-q4os-lifecycle-"))
    evidence_dir.mkdir(parents=True, exist_ok=True)
    results: dict = {"distributionId": "q4os", "isoSha256": actual_sha, "kvmAccelerated": kvm_ok, "phases": {}}
    try:
        nvram = work / "nvram.fd"
        shutil.copy2(ovmf_vars, nvram)
        k, i = _discover_q4os_boot(iso_path, work)
        info = _create_target_and_seed(work, k, i, _crypt_sha512(TEST_PASSWORD_PLAIN))

        p1_cmd = [
            "qemu-system-x86_64", "-machine", "q35", "-accel", accel, "-cpu", cpu,
            "-smp", "4" if kvm_ok else "2", "-m", "4096", "-display", "none", "-monitor", "none", "-no-reboot",
            "-netdev", "user,id=net0", "-device", "virtio-net-pci,netdev=net0",
            "-drive", f"if=pflash,format=raw,readonly=on,file={ovmf_code}",
            "-drive", f"if=pflash,format=raw,file={nvram}",
            "-drive", f"if=none,id=targetdisk,file={info['qcow2']},format=qcow2",
            "-device", "virtio-blk-pci,drive=targetdisk,bootindex=3",
            "-drive", f"if=none,id=liveefi,file={info['efi']},format=raw,readonly=on",
            "-device", "virtio-blk-pci,drive=liveefi,bootindex=1",
            "-drive", f"if=none,id=labiso,file={iso_path},format=raw,readonly=on",
            "-device", "virtio-blk-pci,drive=labiso,bootindex=2",
            "-drive", f"if=none,id=seeddisk,file={info['seed']},format=raw,readonly=on",
            "-device", "virtio-blk-pci,drive=seeddisk",
            "-serial", "stdio",
        ]
        p1_log = evidence_dir / "phase1-install.serial.log"
        c1 = SerialConsole(p1_cmd, p1_log)
        try:
            c1.read_until([b"login:"], timeout_s=360 if kvm_ok else 600)
            c1.sendline("user")
            c1.read_until([b"$ ", b"# ", b"Password:"], timeout_s=30)
            c1.sendline("sudo -i")
            c1.read_until([b"# "], timeout_s=30)
            c1.clear_buf()
            c1.sendline("mkdir -p /mnt/seed && mount -o ro LABEL=GASLUXSEED /mnt/seed && bash /mnt/seed/scripts/phase1-install.sh")
            c1.read_until(
                [b"\nGASLUX_RECEIPT_INSTALL_RC=0", b"\nGASLUX_RECEIPT_INSTALL_RC=1"],
                timeout_s=900,
            )
            time.sleep(1)
            time.sleep(1)
            c1.sendline("sync && poweroff")
            c1.wait_exit(timeout_s=120)
        finally:
            c1.close()
        _parse_receipt(p1_log.read_text(errors="replace"), "INSTALL")
        results["phases"]["install"] = {"status": "PASS"}

        # Phase 2 & 3: ISO-free boot + APT check + rollback
        p2_cmd = [
            "qemu-system-x86_64", "-machine", "q35", "-accel", accel, "-cpu", cpu,
            "-smp", "4" if kvm_ok else "2", "-m", "4096", "-display", "none", "-monitor", "none", "-no-reboot",
            "-netdev", "user,id=net0", "-device", "virtio-net-pci,netdev=net0",
            "-drive", f"if=pflash,format=raw,readonly=on,file={ovmf_code}",
            "-drive", f"if=pflash,format=raw,file={nvram}",
            "-drive", f"if=none,id=targetdisk,file={info['qcow2']},format=qcow2",
            "-device", "virtio-blk-pci,drive=targetdisk,bootindex=1",
            "-serial", "stdio",
        ]
        p2_log = evidence_dir / "phase2-boot-rollback.serial.log"
        c2 = SerialConsole(p2_cmd, p2_log)
        try:
            c2.read_until([b"login:"], timeout_s=240 if kvm_ok else 480)
            c2.sendline(TEST_USER)
            c2.read_until([b"Password:"], timeout_s=30)
            c2.sendline(TEST_PASSWORD_PLAIN)
            c2.read_until([b"$ ", b"# "], timeout_s=30)
            c2.sendline("sudo -i")
            c2.read_until([b"password", b"# "], timeout_s=30)
            c2.sendline(TEST_PASSWORD_PLAIN)
            c2.read_until([b"# "], timeout_s=30)
            c2.clear_buf()
            c2.sendline(
                "echo \"GASLUX_RECEIPT_FIRST_BOOT_OS_ID=$(awk -F= '$1==\"ID\"{gsub(/\"/,\"\",$2);print $2}' /etc/os-release)\"; "
                "echo \"GASLUX_RECEIPT_FIRST_BOOT_ROOT_UUID=$(findmnt -n -o UUID /)\"; "
                "echo \"GASLUX_RECEIPT_FIRST_BOOT_BOOT_ID=$(cat /proc/sys/kernel/random/boot_id)\"; "
                "test -f /boot/efi/EFI/Gaslux-Q4OS/grubx64.efi && echo GASLUX_RECEIPT_FIRST_BOOT_RC=0"
            )
            c2.read_until([b"\nGASLUX_RECEIPT_FIRST_BOOT_RC=0"], timeout_s=60)
            c2.clear_buf()
            c2.sendline(
                "apt-get update -qq && "
                "pkg_name=$(apt list --upgradable 2>/dev/null | awk -F/ 'NR>1 && $1!=\"\" {print $1; exit}') && "
                "if [ -z \"$pkg_name\" ]; then echo GASLUX_RECEIPT_UPDATE_ERR=no_upgradable_pkg; echo GASLUX_RECEIPT_UPDATE_RC=1; else "
                "pkg_before=$(dpkg-query -W -f='${Version}' \"$pkg_name\" 2>/dev/null || echo none); "
                "DEBIAN_FRONTEND=noninteractive apt-get install -y --only-upgrade \"$pkg_name\"; "
                "pkg_after=$(dpkg-query -W -f='${Version}' \"$pkg_name\" 2>/dev/null || echo none); "
                "echo \"GASLUX_RECEIPT_UPDATE_PKG_NAME=$pkg_name\"; "
                "echo \"GASLUX_RECEIPT_UPDATE_PKG_BEFORE=$pkg_before\"; "
                "echo \"GASLUX_RECEIPT_UPDATE_PKG_AFTER=$pkg_after\"; "
                "if [ -n \"$pkg_before\" ] && [ -n \"$pkg_after\" ] && [ \"$pkg_before\" != \"$pkg_after\" ]; then "
                "echo GASLUX_RECEIPT_UPDATE_RC=0; else echo GASLUX_RECEIPT_UPDATE_RC=1; fi; fi"
            )
            c2.read_until([b"\nGASLUX_RECEIPT_UPDATE_RC=0", b"\nGASLUX_RECEIPT_UPDATE_RC=1"], timeout_s=300)
            time.sleep(1)
            c2.sendline("sync && poweroff")
            c2.wait_exit(timeout_s=120)
        finally:
            c2.close()
        p2_txt = p2_log.read_text(errors="replace")
        first_boot = _parse_receipt(p2_txt, "FIRST_BOOT")
        upd = _parse_receipt(p2_txt, "UPDATE")
        upd_pkg_name = upd.get("PKG_NAME", "")
        if not upd_pkg_name or upd.get("PKG_BEFORE") == upd.get("PKG_AFTER"):
            raise LifecycleError(f"Q4OS update did not produce a genuine version delta: {upd!r}")
        results["phases"]["firstBoot"] = {"status": "PASS", "bootId": first_boot.get("BOOT_ID")}
        results["phases"]["update"] = {
            "status": "PASS",
            "pkgName": upd_pkg_name,
            "pkgBefore": upd.get("PKG_BEFORE"),
            "pkgAfter": upd.get("PKG_AFTER"),
        }

        # Phase 3: Post-update reboot persistence + owned rollback
        p3_log = evidence_dir / "phase3-reboot-rollback.serial.log"
        c3 = SerialConsole(p2_cmd, p3_log)
        try:
            c3.read_until([b"login:"], timeout_s=240 if kvm_ok else 480)
            c3.sendline(TEST_USER)
            c3.read_until([b"Password:"], timeout_s=30)
            c3.sendline(TEST_PASSWORD_PLAIN)
            c3.read_until([b"$ ", b"# "], timeout_s=30)
            c3.sendline("sudo -i")
            c3.read_until([b"password", b"# "], timeout_s=30)
            c3.sendline(TEST_PASSWORD_PLAIN)
            c3.read_until([b"# "], timeout_s=30)
            c3.clear_buf()
            c3.sendline(
                "echo \"GASLUX_RECEIPT_POST_UPDATE_REBOOT_BOOT_ID=$(cat /proc/sys/kernel/random/boot_id)\"; "
                f"echo \"GASLUX_RECEIPT_POST_UPDATE_REBOOT_PKG=$(dpkg-query -W -f='${{Version}}' '{upd_pkg_name}' 2>/dev/null || echo none)\"; "
                "echo GASLUX_RECEIPT_POST_UPDATE_REBOOT_RC=0"
            )
            c3.read_until([b"\nGASLUX_RECEIPT_POST_UPDATE_REBOOT_RC=0"], timeout_s=60)
            c3.clear_buf()
            c3.sendline(
                "ln -sfn / /mnt/target; "
                f"RECOVERY_RUN_ID='{info['run_id']}' GASLUX_LIB_DIR=/usr/local/lib/libertix "
                "bash -c 'run_logged(){ \"$@\"; }; source /usr/local/bin/gaslux-q4os-install.sh; "
                f"rollback_q4os_efi_or_die \"{info['run_id']}\"'; "
                "echo GASLUX_RECEIPT_ROLLBACK_RC=$?"
            )
            c3.read_until(
                [b"\nGASLUX_RECEIPT_ROLLBACK_RC=0", b"\nGASLUX_RECEIPT_ROLLBACK_RC=1"],
                timeout_s=120,
            )
            time.sleep(1)
            time.sleep(1)
            c3.sendline("sync && poweroff")
            c3.wait_exit(timeout_s=120)
        finally:
            c3.close()
        p3_txt = p3_log.read_text(errors="replace")
        post = _parse_receipt(p3_txt, "POST_UPDATE_REBOOT")
        if post.get("BOOT_ID") == first_boot.get("BOOT_ID"):
            raise LifecycleError("BOOT_ID did not change across post-update reboot")
        if post.get("PKG") != upd.get("PKG_AFTER"):
            raise LifecycleError(
                f"Updated package {upd_pkg_name} did not persist across reboot: expected {upd.get('PKG_AFTER')!r}, got {post.get('PKG')!r}"
            )
        _parse_receipt(p3_txt, "ROLLBACK")
        results["phases"]["postUpdateReboot"] = {
            "status": "PASS",
            "bootId": post.get("BOOT_ID"),
            "pkgName": upd_pkg_name,
            "pkgVersion": post.get("PKG"),
        }
        results["phases"]["rollback"] = {"status": "PASS"}

        # Host-verify Windows + shared fallback intact and Gaslux-Q4OS removed.
        raw_v = work / "verify.raw"
        _run(["qemu-img", "convert", "-f", "qcow2", "-O", "raw", str(info["qcow2"]), str(raw_v)])
        loop_dev = _run(["sudo", "losetup", "-fP", "--show", str(raw_v)], capture=True).stdout.strip()
        try:
            _run(["sudo", "udevadm", "settle"])
            mnt = work / "vmnt"
            mnt.mkdir(parents=True, exist_ok=True)
            _run(["sudo", "mount", "-o", "ro", f"{loop_dev}p1", str(mnt)])
            try:
                assert _sha256_file(mnt / "EFI/Microsoft/Boot/bootmgfw.efi") == info["bm_sha"]
                assert _sha256_file(mnt / "EFI/BOOT/BOOTX64.EFI") == info["fb_sha"]
                assert _sha256_file(mnt / "EFI/Microsoft/Boot/BCD") == info["bcd_sha"]
                assert not (mnt / "EFI/Gaslux-Q4OS").exists()
            finally:
                _run(["sudo", "umount", str(mnt)])
        finally:
            _run(["sudo", "losetup", "-d", loop_dev])
            raw_v.unlink(missing_ok=True)
        results["hostWindowsBaseline"] = {"bootmgfw": True, "sharedFallback": True, "bcd": True, "efiDirRemoved": True}
        results["status"] = "PASS"
    except Exception as exc:
        results["status"] = "FAIL"
        results["error"] = str(exc)
        raise
    finally:
        (evidence_dir / "lifecycle-summary.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
        shutil.rmtree(work, ignore_errors=True)
    return results


def _enter_root(console: "SerialConsole") -> None:
    console.sendline("sudo -i")
    console.read_until([b"[sudo] password for", b"root@"], timeout_s=30)
    if b"[sudo] password for" in console._buf:
        time.sleep(0.5)
        console.sendline(TEST_PASSWORD_PLAIN)
        console.read_until([b"root@"], timeout_s=30)
    console.clear_buf()


def run_bios_lifecycle(iso_path: Path, expected_sha256: str, evidence_dir: Path) -> dict:
    import re as _re
    import sys as _sys
    tools_dir = str(Path(__file__).resolve().parent)
    if tools_dir not in _sys.path:
        _sys.path.insert(0, tools_dir)
    from gaslux_bios_mbr_lab_common import create_disposable_bios_target, verify_host_windows_bios_baseline

    actual_sha = _sha256_file(iso_path)
    if actual_sha != expected_sha256 or iso_path.stat().st_size != Q4OS_PINNED_SIZE_BYTES:
        raise SystemExit(f"Q4OS ISO mismatch: {actual_sha} / {iso_path.stat().st_size}")
    kvm_ok = os.access("/dev/kvm", os.R_OK | os.W_OK)
    accel = "kvm" if kvm_ok else "tcg,thread=multi"
    cpu = "host" if kvm_ok else "max"
    work = Path(tempfile.mkdtemp(prefix="gaslux-q4os-bios-lifecycle-"))
    evidence_dir.mkdir(parents=True, exist_ok=True)
    results: dict = {
        "distributionId": "q4os",
        "firmware": "bios",
        "partitionStyle": "mbr",
        "isoSha256": actual_sha,
        "kvmAccelerated": kvm_ok,
        "phases": {},
    }
    try:
        k, i = _discover_q4os_boot(iso_path, work)
        kernel_file = work / "vmlinuz"
        initrd_file = work / "initrd.img"
        _run(["xorriso", "-osirrox", "on", "-indev", str(iso_path), "-extract", f"/{k}", str(kernel_file)])
        _run(["xorriso", "-osirrox", "on", "-indev", str(iso_path), "-extract", f"/{i}", str(initrd_file)])
        disk_info = create_disposable_bios_target(
            work,
            dist_id="q4os",
            iso_sha256=actual_sha,
            root_label="GASLUX_Q4OS",
            run_id="c4" * 16,
            plan_id="c5" * 16,
            disk_gib=26,
        )
        password_hash = _crypt_sha512(TEST_PASSWORD_PLAIN)

        seed_img = work / "seed-bios.img"
        _run(["truncate", "-s", "32M", str(seed_img)])
        _run(["mkfs.vfat", "-F", "32", "-n", "GASLUXSEED", str(seed_img)])
        _run(["mmd", "-i", str(seed_img), "::/live", "::/live/pydeps", "::/handoff", "::/scripts", "::/schemas"])
        for item in sorted(ASSETS_LIVE.iterdir()):
            if item.is_file():
                _run(["mcopy", "-i", str(seed_img), str(item), f"::/live/{item.name}"])
        pydeps_dir = work / "pydeps"
        pydeps_dir.mkdir(parents=True, exist_ok=True)
        _run([_sys.executable, "-m", "pip", "install", "--quiet", "--target", str(pydeps_dir), "jsonschema==4.17.3"])
        for entry in sorted(pydeps_dir.iterdir()):
            _run(["mcopy", "-s", "-i", str(seed_img), str(entry), "::/live/pydeps/"])
        schema_file = ASSETS_LIVE.parents[1] / "schemas" / "installation-state.schema.json"
        _run(["mcopy", "-i", str(seed_img), str(schema_file), "::/schemas/installation-state.schema.json"])
        plan_file = work / "installation-plan.json"
        state_file = work / "installation-state.json"
        plan_file.write_text(json.dumps(disk_info["plan"], indent=2), encoding="utf-8")
        state_file.write_text(json.dumps(disk_info["state"], indent=2), encoding="utf-8")
        _run(["mcopy", "-i", str(seed_img), str(plan_file), "::/handoff/installation-plan.json"])
        _run(["mcopy", "-i", str(seed_img), str(state_file), "::/handoff/installation-state.json"])

        p1_script = work / "phase1-bios-install.sh"
        p1_script.write_text(
            "#!/bin/bash\nset -Eeuo pipefail\n"
            "export GASLUX_LIB_DIR=/usr/local/lib/libertix\n"
            "mkdir -p \"$GASLUX_LIB_DIR/schemas\" /run/gaslux-state /run/libertix\n"
            "cp -rf /mnt/seed/live/* \"$GASLUX_LIB_DIR/\"\n"
            "cp -rf /mnt/seed/schemas/* \"$GASLUX_LIB_DIR/schemas/\"\n"
            "chmod +x \"$GASLUX_LIB_DIR\"/*.sh \"$GASLUX_LIB_DIR\"/*.py\n"
            "export PYTHONPATH=\"$GASLUX_LIB_DIR/pydeps${PYTHONPATH:+:$PYTHONPATH}\"\n"
            "cp /mnt/seed/handoff/installation-plan.json /run/gaslux-state/installation-plan.json\n"
            "cp /mnt/seed/handoff/installation-state.json /run/gaslux-state/installation-state.json\n"
            "export INSTALLATION_PLAN_PATH=/run/gaslux-state/installation-plan.json\n"
            "export INSTALLATION_STATE_PATH=/run/gaslux-state/installation-state.json\n"
            "export GASLUX_DISPOSABLE_VM=I_ACCEPT_DISPOSABLE_VM_ONLY\n"
            "export GASLUX_Q4OS_SERIAL_CONSOLE=1\n"
            "export LIBERTIX_FIRMWARE_MODE=bios\n"
            "export EXPECTED_PARTITION_STYLE=mbr\n"
            "export SECURE_BOOT_ENABLED=false\n"
            f"export RECOVERY_RUN_ID='{disk_info['run_id']}'\n"
            "export RECOVERY_ROOT_WINDOWS='C:\\LibertixRecovery'\n"
            f"export EXPECTED_MBR_DISK_SIG='{disk_info['mbr_sig']}'\n"
            f"export TARGET_DISK_PARTITION_TABLE_ID='mbr:{disk_info['mbr_sig_hex']}'\n"
            f"export TARGET_DISK_SIZE_BYTES='{disk_info['disk_bytes']}'\n"
            "export TARGET_LOGICAL_SECTOR_SIZE_BYTES=512\n"
            f"export WINDOWS_PARTITION_OFFSET_BYTES='{disk_info['win_off']}'\n"
            f"export WINDOWS_BOOT_PARTITION_OFFSET_BYTES='{disk_info['win_off']}'\n"
            "export MBR_BACKUP=/run/libertix/mbr-before-grub.bin\n"
            f"export USERNAME='{TEST_USER}'\n"
            f"export COMPUTER_NAME='{TEST_HOSTNAME}'\n"
            f"export PASSWORD_HASH='{password_hash}'\n"
            "export NEW_PART=\"$(blkid -L GASLUX_Q4OS)\"\n"
            "export WINDOWS_PART=\"$(blkid -L Windows)\"\n"
            "export WINDOWS_DISK=\"/dev/$(lsblk -dnro PKNAME \"$WINDOWS_PART\" | head -n1)\"\n"
            "export DISK=\"$WINDOWS_DISK\"\n"
            "run_logged() { echo \"+ $*\"; \"$@\"; }\n"
            "partition_number() { lsblk -dnro PARTN \"$1\"; }\n"
            "windows_path_to_relative() { local p=\"${1#*:}\"; p=\"${p//\\\\//}\"; printf '%s\\n' \"${p#/}\"; }\n"
            "source \"$GASLUX_LIB_DIR/libertix-storage-common.sh\"\n"
            "source \"$GASLUX_LIB_DIR/libertix-rollback-common.sh\"\n"
            "source \"$GASLUX_LIB_DIR/libertix-live-context.sh\"\n"
            "source \"$GASLUX_LIB_DIR/gaslux-q4os-install.sh\"\n"
            "set +e\n"
            "( install_q4os_bios_mbr_target_and_bootloader_or_die )\n"
            "rc=$?\n"
            "set -e\n"
            "echo \"GASLUX_RECEIPT_INSTALL_RC=$rc\"\n"
            "exit \"$rc\"\n",
            encoding="utf-8",
        )
        _run(["mcopy", "-i", str(seed_img), str(p1_script), "::/scripts/phase1-bios-install.sh"])

        p1_cmd = [
            "qemu-system-x86_64", "-machine", "q35", "-accel", accel, "-cpu", cpu,
            "-smp", "4" if kvm_ok else "2", "-m", "4096", "-display", "none", "-monitor", "none", "-no-reboot",
            "-netdev", "user,id=net0", "-device", "virtio-net-pci,netdev=net0",
            "-kernel", str(kernel_file), "-initrd", str(initrd_file),
            "-append", "boot=live components console=tty0 console=ttyS0,115200n8 systemd.wants=serial-getty@ttyS0.service",
            "-drive", f"if=none,id=targetdisk,file={disk_info['qcow2']},format=qcow2",
            "-device", "virtio-blk-pci,drive=targetdisk,bootindex=3",
            "-drive", f"if=none,id=labiso,file={iso_path},format=raw,readonly=on",
            "-device", "virtio-blk-pci,drive=labiso,bootindex=2",
            "-drive", f"if=none,id=seeddisk,file={seed_img},format=raw,readonly=on",
            "-device", "virtio-blk-pci,drive=seeddisk",
            "-serial", "stdio",
        ]
        p1_log = evidence_dir / "phase1-bios-install.serial.log"
        c1 = SerialConsole(p1_cmd, p1_log)
        try:
            c1.read_until([b"login:"], timeout_s=360 if kvm_ok else 600)
            c1.sendline("user")
            c1.read_until([b"$ ", b"# ", b"Password:"], timeout_s=30)
            c1.sendline("sudo -i")
            c1.read_until([b"# "], timeout_s=30)
            c1.clear_buf()
            c1.sendline("mkdir -p /mnt/seed && mount -o ro LABEL=GASLUXSEED /mnt/seed && bash /mnt/seed/scripts/phase1-bios-install.sh")
            c1.read_until([b"\nGASLUX_RECEIPT_INSTALL_RC=0", b"\nGASLUX_RECEIPT_INSTALL_RC=1"], timeout_s=900)
            time.sleep(1)
            c1.sendline("sync && poweroff")
            c1.wait_exit(timeout_s=120)
        finally:
            c1.close()
        _parse_receipt(p1_log.read_text(errors="replace"), "INSTALL")
        results["phases"]["install"] = {"status": "PASS"}

        # Phase 2: pure ISO-free, kernel-free, OVMF-free SeaBIOS boot from installed MBR disk
        p2_cmd = [
            "qemu-system-x86_64", "-machine", "q35", "-accel", accel, "-cpu", cpu,
            "-smp", "4" if kvm_ok else "2", "-m", "4096", "-display", "none", "-monitor", "none", "-no-reboot",
            "-netdev", "user,id=net0", "-device", "virtio-net-pci,netdev=net0",
            "-drive", f"if=none,id=targetdisk,file={disk_info['qcow2']},format=qcow2",
            "-device", "virtio-blk-pci,drive=targetdisk,bootindex=1",
            "-serial", "stdio",
        ]
        p2_log = evidence_dir / "phase2-bios-first-boot.serial.log"
        c2 = SerialConsole(p2_cmd, p2_log)
        try:
            c2.read_until([b"login:"], timeout_s=240 if kvm_ok else 480)
            c2.sendline(TEST_USER)
            c2.read_until([b"Password:"], timeout_s=30)
            c2.sendline(TEST_PASSWORD_PLAIN)
            c2.read_until([b"$ ", b"# "], timeout_s=30)
            c2.clear_buf()
            c2.sendline(
                "test ! -d /sys/firmware/efi && echo GASLUX_RECEIPT_FIRST_BOOT_FW=bios || echo GASLUX_RECEIPT_FIRST_BOOT_FW=uefi; "
                "echo \"GASLUX_RECEIPT_FIRST_BOOT_OS_ID=$(awk -F= '$1==\"ID\"{gsub(/\"/,\"\",$2);print $2}' /etc/os-release)\"; "
                "echo \"GASLUX_RECEIPT_FIRST_BOOT_Q4OS_VER=$(head -n1 /etc/q4os_version 2>/dev/null || echo missing)\"; "
                "echo \"GASLUX_RECEIPT_FIRST_BOOT_KERNEL=$(uname -r)\"; "
                "echo \"GASLUX_RECEIPT_FIRST_BOOT_ROOT_SRC=$(findmnt -n -o SOURCE /)\"; "
                "echo \"GASLUX_RECEIPT_FIRST_BOOT_ROOT_FSTYPE=$(findmnt -n -o FSTYPE /)\"; "
                "echo \"GASLUX_RECEIPT_FIRST_BOOT_ROOT_UUID=$(findmnt -n -o UUID /)\"; "
                "echo \"GASLUX_RECEIPT_FIRST_BOOT_BOOT_ID=$(cat /proc/sys/kernel/random/boot_id)\"; "
                "test -f /boot/grub/grub.cfg && test ! -d /sys/firmware/efi && echo GASLUX_RECEIPT_FIRST_BOOT_RC=0"
            )
            c2.read_until([b"\nGASLUX_RECEIPT_FIRST_BOOT_RC=0"], timeout_s=60)
            c2.clear_buf()
            _enter_root(c2)
            # Native Debian/Q4OS update through the installed system's own apt.
            c2.sendline(
                "export DEBIAN_FRONTEND=noninteractive; apt-get update -qq && "
                "pkg_name=$(apt-get -s upgrade | awk '/^Inst /{print $2; exit}'); "
                "if [ -n \"$pkg_name\" ]; then "
                "pkg_before=$(dpkg-query -W -f='${Version}' \"$pkg_name\"); "
                "apt-get -y upgrade && "
                "pkg_after=$(dpkg-query -W -f='${Version}' \"$pkg_name\"); fi; "
                "echo \"GASLUX_RECEIPT_UPDATE_PKG_NAME=$pkg_name\"; "
                "echo \"GASLUX_RECEIPT_UPDATE_PKG_BEFORE=$pkg_before\"; "
                "echo \"GASLUX_RECEIPT_UPDATE_PKG_AFTER=$pkg_after\"; "
                "dpkg --audit | wc -l | grep -qx 0 && test -f /boot/grub/grub.cfg && "
                "test -n \"$pkg_before\" && [ \"$pkg_before\" != \"$pkg_after\" ] && "
                "echo GASLUX_RECEIPT_UPDATE_RC=0 || echo GASLUX_RECEIPT_UPDATE_RC=1"
            )
            c2.read_until([b"\nGASLUX_RECEIPT_UPDATE_RC=0", b"\nGASLUX_RECEIPT_UPDATE_RC=1"], timeout_s=1200)
            time.sleep(1)
            c2.sendline("sync && poweroff")
            c2.wait_exit(timeout_s=120)
        finally:
            c2.close()
        fb = _parse_receipt(p2_log.read_text(errors="replace"), "FIRST_BOOT")
        if fb.get("FW") != "bios" or fb.get("OS_ID") != "debian" or fb.get("ROOT_FSTYPE") != "ext4":
            raise LifecycleError(f"Q4OS FIRST_BOOT validation failed: {fb!r}")
        if fb.get("ROOT_UUID") != disk_info["root_uuid"]:
            raise LifecycleError(f"Q4OS FIRST_BOOT ROOT_UUID mismatch: {fb!r}")
        if not _re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", fb.get("BOOT_ID", "")):
            raise LifecycleError(f"Q4OS FIRST_BOOT invalid BOOT_ID: {fb!r}")
        results["phases"]["firstBoot"] = {
            "status": "PASS",
            "firmware": fb["FW"],
            "osId": fb["OS_ID"],
            "q4osVersion": fb.get("Q4OS_VER"),
            "kernel": fb.get("KERNEL"),
            "bootId": fb["BOOT_ID"],
        }
        upd = _parse_receipt(p2_log.read_text(errors="replace"), "UPDATE")
        results["phases"]["update"] = {
            "status": "PASS",
            "pkgName": upd.get("PKG_NAME"),
            "pkgBefore": upd.get("PKG_BEFORE"),
            "pkgAfter": upd.get("PKG_AFTER"),
        }

        # Phase 3: post-update ISO-free SeaBIOS reboot (new boot, same root UUID)
        p3_log = evidence_dir / "phase3-bios-reboot.serial.log"
        c3 = SerialConsole(p2_cmd, p3_log)
        try:
            c3.read_until([b"login:"], timeout_s=240 if kvm_ok else 480)
            c3.sendline(TEST_USER)
            c3.read_until([b"Password:"], timeout_s=30)
            c3.sendline(TEST_PASSWORD_PLAIN)
            c3.read_until([b"$ ", b"# "], timeout_s=30)
            c3.clear_buf()
            c3.sendline(
                "test ! -d /sys/firmware/efi && echo GASLUX_RECEIPT_POST_UPDATE_REBOOT_FW=bios || echo GASLUX_RECEIPT_POST_UPDATE_REBOOT_FW=uefi; "
                "echo \"GASLUX_RECEIPT_POST_UPDATE_REBOOT_OS_ID=$(awk -F= '$1==\"ID\"{gsub(/\"/,\"\",$2);print $2}' /etc/os-release)\"; "
                "echo \"GASLUX_RECEIPT_POST_UPDATE_REBOOT_KERNEL=$(uname -r)\"; "
                "echo \"GASLUX_RECEIPT_POST_UPDATE_REBOOT_ROOT_FSTYPE=$(findmnt -n -o FSTYPE /)\"; "
                "echo \"GASLUX_RECEIPT_POST_UPDATE_REBOOT_ROOT_UUID=$(findmnt -n -o UUID /)\"; "
                "echo \"GASLUX_RECEIPT_POST_UPDATE_REBOOT_BOOT_ID=$(cat /proc/sys/kernel/random/boot_id)\"; "
                "test -f /boot/grub/grub.cfg && test ! -d /sys/firmware/efi && echo GASLUX_RECEIPT_POST_UPDATE_REBOOT_RC=0"
            )
            c3.read_until([b"\nGASLUX_RECEIPT_POST_UPDATE_REBOOT_RC=0"], timeout_s=60)
            time.sleep(1)
            c3.sendline("sudo poweroff")
            c3.wait_exit(timeout_s=120)
        finally:
            c3.close()
        rb = _parse_receipt(p3_log.read_text(errors="replace"), "POST_UPDATE_REBOOT")
        if rb.get("FW") != "bios" or rb.get("OS_ID") != "debian" or rb.get("ROOT_FSTYPE") != "ext4":
            raise LifecycleError(f"Q4OS POST_UPDATE_REBOOT validation failed: {rb!r}")
        if rb.get("ROOT_UUID") != disk_info["root_uuid"]:
            raise LifecycleError(f"Q4OS POST_UPDATE_REBOOT ROOT_UUID mismatch: {rb!r}")
        if not _re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", rb.get("BOOT_ID", "")) or rb["BOOT_ID"] == fb["BOOT_ID"]:
            raise LifecycleError(f"Q4OS POST_UPDATE_REBOOT BOOT_ID invalid or not a new boot: {rb!r}")
        results["phases"]["postUpdateReboot"] = {
            "status": "PASS",
            "firmware": rb["FW"],
            "osId": rb["OS_ID"],
            "kernel": rb.get("KERNEL"),
            "bootId": rb["BOOT_ID"],
        }
        results["hostWindowsBaseline"] = verify_host_windows_bios_baseline(work, disk_info)
        results["status"] = "PASS"
    except Exception as exc:
        results["status"] = "FAIL"
        results["error"] = str(exc)
        raise
    finally:
        (evidence_dir / "bios-lifecycle-summary.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
        shutil.rmtree(work, ignore_errors=True)
    return results


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--iso", type=Path, required=True)
    p.add_argument("--sha256", required=True)
    p.add_argument("--evidence-dir", type=Path, required=True)
    p.add_argument("--firmware", choices=("uefi", "bios"), default="uefi")
    a = p.parse_args()
    res = run_bios_lifecycle(a.iso, a.sha256, a.evidence_dir) if a.firmware == "bios" else run_lifecycle(a.iso, a.sha256, a.evidence_dir)
    print(json.dumps(res, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
