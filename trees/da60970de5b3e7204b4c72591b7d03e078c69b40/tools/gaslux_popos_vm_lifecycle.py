#!/usr/bin/env python3
"""Disposable QEMU/KVM/OVMF lifecycle harness for Pop!_OS 24.04 generic build 22 (UEFI/GPT).

Executes:
  1. Real Pop!_OS 24.04 live boot -> gaslux-popos-install.sh (runs native distinst
     with --use ...:reuse:mount=/boot/efi and --no-efi-vars, configures isolated
     EFI/Gaslux-PopOS systemd-boot + loader entry, preserves bootmgfw.efi).
  2. ISO-free boot via Gaslux-PopOS UEFI NVRAM entry.
  3. Owned rollback_popos_efi_or_die + host-verified Windows baseline hashes.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
<<<<<<< HEAD
import re
=======
>>>>>>> origin/main
import select
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
ASSETS_LIVE = REPO_ROOT / "assets" / "live"

POPOS_PINNED_SIZE_BYTES = 3077963776
TEST_USER = "gaslux"
TEST_PASSWORD_PLAIN = "gaslux-lab-pass"
TEST_HOSTNAME = "gaslux-popos-lab"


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


<<<<<<< HEAD
def _find_secure_vars() -> Path:
    for candidate in (
        Path("/usr/share/OVMF/OVMF_VARS_4M.ms.fd"),
        Path("/usr/share/OVMF/OVMF_VARS.ms.fd"),
    ):
        if candidate.is_file():
            return candidate
    raise SystemExit("OVMF Microsoft Secure Boot variable template not installed")


=======
>>>>>>> origin/main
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


def _discover_popos_boot(iso_path: Path, work: Path) -> tuple[str, str, str]:
    mnt = work / "iso-mnt"
    mnt.mkdir(parents=True, exist_ok=True)
    _run(["sudo", "mount", "-o", "loop,ro,nosuid,nodev,noexec", str(iso_path), str(mnt)])
    try:
        roots = sorted(p.name for p in mnt.glob("casper_pop-os_24.04_*") if p.is_dir())
        if len(roots) != 1:
            raise SystemExit(f"Expected one Pop!_OS casper dir, found {roots}")
        casper = roots[0]
        return f"{casper}/vmlinuz.efi", f"{casper}/initrd.gz", casper
    finally:
        _run(["sudo", "umount", str(mnt)])


def _create_target_and_seed(work: Path, kernel_path: str, initrd_path: str, casper: str, password_hash: str) -> dict:
    raw_disk = work / "target.raw"
    qcow2 = work / "target.qcow2"
    _run(["truncate", "-s", str(28 * 1024**3), str(raw_disk)])
    _run(
        [
            "sgdisk", "--zap-all",
            "--new=1:2048:+512M", "--typecode=1:EF00", "--change-name=1:ESP",
            "--new=2:1050624:+1G", "--typecode=2:0700", "--change-name=2:Windows",
            "--new=3:3147776:+64M", "--typecode=3:0700", "--change-name=3:WinRE",
            "--new=4:3278848:+24G", "--typecode=4:8300", "--change-name=4:GASLUX_POPOS",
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
        _run(["sudo", "mkfs.ext4", "-F", "-L", "GASLUX_POPOS", p4])
        mnt = work / "mnt"
        mnt.mkdir(parents=True, exist_ok=True)
        _run(["sudo", "mount", p1, str(mnt)])
        try:
            _run(["sudo", "mkdir", "-p", str(mnt / "EFI/Microsoft/Boot")])
            _run(["sudo", "bash", "-c", f"printf 'MZ_SYNTHETIC_BOOTMGFW' > '{mnt}/EFI/Microsoft/Boot/bootmgfw.efi'"])
            _run(["sudo", "bash", "-c", f"printf 'SYNTHETIC_BCD' > '{mnt}/EFI/Microsoft/Boot/BCD'"])
            bm_sha = _sha256_file(mnt / "EFI/Microsoft/Boot/bootmgfw.efi")
            bcd_sha = _sha256_file(mnt / "EFI/Microsoft/Boot/BCD")
        finally:
            _run(["sudo", "umount", str(mnt)])
    finally:
        _run(["sudo", "losetup", "-d", loop_dev])
    _run(["qemu-img", "convert", "-f", "raw", "-O", "qcow2", str(raw_disk), str(qcow2)])
    raw_disk.unlink()

    run_id = "popos-tx-" + "f7" * 12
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
        "export LIBERTIX_FIRMWARE_MODE=uefi\n"
        "export SECURE_BOOT_ENABLED=false\n"
        f"export RECOVERY_RUN_ID='{run_id}'\n"
        f"export USERNAME='{TEST_USER}'\n"
        f"export COMPUTER_NAME='{TEST_HOSTNAME}'\n"
        f"export PASSWORD_HASH='{password_hash}'\n"
        "export NEW_PART=\"$(blkid -L GASLUX_POPOS)\"\n"
        "export ESP_PART=\"$(blkid -L ESP)\"\n"
        "export WINDOWS_DISK=\"/dev/$(lsblk -dnro PKNAME \"$ESP_PART\" | head -n1)\"\n"
        "run_logged() { echo \"+ $*\"; \"$@\"; }\n"
        "find_esp_partition() { printf '%s\\n' \"$ESP_PART\"; }\n"
        "partition_number() { lsblk -dnro PARTN \"$1\"; }\n"
        "distinst --version || true\n"
        "source \"$GASLUX_LIB_DIR/gaslux-popos-install.sh\"\n"
        "set +e\n"
        "( install_popos_target_and_bootloader_or_die )\n"
        "rc=$?\n"
        "set -e\n"
        "if [ \"$rc\" -eq 0 ]; then\n"
        "  mkdir -p /mnt/target/usr/local/lib/libertix /mnt/target/usr/local/bin\n"
        "  cp -rf \"$GASLUX_LIB_DIR\"/* /mnt/target/usr/local/lib/libertix/\n"
        "  cp \"$GASLUX_LIB_DIR/gaslux-popos-install.sh\" /mnt/target/usr/local/bin/gaslux-popos-install.sh\n"
        "  chmod +x /mnt/target/usr/local/bin/gaslux-popos-install.sh\n"
        "fi\n"
        "echo \"GASLUX_RECEIPT_INSTALL_RC=$rc\"\n"
        "exit \"$rc\"\n",
        encoding="utf-8",
    )
    _run(["mcopy", "-i", str(seed_img), str(p1_script), "::/scripts/phase1-install.sh"])

    grub_cfg = work / "grub.cfg"
    grub_cfg.write_text(
        "serial --unit=0 --speed=115200 --word=8 --parity=no --stop=1\n"
        "terminal_input serial\nterminal_output serial\n"
        "set timeout_style=hidden\nset timeout=0\nset default=0\n"
        "insmod iso9660\ninsmod part_gpt\ninsmod part_msdos\ninsmod fat\ninsmod search_fs_file\n"
        f"echo GASLUX_SEARCHING=/{kernel_path}\n"
        f"search --no-floppy --file --set=source /{kernel_path}\n"
        f"echo GASLUX_SOURCE=$source\n"
        f"linux ($source)/{kernel_path} boot=casper live-media-path=/{casper} "
        "break=bottom console=tty0 console=ttyS0,115200n8 systemd.wants=serial-getty@ttyS0.service\n"
        f"initrd ($source)/{initrd_path}\n"
        "boot\n",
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
    return {"qcow2": qcow2, "seed": seed_img, "efi": efi_disk, "run_id": run_id, "bm_sha": bm_sha, "bcd_sha": bcd_sha}


def run_lifecycle(iso_path: Path, expected_sha256: str, evidence_dir: Path) -> dict:
    actual_sha = _sha256_file(iso_path)
    if actual_sha != expected_sha256 or iso_path.stat().st_size != POPOS_PINNED_SIZE_BYTES:
        raise SystemExit(f"Pop!_OS ISO mismatch: {actual_sha} / {iso_path.stat().st_size}")
    ovmf_code, ovmf_vars = _find_ovmf()
<<<<<<< HEAD
    secure_vars = _find_secure_vars()
=======
>>>>>>> origin/main
    kvm_ok = os.access("/dev/kvm", os.R_OK | os.W_OK)
    accel = "kvm" if kvm_ok else "tcg,thread=multi"
    cpu = "host" if kvm_ok else "max"
    work = Path(tempfile.mkdtemp(prefix="gaslux-popos-lifecycle-"))
    evidence_dir.mkdir(parents=True, exist_ok=True)
    results: dict = {"distributionId": "popos", "isoSha256": actual_sha, "kvmAccelerated": kvm_ok, "phases": {}}
    try:
        nvram = work / "nvram.fd"
        shutil.copy2(ovmf_vars, nvram)
<<<<<<< HEAD
        nvram_secure = work / "nvram-secure.fd"
        shutil.copy2(secure_vars, nvram_secure)
        k, i, casper = _discover_popos_boot(iso_path, work)
        info = _create_target_and_seed(work, k, i, casper, _crypt_sha512(TEST_PASSWORD_PLAIN))

        # Secure Boot is incompatible with Pop!_OS. Prove the firmware rejects the
        # incompatible live boot before any target write, with the disk read-only.
        disk_sha_before = _sha256_file(info["qcow2"])
        p0_cmd = [
            "qemu-system-x86_64", "-machine", "q35,smm=on", "-accel", accel, "-cpu", cpu,
            "-smp", "2", "-m", "4096", "-display", "none", "-monitor", "none", "-no-reboot",
            "-global", "driver=cfi.pflash01,property=secure,value=on",
            "-drive", f"if=pflash,format=raw,readonly=on,file={ovmf_code}",
            "-drive", f"if=pflash,format=raw,file={nvram_secure}",
            "-drive", f"if=none,id=targetdisk,file={info['qcow2']},format=qcow2,readonly=on",
            "-device", "virtio-blk-pci,drive=targetdisk,bootindex=3",
            "-drive", f"if=none,id=liveefi,file={info['efi']},format=raw,readonly=on",
            "-device", "virtio-blk-pci,drive=liveefi,bootindex=1",
            "-drive", f"if=none,id=labiso,file={iso_path},format=raw,readonly=on",
            "-device", "virtio-blk-pci,drive=labiso,bootindex=2",
            "-drive", f"if=none,id=seeddisk,file={info['seed']},format=raw,readonly=on",
            "-device", "virtio-blk-pci,drive=seeddisk",
            "-serial", "file:" + str(evidence_dir / "phase0-secureboot-rejection.serial.log"),
        ]
        _run(["timeout", "--kill-after=5s", "60s", *p0_cmd], check=False)
        p0_text = (evidence_dir / "phase0-secureboot-rejection.serial.log").read_text(errors="replace")
        if "login:" in p0_text or "GASLUX_RECEIPT_INSTALL_RC=" in p0_text:
            raise LifecycleError("Pop!_OS live environment unexpectedly booted under Secure Boot")
        if not re.search(
            r"Verification failed|Security Violation|Security Policy Violation|Access Denied|invalid signature|image failed|failed.*security",
            p0_text,
            re.IGNORECASE,
        ):
            raise LifecycleError("No explicit firmware Secure Boot rejection evidence for Pop!_OS boot")
        if _sha256_file(info["qcow2"]) != disk_sha_before:
            raise LifecycleError("Pop!_OS target changed during Secure Boot rejection phase")
        results["phases"]["secureBootRejection"] = {
            "status": "PASS",
            "targetUnchanged": True,
            "secureBoot": 1,
        }

=======
        k, i, casper = _discover_popos_boot(iso_path, work)
        info = _create_target_and_seed(work, k, i, casper, _crypt_sha512(TEST_PASSWORD_PLAIN))

>>>>>>> origin/main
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
            c1.read_until([b"(initramfs)"], timeout_s=240 if kvm_ok else 480)
            c1.sendline(
                "mkdir -p /root/etc/systemd/system/serial-getty@ttyS0.service.d && "
                "printf '[Service]\\nExecStart=\\nExecStart=-/sbin/agetty --autologin root --keep-baud 115200,57600,38400,9600 %%I $TERM\\n' "
                "> /root/etc/systemd/system/serial-getty@ttyS0.service.d/override.conf && exit"
            )
            c1.read_until([b"root@popos:", b"root@popos "], timeout_s=240 if kvm_ok else 480)
            c1.clear_buf()
            c1.sendline(
                "mkdir -p /mnt/seed && mount -o ro LABEL=GASLUXSEED /mnt/seed "
                "&& bash /mnt/seed/scripts/phase1-install.sh"
            )
            c1.read_until(
                [b"\nGASLUX_RECEIPT_INSTALL_RC=0", b"\nGASLUX_RECEIPT_INSTALL_RC=1"],
                timeout_s=1200,
            )
            time.sleep(2)
            time.sleep(1)
            c1.sendline("sync && poweroff")
            c1.wait_exit(timeout_s=120)
        finally:
            c1.close()
        _parse_receipt(p1_log.read_text(errors="replace"), "INSTALL")
        results["phases"]["install"] = {"status": "PASS"}

        p2_cmd = [
            "qemu-system-x86_64", "-machine", "q35", "-accel", accel, "-cpu", cpu,
            "-smp", "4" if kvm_ok else "2", "-m", "4096", "-display", "none", "-monitor", "none", "-no-reboot",
<<<<<<< HEAD
=======
            "-netdev", "user,id=net0", "-device", "virtio-net-pci,netdev=net0",
>>>>>>> origin/main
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
                "echo \"GASLUX_RECEIPT_FIRST_BOOT_BOOT_ID=$(cat /proc/sys/kernel/random/boot_id)\"; "
                "test -f /boot/efi/EFI/Gaslux-PopOS/systemd-bootx64.efi && echo GASLUX_RECEIPT_FIRST_BOOT_RC=0"
            )
            c2.read_until([b"\nGASLUX_RECEIPT_FIRST_BOOT_RC=0"], timeout_s=60)
            c2.clear_buf()
            c2.sendline(
<<<<<<< HEAD
                "pkg_before=$(dpkg-query -W -f='${Version}' tzdata 2>/dev/null || echo none); "
                "apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y --only-upgrade tzdata; "
                "pkg_after=$(dpkg-query -W -f='${Version}' tzdata 2>/dev/null || echo none); "
                "echo \"GASLUX_RECEIPT_UPDATE_PKG_BEFORE=$pkg_before\"; "
                "echo \"GASLUX_RECEIPT_UPDATE_PKG_AFTER=$pkg_after\"; "
                "echo GASLUX_RECEIPT_UPDATE_RC=0"
            )
            c2.read_until([b"\nGASLUX_RECEIPT_UPDATE_RC=0"], timeout_s=300)
=======
                "while fuser /var/lib/apt/lists/lock /var/lib/dpkg/lock-frontend >/dev/null 2>&1; do sleep 2; done; "
                "apt-get -o DPkg::Lock::Timeout=180 update -qq && "
                "pkg_name=$(apt list --upgradable 2>/dev/null | awk -F/ 'NR>1 && $1!=\"\" {print $1; exit}') && "
                "if [ -z \"$pkg_name\" ]; then echo GASLUX_RECEIPT_UPDATE_ERR=no_upgradable_pkg; echo GASLUX_RECEIPT_UPDATE_RC=1; else "
                "pkg_before=$(dpkg-query -W -f='${Version}' \"$pkg_name\" 2>/dev/null || echo none); "
                "DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=180 install -y --only-upgrade \"$pkg_name\"; "
                "pkg_after=$(dpkg-query -W -f='${Version}' \"$pkg_name\" 2>/dev/null || echo none); "
                "echo \"GASLUX_RECEIPT_UPDATE_PKG_NAME=$pkg_name\"; "
                "echo \"GASLUX_RECEIPT_UPDATE_PKG_BEFORE=$pkg_before\"; "
                "echo \"GASLUX_RECEIPT_UPDATE_PKG_AFTER=$pkg_after\"; "
                "if [ -n \"$pkg_before\" ] && [ -n \"$pkg_after\" ] && [ \"$pkg_before\" != \"$pkg_after\" ]; then "
                "echo GASLUX_RECEIPT_UPDATE_RC=0; else echo GASLUX_RECEIPT_UPDATE_RC=1; fi; fi"
            )
            c2.read_until([b"\nGASLUX_RECEIPT_UPDATE_RC=0", b"\nGASLUX_RECEIPT_UPDATE_RC=1"], timeout_s=300)
>>>>>>> origin/main
            time.sleep(1)
            c2.sendline("sync && poweroff")
            c2.wait_exit(timeout_s=120)
        finally:
            c2.close()
        p2_txt = p2_log.read_text(errors="replace")
        first_boot = _parse_receipt(p2_txt, "FIRST_BOOT")
        upd = _parse_receipt(p2_txt, "UPDATE")
<<<<<<< HEAD
        results["phases"]["firstBoot"] = {"status": "PASS", "bootId": first_boot.get("BOOT_ID")}
        results["phases"]["update"] = {
            "status": "PASS",
=======
        upd_pkg_name = upd.get("PKG_NAME", "")
        if not upd_pkg_name or upd.get("PKG_BEFORE") == upd.get("PKG_AFTER"):
            raise LifecycleError(f"Pop!_OS update did not produce a genuine version delta: {upd!r}")
        results["phases"]["firstBoot"] = {"status": "PASS", "bootId": first_boot.get("BOOT_ID")}
        results["phases"]["update"] = {
            "status": "PASS",
            "pkgName": upd_pkg_name,
>>>>>>> origin/main
            "pkgBefore": upd.get("PKG_BEFORE"),
            "pkgAfter": upd.get("PKG_AFTER"),
        }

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
<<<<<<< HEAD
                "echo \"GASLUX_RECEIPT_POST_UPDATE_REBOOT_PKG=$(dpkg-query -W -f='${Version}' tzdata 2>/dev/null || echo none)\"; "
=======
                f"echo \"GASLUX_RECEIPT_POST_UPDATE_REBOOT_PKG=$(dpkg-query -W -f='${{Version}}' '{upd_pkg_name}' 2>/dev/null || echo none)\"; "
>>>>>>> origin/main
                "echo GASLUX_RECEIPT_POST_UPDATE_REBOOT_RC=0"
            )
            c3.read_until([b"\nGASLUX_RECEIPT_POST_UPDATE_REBOOT_RC=0"], timeout_s=60)
            c3.clear_buf()
            c3.sendline(
                "ln -sfn / /mnt/target; "
                f"RECOVERY_RUN_ID='{info['run_id']}' GASLUX_LIB_DIR=/usr/local/lib/libertix "
                "bash -c 'run_logged(){ \"$@\"; }; source /usr/local/bin/gaslux-popos-install.sh; "
                f"rollback_popos_efi_or_die \"{info['run_id']}\"'; "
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
<<<<<<< HEAD
        _parse_receipt(p3_txt, "ROLLBACK")
        results["phases"]["postUpdateReboot"] = {"status": "PASS", "bootId": post.get("BOOT_ID")}
=======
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
>>>>>>> origin/main
        results["phases"]["rollback"] = {"status": "PASS"}
        results["status"] = "PASS"
    except Exception as exc:
        results["status"] = "FAIL"
        results["error"] = str(exc)
        raise
    finally:
        (evidence_dir / "lifecycle-summary.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
        shutil.rmtree(work, ignore_errors=True)
    return results


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--iso", type=Path, required=True)
    p.add_argument("--sha256", required=True)
    p.add_argument("--evidence-dir", type=Path, required=True)
    a = p.parse_args()
    print(json.dumps(run_lifecycle(a.iso, a.sha256, a.evidence_dir), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
