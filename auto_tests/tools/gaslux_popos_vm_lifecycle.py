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
import re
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


def _find_secure_vars() -> Path:
    for candidate in (
        Path("/usr/share/OVMF/OVMF_VARS_4M.ms.fd"),
        Path("/usr/share/OVMF/OVMF_VARS.ms.fd"),
    ):
        if candidate.is_file():
            return candidate
    raise SystemExit("OVMF Microsoft Secure Boot variable template not installed")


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
                        if pat not in self._buf:
                            continue
                        if b"GASLUX_RECEIPT_" in pat and (pat.endswith(b"=0") or pat.endswith(b"=1")):
                            idx = self._buf.find(pat)
                            after = idx + len(pat)
                            if after >= len(self._buf) or self._buf[after] not in (0x0D, 0x0A):
                                continue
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
            rc = self.proc.wait(timeout=timeout_s)
        except subprocess.TimeoutExpired as exc:
            self.proc.kill()
            self.proc.wait(timeout=15)
            raise LifecycleError(f"Guest shutdown timed out after {timeout_s}s; process killed") from exc
        if rc != 0:
            raise LifecycleError(f"Guest shutdown exited with nonzero status rc={rc}")
        return rc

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
    secure_vars = _find_secure_vars()
    kvm_ok = os.access("/dev/kvm", os.R_OK | os.W_OK)
    accel = "kvm" if kvm_ok else "tcg,thread=multi"
    cpu = "host" if kvm_ok else "max"
    work = Path(tempfile.mkdtemp(prefix="gaslux-popos-lifecycle-"))
    evidence_dir.mkdir(parents=True, exist_ok=True)
    results: dict = {"distributionId": "popos", "isoSha256": actual_sha, "kvmAccelerated": kvm_ok, "phases": {}}
    try:
        nvram = work / "nvram.fd"
        shutil.copy2(ovmf_vars, nvram)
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
                "echo \"GASLUX_RECEIPT_FIRST_BOOT_BOOT_ID=$(cat /proc/sys/kernel/random/boot_id)\"; "
                "test -f /boot/efi/EFI/Gaslux-PopOS/systemd-bootx64.efi && echo GASLUX_RECEIPT_FIRST_BOOT_RC=0"
            )
            c2.read_until([b"\nGASLUX_RECEIPT_FIRST_BOOT_RC=0"], timeout_s=60)
            c2.clear_buf()
            c2.sendline(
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
            raise LifecycleError(f"Pop!_OS update did not produce a genuine version delta: {upd!r}")
        results["phases"]["firstBoot"] = {"status": "PASS", "bootId": first_boot.get("BOOT_ID")}
        results["phases"]["update"] = {
            "status": "PASS",
            "pkgName": upd_pkg_name,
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
                f"echo \"GASLUX_RECEIPT_POST_UPDATE_REBOOT_PKG=$(dpkg-query -W -f='${{Version}}' '{upd_pkg_name}' 2>/dev/null || echo none)\"; "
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
        results["status"] = "PASS"
    except Exception as exc:
        results["status"] = "FAIL"
        results["error"] = str(exc)
        raise
    finally:
        (evidence_dir / "lifecycle-summary.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
        shutil.rmtree(work, ignore_errors=True)
    return results


_UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _require_post_install_root_uuid(install_receipt: dict[str, str]) -> str:
    root_uuid = (install_receipt.get("ROOT_UUID") or "").strip().lower()
    if not _UUID_RE.fullmatch(root_uuid):
        raise LifecycleError(
            f"Pop!_OS INSTALL missing or malformed post-distinst ROOT_UUID receipt: {root_uuid!r}"
        )
    return root_uuid


def _validate_bios_boot_receipt(serial_text: str, *, phase: str, expected_root_uuid: str, previous_boot_id: str | None = None) -> dict[str, str]:
    fields = _parse_receipt(serial_text, phase)
    if fields.get("FW") != "bios":
        raise LifecycleError(f"Pop!_OS {phase} expected FW=bios, got {fields.get('FW')!r}")
    if fields.get("OS_ID") != "pop":
        raise LifecycleError(f"Pop!_OS {phase} expected OS_ID=pop, got {fields.get('OS_ID')!r}")
    if fields.get("ROOT_FSTYPE") != "ext4":
        raise LifecycleError(f"Pop!_OS {phase} expected ROOT_FSTYPE=ext4, got {fields.get('ROOT_FSTYPE')!r}")
    root_src = fields.get("ROOT_SRC", "")
    if not root_src.startswith("/dev/") or any(bad in root_src for bad in ("loop", "live", "overlay", "casper")):
        raise LifecycleError(f"Pop!_OS {phase} non-installed root: {root_src!r}")
    if fields.get("ROOT_UUID") != expected_root_uuid:
        raise LifecycleError(f"Pop!_OS {phase} ROOT_UUID {fields.get('ROOT_UUID')!r} != {expected_root_uuid!r}")
    boot_id = fields.get("BOOT_ID", "")
    if not _UUID_RE.fullmatch(boot_id):
        raise LifecycleError(f"Pop!_OS {phase} invalid BOOT_ID: {boot_id!r}")
    if previous_boot_id and boot_id == previous_boot_id:
        raise LifecycleError(f"Pop!_OS {phase} BOOT_ID did not change across reboot")
    return fields


def run_bios_lifecycle(iso_path: Path, expected_sha256: str, evidence_dir: Path) -> dict:
    import sys as _sys
    tools_dir = str(Path(__file__).resolve().parent)
    if tools_dir not in _sys.path:
        _sys.path.insert(0, tools_dir)
    from gaslux_bios_mbr_lab_common import (
        build_apt_update_check_script,
        build_bios_rollback_script,
        build_bios_uninstall_script,
        capture_mbr_and_gap_digests,
        create_disposable_bios_target,
        enter_root_and_verify_uid0,
        require_positive_rollback_restored,
        validate_rollback_and_uninstall_evidence,
        verify_host_windows_bios_baseline,
        verify_mbr_and_gap_restored,
        verify_post_uninstall_mbr_bytes,
    )

    actual_sha = _sha256_file(iso_path)
    if actual_sha != expected_sha256 or iso_path.stat().st_size != POPOS_PINNED_SIZE_BYTES:
        raise SystemExit(f"Pop!_OS ISO mismatch: {actual_sha} / {iso_path.stat().st_size}")
    kvm_ok = os.access("/dev/kvm", os.R_OK | os.W_OK)
    accel = "kvm" if kvm_ok else "tcg,thread=multi"
    cpu = "host" if kvm_ok else "max"
    work = Path(tempfile.mkdtemp(prefix="gaslux-popos-bios-lifecycle-"))
    evidence_dir.mkdir(parents=True, exist_ok=True)
    results: dict = {
        "distributionId": "popos",
        "firmware": "bios",
        "partitionStyle": "mbr",
        "isoSha256": actual_sha,
        "kvmAccelerated": kvm_ok,
        "phases": {},
    }
    try:
        k, i, casper = _discover_popos_boot(iso_path, work)
        kernel_file = work / "vmlinuz.efi"
        initrd_file = work / "initrd.gz"
        _run(["xorriso", "-osirrox", "on", "-indev", str(iso_path), "-extract", f"/{k}", str(kernel_file)])
        _run(["xorriso", "-osirrox", "on", "-indev", str(iso_path), "-extract", f"/{i}", str(initrd_file)])
        disk_info = create_disposable_bios_target(
            work,
            dist_id="popos",
            iso_sha256=actual_sha,
            root_label="GASLUX_POPOS",
            run_id="a4" * 16,
            plan_id="a5" * 16,
            disk_gib=28,
        )
        pre_raw = work / "pre-install-mbr.raw"
        _run(["qemu-img", "convert", "-f", "qcow2", "-O", "raw", str(disk_info["qcow2"]), str(pre_raw)])
        try:
            mbr_gap_before = capture_mbr_and_gap_digests(pre_raw)
        finally:
            pre_raw.unlink(missing_ok=True)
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
            "export NEW_PART=\"$(blkid -L GASLUX_POPOS)\"\n"
            "export WINDOWS_PART=\"$(blkid -L Windows)\"\n"
            "export WINDOWS_DISK=\"/dev/$(lsblk -dnro PKNAME \"$WINDOWS_PART\" | head -n1)\"\n"
            "export DISK=\"$WINDOWS_DISK\"\n"
            "run_logged() { echo \"+ $*\"; \"$@\"; }\n"
            "partition_number() { lsblk -dnro PARTN \"$1\"; }\n"
            "windows_path_to_relative() { local p=\"${1#*:}\"; p=\"${p//\\\\//}\"; printf '%s\\n' \"${p#/}\"; }\n"
            "start_installation_state_step() {\n"
            "  python3 - \"$INSTALLATION_STATE_PATH\" \"$1\" <<'PY'\n"
            "import json, sys\n"
            "p, step = sys.argv[1:]\n"
            "d = json.load(open(p, encoding='utf-8'))\n"
            "d['activeStep'] = step\n"
            "d['revision'] = int(d.get('revision', 0)) + 1\n"
            "open(p, 'w', encoding='utf-8').write(json.dumps(d))\n"
            "PY\n"
            "}\n"
            "distinst --version || true\n"
            "echo \"POPOS_BIOS_GRUB_PC=$(dpkg-query -W -f='${Status}' grub-pc 2>/dev/null || echo missing)\"\n"
            "source \"$GASLUX_LIB_DIR/libertix-storage-common.sh\"\n"
            "source \"$GASLUX_LIB_DIR/libertix-rollback-common.sh\"\n"
            "source \"$GASLUX_LIB_DIR/libertix-live-context.sh\"\n"
            "source \"$GASLUX_LIB_DIR/gaslux-popos-install.sh\"\n"
            "set +e\n"
            "( install_popos_bios_mbr_target_and_bootloader_or_die )\n"
            "rc=$?\n"
            "set -e\n"
            "if [ \"$rc\" -eq 0 ]; then\n"
            "  mkdir -p /mnt/target\n"
            "  mountpoint -q /mnt/target || mount \"$NEW_PART\" /mnt/target\n"
            "  mountpoint -q /mnt/target/dev || mount --bind /dev /mnt/target/dev\n"
            "  mountpoint -q /mnt/target/dev/pts || mount --bind /dev/pts /mnt/target/dev/pts\n"
            "  mountpoint -q /mnt/target/proc || mount --bind /proc /mnt/target/proc\n"
            "  mountpoint -q /mnt/target/sys || mount --bind /sys /mnt/target/sys\n"
            "  mountpoint -q /mnt/target/run || mount --bind /run /mnt/target/run\n"
            "  sed -i 's/^GRUB_CMDLINE_LINUX_DEFAULT=.*/GRUB_CMDLINE_LINUX_DEFAULT=\"console=tty0 console=ttyS0,115200n8 systemd.wants=serial-getty@ttyS0.service\"/' /mnt/target/etc/default/grub\n"
            "  grep -q '^GRUB_TERMINAL=' /mnt/target/etc/default/grub || echo 'GRUB_TERMINAL=\"console serial\"' >> /mnt/target/etc/default/grub\n"
            "  grep -q '^GRUB_SERIAL_COMMAND=' /mnt/target/etc/default/grub || echo 'GRUB_SERIAL_COMMAND=\"serial --speed=115200 --unit=0 --word=8 --parity=no --stop=1\"' >> /mnt/target/etc/default/grub\n"
            "  chroot /mnt/target update-grub\n"
            "  chroot /mnt/target systemctl enable serial-getty@ttyS0.service || true\n"
            "  e2label \"$NEW_PART\" GASLUX_POPOS\n"
            "  sync\n"
            "  echo \"GASLUX_RECEIPT_INSTALL_ROOT_UUID=$(blkid -p -s UUID -o value \"$NEW_PART\" | tr '[:upper:]' '[:lower:]')\"\n"
            "fi\n"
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
            "-append", f"boot=casper live-media-path=/{casper} break=bottom console=tty0 console=ttyS0,115200n8 systemd.wants=serial-getty@ttyS0.service",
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
            c1.read_until([b"(initramfs)"], timeout_s=240 if kvm_ok else 480)
            c1.sendline(
                "mkdir -p /root/etc/systemd/system/serial-getty@ttyS0.service.d && "
                "printf '[Service]\\nExecStart=\\nExecStart=-/sbin/agetty --autologin root --keep-baud 115200,57600,38400,9600 %%I $TERM\\n' "
                "> /root/etc/systemd/system/serial-getty@ttyS0.service.d/override.conf && exit"
            )
            c1.read_until([b"root@popos:", b"root@popos "], timeout_s=240 if kvm_ok else 480)
            c1.clear_buf()
            c1.sendline("mkdir -p /mnt/seed && mount -o ro LABEL=GASLUXSEED /mnt/seed && bash /mnt/seed/scripts/phase1-bios-install.sh")
            c1.read_until([b"\nGASLUX_RECEIPT_INSTALL_RC=0", b"\nGASLUX_RECEIPT_INSTALL_RC=1"], timeout_s=1200)
            time.sleep(2)
            c1.sendline("sync && poweroff")
            c1.wait_exit(timeout_s=120)
        finally:
            c1.close()
        install_receipt = _parse_receipt(p1_log.read_text(errors="replace"), "INSTALL")
        post_install_root_uuid = _require_post_install_root_uuid(install_receipt)
        results["phases"]["install"] = {"status": "PASS", "rootUuid": post_install_root_uuid}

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
                "echo \"GASLUX_RECEIPT_FIRST_BOOT_KERNEL=$(uname -r)\"; "
                "echo \"GASLUX_RECEIPT_FIRST_BOOT_ROOT_SRC=$(findmnt -n -o SOURCE /)\"; "
                "echo \"GASLUX_RECEIPT_FIRST_BOOT_ROOT_FSTYPE=$(findmnt -n -o FSTYPE /)\"; "
                "echo \"GASLUX_RECEIPT_FIRST_BOOT_ROOT_UUID=$(findmnt -n -o UUID /)\"; "
                "echo \"GASLUX_RECEIPT_FIRST_BOOT_BOOT_ID=$(cat /proc/sys/kernel/random/boot_id)\"; "
                "test -f /boot/grub/grub.cfg && test ! -d /sys/firmware/efi && echo GASLUX_RECEIPT_FIRST_BOOT_RC=0"
            )
            c2.read_until([b"\nGASLUX_RECEIPT_FIRST_BOOT_RC=0"], timeout_s=60)
            enter_root_and_verify_uid0(c2, TEST_PASSWORD_PLAIN)
            c2.clear_buf()
            # Native Pop!_OS/Ubuntu update through the installed system's own apt.
            c2.sendline(build_apt_update_check_script("/boot/grub/grub.cfg"))
            c2.read_until([b"\nGASLUX_RECEIPT_UPDATE_RC=0", b"\nGASLUX_RECEIPT_UPDATE_RC=1"], timeout_s=1200)
            time.sleep(1)
            c2.sendline("sync && poweroff")
            c2.wait_exit(timeout_s=120)
        finally:
            c2.close()
        first_boot = _validate_bios_boot_receipt(
            p2_log.read_text(errors="replace"),
            phase="FIRST_BOOT",
            expected_root_uuid=post_install_root_uuid,
        )
        results["phases"]["firstBoot"] = {
            "status": "PASS",
            "firmware": first_boot["FW"],
            "osId": first_boot["OS_ID"],
            "kernel": first_boot.get("KERNEL"),
            "bootId": first_boot["BOOT_ID"],
        }
        upd = _parse_receipt(p2_log.read_text(errors="replace"), "UPDATE")
        if upd.get("STATUS") != "UPDATED" or not upd.get("PKG_NAME") or not upd.get("PKG_BEFORE") or not upd.get("PKG_AFTER") or upd.get("PKG_BEFORE") == upd.get("PKG_AFTER"):
            raise LifecycleError(f"Pop!_OS UPDATE receipt incomplete or not updated: {upd!r}")
        results["phases"]["update"] = {
            "status": "PASS",
            "updateStatus": upd["STATUS"],
            "pkgName": upd["PKG_NAME"],
            "pkgBefore": upd["PKG_BEFORE"],
            "pkgAfter": upd["PKG_AFTER"],
        }

        # Phase 3: post-update ISO-free SeaBIOS reboot (new boot_id, same root UUID)
        p3_log = evidence_dir / "phase3-bios-post-update-reboot.serial.log"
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
                "echo \"GASLUX_RECEIPT_POST_UPDATE_REBOOT_ROOT_SRC=$(findmnt -n -o SOURCE /)\"; "
                "echo \"GASLUX_RECEIPT_POST_UPDATE_REBOOT_ROOT_FSTYPE=$(findmnt -n -o FSTYPE /)\"; "
                "echo \"GASLUX_RECEIPT_POST_UPDATE_REBOOT_ROOT_UUID=$(findmnt -n -o UUID /)\"; "
                "echo \"GASLUX_RECEIPT_POST_UPDATE_REBOOT_BOOT_ID=$(cat /proc/sys/kernel/random/boot_id)\"; "
                "test -f /boot/grub/grub.cfg && test ! -d /sys/firmware/efi && echo GASLUX_RECEIPT_POST_UPDATE_REBOOT_RC=0"
            )
            c3.read_until([b"\nGASLUX_RECEIPT_POST_UPDATE_REBOOT_RC=0"], timeout_s=60)
            enter_root_and_verify_uid0(c3, TEST_PASSWORD_PLAIN)
            c3.sendline("sync && poweroff")
            c3.wait_exit(timeout_s=120)
        finally:
            c3.close()
        post_reboot = _validate_bios_boot_receipt(
            p3_log.read_text(errors="replace"),
            phase="POST_UPDATE_REBOOT",
            expected_root_uuid=post_install_root_uuid,
            previous_boot_id=first_boot["BOOT_ID"],
        )
        results["phases"]["postUpdateReboot"] = {
            "status": "PASS",
            "firmware": post_reboot["FW"],
            "osId": post_reboot["OS_ID"],
            "kernel": post_reboot.get("KERNEL"),
            "bootId": post_reboot["BOOT_ID"],
        }
        # Phase 4: Cold-boot SeaBIOS live rollback (verify ALL restored bytes BEFORE authorizing uninstall)
        p4_script = work / "phase4-bios-rollback.sh"
        p4_script.write_text(
            build_bios_rollback_script(
                lib_dir_var="POPOS_LIB_DIR",
                install_script_name="gaslux-popos-install.sh",
                rollback_fn="rollback_popos_bios_mbr_or_die",
                root_label="GASLUX_POPOS",
                disk_info=disk_info,
                extra_exports="export GASLUX_EXPERIMENTAL_POPOS_BACKEND=1\nexport GASLUX_POPOS_LAB_VM_WRITE_OPT_IN=1\n",
            ),
            encoding="utf-8",
        )
        _run(["mcopy", "-i", str(seed_img), str(p4_script), "::/scripts/phase4-bios-rollback.sh"])
        p4_log = evidence_dir / "phase4-bios-rollback.serial.log"
        c4 = SerialConsole(p1_cmd, p4_log)
        try:
            c4.read_until([b"(initramfs)"], timeout_s=240 if kvm_ok else 480)
            c4.sendline(
                "mkdir -p /root/etc/systemd/system/serial-getty@ttyS0.service.d && "
                "printf '[Service]\\nExecStart=\\nExecStart=-/sbin/agetty --autologin root --keep-baud 115200,57600,38400,9600 %%I $TERM\\n' "
                "> /root/etc/systemd/system/serial-getty@ttyS0.service.d/override.conf && exit"
            )
            c4.read_until([b"root@popos:", b"root@popos "], timeout_s=240 if kvm_ok else 480)
            c4.clear_buf()
            c4.sendline("mkdir -p /mnt/seed && mount -o ro LABEL=GASLUXSEED /mnt/seed && bash /mnt/seed/scripts/phase4-bios-rollback.sh")
            c4.read_until([b"\nGASLUX_RECEIPT_ROLLBACK_RC=0", b"\nGASLUX_RECEIPT_ROLLBACK_RC=1"], timeout_s=600)
            c4.sendline("sync && poweroff")
            c4.wait_exit(timeout_s=120)
        finally:
            c4.close()
        p4_text = p4_log.read_text(errors="replace")
        _parse_receipt(p4_text, "ROLLBACK")
        require_positive_rollback_restored(p4_text)
        post_rb_raw = work / "post-rollback-pre-uninstall.raw"
        _run(["qemu-img", "convert", "-f", "qcow2", "-O", "raw", str(disk_info["qcow2"]), str(post_rb_raw)])
        try:
            gap_checks = verify_mbr_and_gap_restored(
                post_rb_raw,
                mbr_gap_before,
                owned_target_part_num=3,
                owned_target_max_shrink_sectors=1,
            )
        finally:
            post_rb_raw.unlink(missing_ok=True)
        results["phases"]["rollback"] = {"status": "PASS", "mbrGapChecks": gap_checks}

        # Phase 5: Only after RESTORED + host byte verify, remove owned partition 3
        p5_script = work / "phase5-bios-uninstall.sh"
        p5_script.write_text(
            build_bios_uninstall_script(root_label="GASLUX_POPOS", disk_info=disk_info, part_num=3),
            encoding="utf-8",
        )
        _run(["mcopy", "-i", str(seed_img), str(p5_script), "::/scripts/phase5-bios-uninstall.sh"])
        p5_log = evidence_dir / "phase5-bios-uninstall.serial.log"
        c5 = SerialConsole(p1_cmd, p5_log)
        try:
            c5.read_until([b"(initramfs)"], timeout_s=240 if kvm_ok else 480)
            c5.sendline(
                "mkdir -p /root/etc/systemd/system/serial-getty@ttyS0.service.d && "
                "printf '[Service]\\nExecStart=\\nExecStart=-/sbin/agetty --autologin root --keep-baud 115200,57600,38400,9600 %%I $TERM\\n' "
                "> /root/etc/systemd/system/serial-getty@ttyS0.service.d/override.conf && exit"
            )
            c5.read_until([b"root@popos:", b"root@popos "], timeout_s=240 if kvm_ok else 480)
            c5.clear_buf()
            c5.sendline("mkdir -p /mnt/seed && mount -o ro LABEL=GASLUXSEED /mnt/seed && bash /mnt/seed/scripts/phase5-bios-uninstall.sh")
            c5.read_until([b"\nGASLUX_RECEIPT_UNINSTALL_RC=0", b"\nGASLUX_RECEIPT_UNINSTALL_RC=1"], timeout_s=600)
            c5.sendline("sync && poweroff")
            c5.wait_exit(timeout_s=120)
        finally:
            c5.close()
        un_rec = _parse_receipt(p5_log.read_text(errors="replace"), "UNINSTALL")
        if un_rec.get("PART_NUM") != "3" or un_rec.get("OWNER") != disk_info["run_id"]:
            raise LifecycleError(f"Pop!_OS BIOS uninstall receipt mismatch: {un_rec!r}")
        post_un_raw = work / "post-uninstall.raw"
        _run(["qemu-img", "convert", "-f", "qcow2", "-O", "raw", str(disk_info["qcow2"]), str(post_un_raw)])
        try:
            post_un_checks = verify_post_uninstall_mbr_bytes(post_un_raw, mbr_gap_before, removed_part_num=3)
        finally:
            post_un_raw.unlink(missing_ok=True)
        results["phases"]["uninstall"] = {"status": "PASS", "postUninstallMbrChecks": post_un_checks}
        validate_rollback_and_uninstall_evidence(
            p4_text,
            rollback_ok=results["phases"]["rollback"]["status"] == "PASS",
            uninstall_ok=results["phases"]["uninstall"]["status"] == "PASS",
            mbr_gap_restored=all(gap_checks.values()) and all(post_un_checks.values()),
        )
        results["hostWindowsBaseline"] = verify_host_windows_bios_baseline(
            work, disk_info, expect_target_part_removed=3,
        )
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
