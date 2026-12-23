#!/usr/bin/env python3
"""Disposable QEMU/KVM lifecycle harness for the Nobara 44 UEFI/GPT backend.

Executes on a strictly disposable sparse QCOW2 disk and OVMF NVRAM copy:
  1. Real Nobara 44 live boot + Gaslux transactional install (libertix-install-main.sh)
  2. Native ISO-free boot via installed EFI/Libertix/shimx64.efi -> grub2
  3. Real dracut + grub2-mkconfig update and reboot (distinct boot_id)
  4. Delegated EFI/NVRAM rollback + Windows canary/SYSTEM SHA-256 preservation

Never touches /dev/* host block devices or production catalogs.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import select
import shutil
import stat
import subprocess
import sys
import tempfile
import time

REPO_ROOT = Path(__file__).resolve().parents[2]
ASSETS_LIVE = REPO_ROOT / "assets" / "live"
NOBARA_PINNED_SHA256 = "a52d86db184c71b3ad8e407ee26019b12af4866f00691668213ad8c13d7542af"
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
UUID_RE = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")

TEST_USER = "gaslux"
# Pre-computed SHA-512 crypt hash for password "gaslux-lab-pass"
TEST_PASSWORD_PLAIN = "gaslux-lab-pass"
TEST_PASSWORD_HASH = (
    "$6$gasluxnobaralab$8oV8w4kH2B0k9nL0h4k9Z0j6v5W4q3r2s1t0u9v8w7x6y5z4"
    "a3b2c1d0e9f8g7h6i5j4k3l2m1n0o9p8q7r6s5."
)


def _die(msg: str) -> None:
    raise SystemExit(f"GASLUX_NOBARA_VM_ERROR: {msg}")


def _run(cmd: list[str], *, check: bool = True, capture: bool = False) -> subprocess.CompletedProcess:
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
    for suffix in ("_4M", ""):
        code = Path(f"/usr/share/OVMF/OVMF_CODE{suffix}.fd")
        vars_path = Path(f"/usr/share/OVMF/OVMF_VARS{suffix}.fd")
        if code.is_file() and vars_path.is_file():
            return code, vars_path
    _die("OVMF firmware not installed")
    raise AssertionError("unreachable")


def _crypt_sha512(password: str) -> str:
    return subprocess.check_output(
        ["openssl", "passwd", "-6", "-salt", "gasluxlab01", password],
        text=True,
    ).strip()


class SerialConsole:
    """Line-buffered interactive serial runner over QEMU -serial stdio."""

    def __init__(self, cmd: list[str], log_path: Path) -> None:
        self.log_path = log_path
        self.proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            bufsize=0,
        )
        self.buf = bytearray()
        self.log_fh = log_path.open("wb")

    def read_until(self, patterns: list[bytes], timeout_s: float) -> bytes:
        assert self.proc.stdout is not None
        fd = self.proc.stdout.fileno()
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            for pat in patterns:
                idx = self.buf.find(pat)
                if idx != -1:
                    end = idx + len(pat)
                    return bytes(self.buf[idx:end])
            rlist, _, _ = select.select([fd], [], [], 0.5)
            if rlist:
                chunk = os.read(fd, 4096)
                if not chunk:
                    break
                self.log_fh.write(chunk)
                self.log_fh.flush()
                self.buf.extend(chunk)
            elif self.proc.poll() is not None:
                break
        raise TimeoutError(
            f"Timed out after {timeout_s}s waiting for {patterns!r}. "
            f"Tail:\n{self.buf[-2000:].decode('utf-8', errors='replace')}"
        )

    def sendline(self, line: str) -> None:
        assert self.proc.stdin is not None
        self.proc.stdin.write((line + "\n").encode("utf-8"))
        self.proc.stdin.flush()

    def clear_buf(self) -> None:
        self.buf.clear()

    def wait_exit(self, timeout_s: float = 120.0) -> int:
        try:
            rc = self.proc.wait(timeout=timeout_s)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            rc = self.proc.wait()
        finally:
            if self.proc.stdout is not None:
                rest = self.proc.stdout.read()
                if rest:
                    self.log_fh.write(rest)
            self.log_fh.close()
        return rc

    def close(self) -> None:
        if self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait()
        if not self.log_fh.closed:
            self.log_fh.close()


def _create_disposable_target_qcow2(
    work: Path,
    iso_path: Path,
    iso_sha256: str,
    password_hash: str,
) -> dict:
    raw_disk = work / "target.raw"
    qcow2_disk = work / "target.qcow2"
    disk_bytes = 28 * 1024**3
    _run(["truncate", "-s", str(disk_bytes), str(raw_disk)])
    _run([
        "sgdisk",
        "--zap-all",
        "--new=1:2048:+256M", "--typecode=1:EF00", "--change-name=1:ESP",
        "--new=2:0:+256M", "--typecode=2:0700", "--change-name=2:Windows",
        "--new=3:0:+64M", "--typecode=3:0700", "--change-name=3:WinRE",
        "--new=4:0:+26G", "--typecode=4:0700", "--change-name=4:LIBERTIXSTG",
        str(raw_disk),
    ])

    sgdisk_info = _run(["sgdisk", "-p", str(raw_disk)], capture=True).stdout
    guid_match = re.search(r"Disk identifier \(GUID\):\s*([0-9A-Fa-f-]+)", sgdisk_info)
    if not guid_match:
        _die("Could not read disposable GPT disk GUID")
    disk_guid = guid_match.group(1).lower()

    def _part_extent(part_num: int) -> tuple[int, int]:
        out = _run(["parted", "-sm", str(raw_disk), "unit", "B", "print"], capture=True).stdout
        for line in out.splitlines():
            cols = line.split(":")
            if cols[0] == str(part_num):
                start = int(cols[1].rstrip("B"))
                size = int(cols[3].rstrip("B"))
                return start, size
        _die(f"Missing partition {part_num} extent")
        raise AssertionError("unreachable")

    esp_off, esp_sz = _part_extent(1)
    win_off, win_sz = _part_extent(2)
    rec_off, rec_sz = _part_extent(3)
    stg_off, stg_sz = _part_extent(4)

    plan_id = "a1" * 16
    run_id = "b2" * 16
    plan = {
        "schemaVersion": 4,
        "planId": plan_id,
        "createdAtUtc": "2026-12-23T09:00:00Z",
        "firmware": "uefi",
        "distribution": {
            "id": "nobara",
            "name": "Nobara 44",
            "osReleaseId": "nobara",
            "grubDisplayName": "Nobara 44 Desktop",
            "grubIcon": "nobara",
            "secureBootMicrosoftAuthorities": ["2011"],
            "installerIsoFileName": iso_path.name,
            "installerIsoUrl": f"https://nobara-images.nobaraproject.org/{iso_path.name}",
            "installerIsoWindowsPath": f"C:\\ProgramData\\Libertix\\Downloads\\{plan_id}\\{iso_path.name}",
            "installerIsoSha256": iso_sha256,
            "liveIsoUrl": f"https://nobara-images.nobaraproject.org/{iso_path.name}",
            "liveIsoSha256": iso_sha256,
        },
        "locale": {
            "languageCode": "en",
            "systemLanguage": "en_US.UTF-8",
            "keyboardLayout": "us",
            "keyboardVariant": "",
            "keyboardModel": "pc105",
            "timezone": "Etc/UTC",
        },
        "account": {
            "username": TEST_USER,
            "passwordHashWindowsPath": "C:\\ProgramData\\Libertix\\Recovery\\account-secret.env",
            "computerName": "gaslux-nobara-lab",
        },
        "disk": {
            "number": 0,
            "uniqueId": "disk-0",
            "partitionTableId": f"gpt:{disk_guid}",
            "sizeBytes": disk_bytes,
            "logicalSectorSizeBytes": 512,
            "partitionStyle": "GPT",
            "systemDrive": "C:",
            "windows": {"number": 2, "offsetBytes": win_off, "sizeBytes": win_sz},
            "boot": {"number": 1, "offsetBytes": esp_off, "sizeBytes": esp_sz},
            "recovery": {"number": 3, "offsetBytes": rec_off, "sizeBytes": rec_sz},
            "installer": {
                "number": 4,
                "offsetBytes": stg_off,
                "finalOffsetBytes": stg_off,
                "resizeMode": "windows-online",
                "finalSizeBytes": stg_sz,
                "stagingSizeBytes": stg_sz,
            },
        },
        "features": {
            "shareWindowsFilesInLinux": False,
            "shareLinuxFilesInWindows": False,
            "windowsProfilesJsonBase64": "W10=",
            "windowsPreferenceMigration": {
                "enabled": False,
                "bundleFileName": None,
                "bundleSha256": None,
                "bundleSizeBytes": 0,
                "wifiProfileCount": 0,
            },
        },
        "runtime": {
            "windowsBitLockerState": "FullyDecrypted",
            "lowMemoryMode": False,
            "bootStrategy": "uefi-boot-next",
            "secureBootEnabled": False,
            "trustedMicrosoftUefiAuthorities": ["2011"],
            "recoveryRootWindows": "C:\\ProgramData\\Libertix\\Recovery",
            "recoveryRunId": run_id,
        },
    }
    state = {
        "schemaVersion": 1,
        "planId": plan_id,
        "revision": 1,
        "status": "running",
        "phase": "live",
        "activeStep": None,
        "completedSteps": [
            "windows.preflight-verified",
            "windows.staging-partition-created",
            "windows.live-boot-staged",
        ],
        "compensatedSteps": [],
        "failure": None,
        "updatedAtUtc": "2026-12-23T09:00:00Z",
    }

    plan_file = work / "installation-plan.json"
    state_file = work / "installation-state.json"
    plan_file.write_text(json.dumps(plan, indent=2), encoding="utf-8")
    state_file.write_text(json.dumps(state, indent=2), encoding="utf-8")

    # Validate plan & state using Gaslux's own validators before touching QEMU.
    env = os.environ.copy()
    env["GASLUX_EXPERIMENTAL_NOBARA_BACKEND"] = "1"
    subprocess.run(
        ["python3", str(ASSETS_LIVE / "libertix-installation-plan.py"), "validate", str(plan_file)],
        check=True,
        env=env,
    )
    subprocess.run(
        ["python3", str(ASSETS_LIVE / "libertix-installation-state.py"), "validate", str(state_file)],
        check=True,
    )

    loop_dev = _run(["sudo", "losetup", "-fP", "--show", str(raw_disk)], capture=True).stdout.strip()
    win_system_sha = ""
    win_canary_sha = ""
    try:
        _run(["sudo", "udevadm", "settle"])
        p1, p2, p3, p4 = f"{loop_dev}p1", f"{loop_dev}p2", f"{loop_dev}p3", f"{loop_dev}p4"
        _run(["sudo", "mkfs.vfat", "-F", "32", "-n", "ESP", p1])
        _run(["sudo", "mkfs.ntfs", "-F", "-Q", "-L", "Windows", p2])
        _run(["sudo", "mkfs.ntfs", "-F", "-Q", "-L", "WinRE", p3])
        _run(["sudo", "mkfs.vfat", "-F", "32", "-n", "LIBERTIXSTG", p4])

        mnt = work / "mnt"
        mnt.mkdir(parents=True, exist_ok=True)

        # Populate synthetic Windows ESP
        _run(["sudo", "mount", p1, str(mnt)])
        try:
            _run(["sudo", "mkdir", "-p", str(mnt / "EFI/Microsoft/Boot")])
            _run(["sudo", "bash", "-c", f"printf 'MZ_SYNTHETIC_BOOTMGFW' > '{mnt}/EFI/Microsoft/Boot/bootmgfw.efi'"])
            _run(["sudo", "bash", "-c", f"printf 'SYNTHETIC_BCD' > '{mnt}/EFI/Microsoft/Boot/BCD'"])
        finally:
            _run(["sudo", "umount", str(mnt)])

        # Populate synthetic Windows NTFS partition with SYSTEM + canary + password hash
        _run(["sudo", "mount", "-t", "ntfs-3g", p2, str(mnt)])
        try:
            _run(["sudo", "mkdir", "-p", str(mnt / "Windows/System32/config"), str(mnt / "ProgramData/Libertix/Recovery")])
            sys_file = mnt / "Windows/System32/config/SYSTEM"
            canary_file = mnt / "Windows/gaslux-canary.txt"
            secret_file = mnt / "ProgramData/Libertix/Recovery/account-secret.env"
            _run(["sudo", "bash", "-c", f"printf 'GASLUX_SYNTHETIC_SYSTEM_HIVE_V1' > '{sys_file}'"])
            _run(["sudo", "bash", "-c", f"printf 'GASLUX_NOBARA_WINDOWS_CANARY_V1' > '{canary_file}'"])
            _run(["sudo", "bash", "-c", f"printf '%s\\n' '{password_hash}' > '{secret_file}'"])
            win_system_sha = _sha256_file(sys_file)
            win_canary_sha = _sha256_file(canary_file)
        finally:
            _run(["sudo", "umount", str(mnt)])

        # Populate staging FAT32 partition with plan & state
        _run(["sudo", "mount", p4, str(mnt)])
        try:
            _run(["sudo", "cp", str(plan_file), str(mnt / "installation-plan.json")])
            _run(["sudo", "cp", str(state_file), str(mnt / "installation-state.json")])
        finally:
            _run(["sudo", "umount", str(mnt)])
    finally:
        _run(["sudo", "losetup", "-d", loop_dev])

    _run(["qemu-img", "convert", "-f", "raw", "-O", "qcow2", str(raw_disk), str(qcow2_disk)])
    raw_disk.unlink()

    return {
        "qcow2": qcow2_disk,
        "plan_id": plan_id,
        "run_id": run_id,
        "disk_guid": disk_guid,
        "win_system_sha": win_system_sha,
        "win_canary_sha": win_canary_sha,
    }


def _create_seed_and_live_boot_media(work: Path) -> tuple[Path, Path]:
    seed_img = work / "seed.img"
    _run(["truncate", "-s", "16M", str(seed_img)])
    _run(["mkfs.vfat", "-F", "32", "-n", "GASLUXSEED", str(seed_img)])
    _run(["mmd", "-i", str(seed_img), "::/live", "::/live/schemas"])
    for item in sorted(ASSETS_LIVE.iterdir()):
        if item.is_file():
            _run(["mcopy", "-i", str(seed_img), str(item), f"::/live/{item.name}"])
    for schema_name in ("installation-plan.schema.json", "installation-state.schema.json"):
        schema_path = REPO_ROOT / "schemas" / schema_name
        if schema_path.is_file():
            _run(["mcopy", "-i", str(seed_img), str(schema_path), f"::/live/schemas/{schema_name}"])

    # Create read-only live boot ESP to boot Nobara ISO into serial console
    grub_cfg = work / "live-boot-grub.cfg"
    grub_cfg.write_text(
        "serial --unit=0 --speed=115200 --word=8 --parity=no --stop=1\n"
        "terminal_input serial\n"
        "terminal_output serial\n"
        "set timeout=0\n"
        "set default=0\n"
        "menuentry 'Gaslux Nobara 44 Lab Live' {\n"
        "  insmod iso9660\n"
        "  insmod part_gpt\n"
        "  insmod search_fs_file\n"
        "  search --no-floppy --file --set=source /images/pxeboot/vmlinuz\n"
        "  linux ($source)/images/pxeboot/vmlinuz root=live:LABEL=Nobara-44 rd.live.image ro "
        "console=tty0 console=ttyS0,115200n8 systemd.unit=multi-user.target "
        "systemd.wants=serial-getty@ttyS0.service\n"
        "  initrd ($source)/images/pxeboot/initrd.img\n"
        "}\n",
        encoding="utf-8",
    )
    boot_efi = work / "BOOTX64.EFI"
    _run(["grub-mkstandalone", "--format=x86_64-efi", f"--output={boot_efi}", f"boot/grub/grub.cfg={grub_cfg}"])

    efi_disk = work / "live-efi-disk.img"
    efi_part = work / "live-efi-part.img"
    _run(["truncate", "-s", "128M", str(efi_disk)])
    _run(["sgdisk", "--zap-all", "--new=1:2048:+64M", "--typecode=1:EF00", "--change-name=1:GASLUXLIVE", str(efi_disk)])
    _run(["truncate", "-s", "64M", str(efi_part)])
    _run(["mkfs.vfat", "-F", "32", "-n", "GASLUXLIVE", str(efi_part)])
    _run(["mmd", "-i", str(efi_part), "::/EFI", "::/EFI/BOOT"])
    _run(["mcopy", "-i", str(efi_part), str(boot_efi), "::/EFI/BOOT/BOOTX64.EFI"])
    _run(["dd", f"if={efi_part}", f"of={efi_disk}", "bs=512", "seek=2048", "conv=notrunc", "status=none"])
    return seed_img, efi_disk


def run_lifecycle(iso_path: Path, expected_sha256: str, evidence_dir: Path) -> dict:
    if str(iso_path).startswith("/dev/") or iso_path.is_symlink() or not iso_path.is_file():
        _die(f"Unsafe ISO path: {iso_path}")
    if not SHA256_RE.fullmatch(expected_sha256):
        _die("Invalid expected SHA-256")
    actual_sha = _sha256_file(iso_path)
    if actual_sha != expected_sha256:
        _die(f"ISO SHA-256 mismatch: expected {expected_sha256}, got {actual_sha}")

    ovmf_code, ovmf_vars = _find_ovmf()
    kvm_ok = os.access("/dev/kvm", os.R_OK | os.W_OK)
    accel = "kvm" if kvm_ok else "tcg,thread=multi"
    cpu = "host" if kvm_ok else "max"

    work = Path(tempfile.mkdtemp(prefix="gaslux-nobara-lifecycle-"))
    evidence_dir.mkdir(parents=True, exist_ok=True)
    results: dict = {
        "distributionId": "nobara",
        "isoSha256": actual_sha,
        "kvmAccelerated": kvm_ok,
        "phases": {},
    }

    try:
        nvram = work / "nvram.fd"
        shutil.copy2(ovmf_vars, nvram)
        password_hash = _crypt_sha512(TEST_PASSWORD_PLAIN)
        disk_info = _create_disposable_target_qcow2(work, iso_path, actual_sha, password_hash)
        seed_img, live_efi_disk = _create_seed_and_live_boot_media(work)
        qcow2 = disk_info["qcow2"]

        # ---------------- PHASE 1: Real Live Boot + Real Gaslux Install ----------------
        p1_cmd = [
            "qemu-system-x86_64",
            "-machine", "q35",
            "-accel", accel, "-cpu", cpu, "-smp", "4" if kvm_ok else "2", "-m", "4096",
            "-display", "none", "-monitor", "none", "-no-reboot", "-net", "none",
            "-drive", f"if=pflash,format=raw,readonly=on,file={ovmf_code}",
            "-drive", f"if=pflash,format=raw,file={nvram}",
            "-drive", f"if=none,id=targetdisk,file={qcow2},format=qcow2",
            "-device", "virtio-blk-pci,drive=targetdisk,bootindex=3",
            "-drive", f"if=none,id=liveefi,file={live_efi_disk},format=raw,readonly=on",
            "-device", "virtio-blk-pci,drive=liveefi,bootindex=1",
            "-drive", f"if=none,id=labiso,file={iso_path},format=raw,readonly=on",
            "-device", "virtio-blk-pci,drive=labiso,bootindex=2",
            "-drive", f"if=none,id=seeddisk,file={seed_img},format=raw,readonly=on",
            "-device", "virtio-blk-pci,drive=seeddisk",
            "-serial", "stdio",
        ]
        c1 = SerialConsole(p1_cmd, evidence_dir / "phase1-install.serial.log")
        try:
            c1.read_until([b"localhost-live login:"], timeout_s=300 if kvm_ok else 600)
            c1.sendline("liveuser")
            c1.read_until([b"$ ", b"# ", b"Password:"], timeout_s=30)
            c1.clear_buf()
            c1.sendline("sudo -i")
            c1.read_until([b"# "], timeout_s=30)
            c1.clear_buf()
            c1.sendline(
                "mkdir -p /mnt/seed /usr/local/lib/libertix && "
                "mount -o ro LABEL=GASLUXSEED /mnt/seed && "
                "cp -rf /mnt/seed/live/* /usr/local/lib/libertix/ && "
                "chmod +x /usr/local/lib/libertix/*.sh /usr/local/lib/libertix/*.py && "
                "umount /mnt/seed && "
                "GASLUX_EXPERIMENTAL_NOBARA_BACKEND=1 "
                "GASLUX_NOBARA_LAB_VM_WRITE_OPT_IN=1 "
                "GASLUX_LAB_SYNTHETIC_ESP=1 "
                "GASLUX_NOBARA_SERIAL_CONSOLE=1 "
                "GASLUX_ISO_SOURCE_OVERRIDE=/dev/disk/by-label/Nobara-44 "
                "LIBERTIX_FIRMWARE_MODE=uefi "
                "bash /usr/local/lib/libertix/libertix-install-main.sh && "
                "echo GASLUX_NOBARA_INSTALL_OK || echo GASLUX_NOBARA_INSTALL_FAILED"
            )
            marker = c1.read_until(
                [b"GASLUX_NOBARA_INSTALL_OK", b"GASLUX_NOBARA_INSTALL_FAILED"],
                timeout_s=600 if kvm_ok else 1200,
            )
            if marker != b"GASLUX_NOBARA_INSTALL_OK":
                _die("Phase 1 Nobara installation failed inside live VM")
            c1.sendline("poweroff -f")
            c1.wait_exit(timeout_s=60)
        finally:
            c1.close()
        results["phases"]["install"] = {"status": "PASS"}

        # ---------------- PHASE 2: Native ISO-Free Boot + Audit ----------------
        p2_cmd = [
            "qemu-system-x86_64",
            "-machine", "q35",
            "-accel", accel, "-cpu", cpu, "-smp", "4" if kvm_ok else "2", "-m", "4096",
            "-display", "none", "-monitor", "none", "-no-reboot", "-net", "none",
            "-drive", f"if=pflash,format=raw,readonly=on,file={ovmf_code}",
            "-drive", f"if=pflash,format=raw,file={nvram}",
            "-drive", f"if=none,id=targetdisk,file={qcow2},format=qcow2",
            "-device", "virtio-blk-pci,drive=targetdisk,bootindex=1",
            "-serial", "stdio",
        ]
        c2 = SerialConsole(p2_cmd, evidence_dir / "phase2-first-boot.serial.log")
        try:
            c2.read_until([b"login:"], timeout_s=240 if kvm_ok else 480)
            c2.sendline(TEST_USER)
            c2.read_until([b"Password:"], timeout_s=30)
            c2.sendline(TEST_PASSWORD_PLAIN)
            c2.read_until([b"$ ", b"# "], timeout_s=30)
            c2.clear_buf()
            c2.sendline(f"echo '{TEST_PASSWORD_PLAIN}' | sudo -S -i")
            c2.read_until([b"# "], timeout_s=30)
            c2.clear_buf()
            c2.sendline(
                "echo ROOT_SRC=$(findmnt -n -o SOURCE /) && "
                "echo ROOT_FSTYPE=$(findmnt -n -o FSTYPE /) && "
                "echo ROOT_UUID=$(findmnt -n -o UUID /) && "
                "echo BOOT_ID_1=$(cat /proc/sys/kernel/random/boot_id) && "
                "grep -E '^(ID|VERSION_ID)=' /etc/os-release && "
                "efibootmgr -v && "
                "test -f /boot/efi/EFI/Libertix/shimx64.efi && "
                "test -f /boot/efi/EFI/Libertix/grubx64.efi && "
                "test -f /boot/efi/EFI/Libertix/grub.cfg && "
                "test -f /boot/efi/EFI/Libertix/.libertix-owner && "
                "echo GASLUX_NOBARA_FIRST_BOOT_OK || echo GASLUX_NOBARA_FIRST_BOOT_FAIL"
            )
            marker2 = c2.read_until(
                [b"GASLUX_NOBARA_FIRST_BOOT_OK", b"GASLUX_NOBARA_FIRST_BOOT_FAIL"],
                timeout_s=60,
            )
            if marker2 != b"GASLUX_NOBARA_FIRST_BOOT_OK":
                _die("Phase 2 ISO-free first boot verification failed")
            p2_text = (evidence_dir / "phase2-first-boot.serial.log").read_text(errors="replace")
            m_boot1 = re.search(r"BOOT_ID_1=([0-9a-f-]+)", p2_text)
            m_root_uuid = re.search(r"ROOT_UUID=([0-9a-f-]+)", p2_text)
            if not m_boot1 or not m_root_uuid:
                _die("Missing BOOT_ID_1 or ROOT_UUID in Phase 2 serial log")
            boot_id_1 = m_boot1.group(1)
            root_uuid = m_root_uuid.group(1)

            # ---------------- PHASE 3: Real Update + Reboot ----------------
            c2.clear_buf()
            c2.sendline(
                "dracut -f && "
                "grub2-mkconfig -o /boot/grub2/grub.cfg && "
                "grub2-script-check /boot/grub2/grub.cfg && "
                "echo GASLUX_NOBARA_UPDATE_READY || echo GASLUX_NOBARA_UPDATE_FAIL"
            )
            upd_m = c2.read_until(
                [b"GASLUX_NOBARA_UPDATE_READY", b"GASLUX_NOBARA_UPDATE_FAIL"],
                timeout_s=300,
            )
            if upd_m != b"GASLUX_NOBARA_UPDATE_READY":
                _die("Phase 3 dracut/grub2 update failed")
            c2.sendline("poweroff -f")
            c2.wait_exit(timeout_s=60)
        finally:
            c2.close()

        results["phases"]["linux-first-boot"] = {
            "status": "PASS",
            "bootId": boot_id_1,
            "rootUuid": root_uuid,
        }

        # Reboot into updated system (Phase 3 verification)
        c3 = SerialConsole(p2_cmd, evidence_dir / "phase3-update-reboot.serial.log")
        try:
            c3.read_until([b"login:"], timeout_s=240 if kvm_ok else 480)
            c3.sendline(TEST_USER)
            c3.read_until([b"Password:"], timeout_s=30)
            c3.sendline(TEST_PASSWORD_PLAIN)
            c3.read_until([b"$ ", b"# "], timeout_s=30)
            c3.clear_buf()
            c3.sendline(f"echo '{TEST_PASSWORD_PLAIN}' | sudo -S -i")
            c3.read_until([b"# "], timeout_s=30)
            c3.clear_buf()
            c3.sendline(
                "echo BOOT_ID_2=$(cat /proc/sys/kernel/random/boot_id) && "
                "test -f /boot/efi/EFI/Libertix/grub.cfg && "
                "test -f /boot/efi/EFI/Libertix/.libertix-owner && "
                "efibootmgr -v && "
                "echo GASLUX_NOBARA_UPDATE_REBOOT_OK || echo GASLUX_NOBARA_UPDATE_REBOOT_FAIL"
            )
            marker3 = c3.read_until(
                [b"GASLUX_NOBARA_UPDATE_REBOOT_OK", b"GASLUX_NOBARA_UPDATE_REBOOT_FAIL"],
                timeout_s=60,
            )
            if marker3 != b"GASLUX_NOBARA_UPDATE_REBOOT_OK":
                _die("Phase 3 post-update reboot verification failed")
            p3_text = (evidence_dir / "phase3-update-reboot.serial.log").read_text(errors="replace")
            m_boot2 = re.search(r"BOOT_ID_2=([0-9a-f-]+)", p3_text)
            if not m_boot2 or m_boot2.group(1) == boot_id_1:
                _die("Phase 3 boot_id did not change across reboot")
            boot_id_2 = m_boot2.group(1)

            # ---------------- PHASE 4: Delegated Rollback + Windows Integrity ----------------
            esp_part_cmd = (
                "ESP_DEV=$(findmnt -n -o SOURCE /boot/efi); "
                "ESP_NUM=$(cat /sys/class/block/$(basename $ESP_DEV)/partition); "
                "ESP_GUID=$(blkid -s PARTUUID -o value $ESP_DEV | tr '[:upper:]' '[:lower:]'); "
                f"GASLUX_NOBARA_LAB_VM_WRITE_OPT_IN=1 bash /usr/local/lib/libertix/gaslux-nobara-efi-adapter.sh "
                f"--rollback-lab-vm --esp-mount /boot/efi --root-uuid {root_uuid} "
                f"--recovery-run-id {disk_info['run_id']} --esp-num $ESP_NUM --esp-guid $ESP_GUID && "
                "test ! -e /boot/efi/EFI/Libertix && "
                "efibootmgr -v | grep -Fq 'Windows Boot Manager' && "
                "echo GASLUX_NOBARA_ROLLBACK_OK || echo GASLUX_NOBARA_ROLLBACK_FAIL"
            )
            c3.clear_buf()
            c3.sendline(esp_part_cmd)
            marker4 = c3.read_until(
                [b"GASLUX_NOBARA_ROLLBACK_OK", b"GASLUX_NOBARA_ROLLBACK_FAIL"],
                timeout_s=60,
            )
            if marker4 != b"GASLUX_NOBARA_ROLLBACK_OK":
                _die("Phase 4 delegated rollback failed")
            c3.sendline("poweroff -f")
            c3.wait_exit(timeout_s=60)
        finally:
            c3.close()

        results["phases"]["linux-update-reboot"] = {"status": "PASS", "bootId": boot_id_2}
        results["phases"]["rollback"] = {"status": "PASS"}

        # Offline host-side verification of Windows partition canary + SYSTEM hive on target.qcow2
        raw_verify = work / "verify.raw"
        _run(["qemu-img", "convert", "-f", "qcow2", "-O", "raw", str(qcow2), str(raw_verify)])
        loop_dev = _run(["sudo", "losetup", "-fP", "--show", str(raw_verify)], capture=True).stdout.strip()
        try:
            _run(["sudo", "udevadm", "settle"])
            mnt = work / "mnt-verify"
            mnt.mkdir(parents=True, exist_ok=True)
            _run(["sudo", "mount", "-t", "ntfs-3g", "-o", "ro", f"{loop_dev}p2", str(mnt)])
            try:
                sys_after = _sha256_file(mnt / "Windows/System32/config/SYSTEM")
                canary_after = _sha256_file(mnt / "Windows/gaslux-canary.txt")
                if sys_after != disk_info["win_system_sha"] or canary_after != disk_info["win_canary_sha"]:
                    _die("Windows partition files modified during Nobara lifecycle!")
            finally:
                _run(["sudo", "umount", str(mnt)])
        finally:
            _run(["sudo", "losetup", "-d", loop_dev])
            raw_verify.unlink(missing_ok=True)

        results["phases"]["windows-canary-integrity"] = {"status": "PASS"}
        (evidence_dir / "nobara-lifecycle-report.json").write_text(
            json.dumps(results, indent=2), encoding="utf-8"
        )
        return results
    finally:
        shutil.rmtree(work, ignore_errors=True)


def main() -> int:
    parser = argparse.ArgumentParser(description="Nobara 44 disposable QEMU/KVM lifecycle harness")
    parser.add_argument("--iso", type=Path, required=True)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--evidence-dir", type=Path, required=True)
    args = parser.parse_args()
    report = run_lifecycle(args.iso, args.sha256, args.evidence_dir)
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
