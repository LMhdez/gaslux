#!/usr/bin/env python3
"""Disposable QEMU/KVM/OVMF lifecycle harness for the CachyOS UEFI/GPT native backend.

Executes on a strictly disposable sparse QCOW2 disk (30 GiB) and OVMF NVRAM copy:
  1. Real CachyOS Archiso live boot with authenticated Ed25519 handoff cmdline
     anchors -> real gaslux-cachyos-install.sh (pacstrap, mkinitcpio, GRUB --no-nvram,
     efibootmgr entry, .gaslux-owner marker).
  2. Native ISO-free boot via the registered Gaslux-CachyOS UEFI entry.
  3. Real signed pacman package update with version delta + reboot persistence.
  4. Real transaction-owned rollback_cachyos_efi_or_die + host-verified baseline
     integrity of Windows bootmgfw.efi, BCD, SYSTEM, canary, WinRE, and GPT extents.

Never touches /dev/* host block devices, production catalogs, or main/gh-pages.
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
import sys
import tempfile
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
ASSETS_LIVE = REPO_ROOT / "assets" / "live"
if str(ASSETS_LIVE) not in sys.path:
    sys.path.insert(0, str(ASSETS_LIVE))

from gaslux_cachyos_handoff_auth import canonical_json, render_boot_args  # noqa: E402

CACHYOS_PINNED_ISO_NAME = "cachyos-desktop-linux-261123.iso"
CACHYOS_PINNED_ISO_SIZE_BYTES = 3230695424
CACHYOS_PINNED_ISO_SHA256 = "bb9d4c4091ef6445e78f1a67052d9d3f22bdff2608f3b2e226bac99bb0b708ec"
CACHYOS_ISO_LABEL_FALLBACK = "COS_202611"
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
UUID_RE = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")

TEST_USER = "gaslux"
TEST_PASSWORD_PLAIN = "gaslux-lab-pass"
TEST_HOSTNAME = "gaslux-cachyos-lab"
TEST_LOCALE = "en_US.UTF-8"
TEST_TIMEZONE = "Etc/UTC"


class LifecycleError(RuntimeError):
    """Raised when a CachyOS VM lifecycle phase fails or receipts are invalid."""


def _die(msg: str) -> None:
    raise SystemExit(f"GASLUX_CACHYOS_VM_ERROR: {msg}")


def _run(
    cmd: list[str], *, check: bool = True, capture: bool = False
) -> subprocess.CompletedProcess[str]:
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
    candidates = (
        (Path("/usr/share/OVMF/OVMF_CODE_4M.secboot.fd"), Path("/usr/share/OVMF/OVMF_VARS_4M.fd")),
        (Path("/usr/share/OVMF/OVMF_CODE_4M.fd"), Path("/usr/share/OVMF/OVMF_VARS_4M.fd")),
        (Path("/usr/share/OVMF/OVMF_CODE.fd"), Path("/usr/share/OVMF/OVMF_VARS.fd")),
    )
    for code, vars_path in candidates:
        if code.is_file() and vars_path.is_file():
            return code, vars_path
    _die("OVMF firmware not installed")
    raise AssertionError("unreachable")


def _crypt_sha512(password: str) -> str:
    return subprocess.check_output(
        ["openssl", "passwd", "-6", "-salt", "gasluxlab01", password],
        text=True,
    ).strip()


def parse_phase_receipt(
    serial_text: str,
    *,
    phase: str,
    expected_root_uuid: str | None = None,
    previous_boot_id: str | None = None,
) -> dict[str, str]:
    prefix = f"GASLUX_RECEIPT_{phase}_"
    fields: dict[str, str] = {}
    ansi_osc_re = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b\[[0-9;?]*[ -/]*[@-~]")
    for raw_line in serial_text.splitlines():
        line = ansi_osc_re.sub("", raw_line).strip()
        if not line.startswith(prefix):
            continue
        if any(tok in line for tok in ("echo ", "printf ", "bash ", "$", ";", "&&")):
            continue
        if "=" not in line:
            continue
        key, val = line[len(prefix) :].split("=", 1)
        fields[key.strip()] = val.strip()

    if fields.get("RC") != "0":
        raise LifecycleError(f"Phase {phase} missing RC=0 receipt (got {fields!r})")

    if phase in {"FIRST_BOOT", "POST_UPDATE_REBOOT"}:
        os_id = fields.get("OS_ID", "")
        if os_id == "cachyos":
            pass
        elif os_id == "arch":
            kernel = fields.get("KERNEL", "")
            if "cachyos" not in kernel.lower():
                raise LifecycleError(f"Phase {phase} OS_ID=arch lacks cachyos kernel (got {kernel!r})")
            if fields.get("CACHY_REPO") != "present":
                raise LifecycleError(f"Phase {phase} OS_ID=arch missing [cachyos] repo")
            if fields.get("CACHY_PKGS") != "ok":
                raise LifecycleError(f"Phase {phase} OS_ID=arch missing cachyos-keyring/mirrorlist/settings")
        else:
            raise LifecycleError(f"Phase {phase} unexpected OS_ID={os_id!r}")
        if fields.get("ROOT_FSTYPE") != "ext4":
            raise LifecycleError(f"Phase {phase} ROOT_FSTYPE={fields.get('ROOT_FSTYPE')!r}")
        root_src = fields.get("ROOT_SRC", "")
        if not root_src.startswith("/dev/") or any(
            bad in root_src for bad in ("loop", "live", "overlay", "airootfs")
        ):
            raise LifecycleError(f"Phase {phase} non-installed root: {root_src!r}")
        root_uuid = fields.get("ROOT_UUID", "")
        if expected_root_uuid and root_uuid != expected_root_uuid:
            raise LifecycleError(f"Phase {phase} ROOT_UUID {root_uuid} != {expected_root_uuid}")
        boot_id = fields.get("BOOT_ID", "")
        if not UUID_RE.fullmatch(boot_id):
            raise LifecycleError(f"Phase {phase} invalid BOOT_ID: {boot_id!r}")
        if previous_boot_id and boot_id == previous_boot_id:
            raise LifecycleError(f"Phase {phase} BOOT_ID did not change across reboot")
    elif phase == "UPDATE":
        pkg_before = fields.get("PKG_BEFORE", "")
        pkg_after = fields.get("PKG_AFTER", "")
        if not pkg_before or not pkg_after or pkg_before == pkg_after:
            raise LifecycleError(
                f"Phase UPDATE requires demonstrably different package versions "
                f"(before={pkg_before!r}, after={pkg_after!r})"
            )
    return fields


class SerialConsole:
    def __init__(self, cmd: list[str], log_path: Path) -> None:
        self._log = log_path.open("wb")
        self._buf = bytearray()
        self.proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            bufsize=0,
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
            f"Timed out after {timeout_s}s waiting for {patterns!r}; "
            f"tail={bytes(self._buf[-1500:]).decode('utf-8', 'replace')!r}"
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


def _discover_archiso_boot(iso_path: Path, work: Path) -> tuple[str, str, str]:
    mnt = work / "iso-mnt"
    mnt.mkdir(parents=True, exist_ok=True)
    _run(["sudo", "mount", "-o", "loop,ro,nosuid,nodev,noexec", str(iso_path), str(mnt)])
    try:
        label = (
            _run(["blkid", "-p", "-s", "LABEL", "-o", "value", str(iso_path)], capture=True)
            .stdout.strip()
        )
        if not label:
            label = CACHYOS_ISO_LABEL_FALLBACK
        boot_dir = mnt / "arch" / "boot" / "x86_64"
        kernels = sorted(p.name for p in boot_dir.glob("vmlinuz-*") if p.is_file())
        initrds = sorted(p.name for p in boot_dir.glob("initramfs-*.img") if p.is_file())
        if "vmlinuz-linux-cachyos" in kernels and "initramfs-linux-cachyos.img" in initrds:
            chosen_k, chosen_i = "vmlinuz-linux-cachyos", "initramfs-linux-cachyos.img"
        elif "vmlinuz-linux-cachyos-lts" in kernels and "initramfs-linux-cachyos-lts.img" in initrds:
            chosen_k, chosen_i = "vmlinuz-linux-cachyos-lts", "initramfs-linux-cachyos-lts.img"
        elif len(kernels) == 1 and len(initrds) == 1:
            chosen_k, chosen_i = kernels[0], initrds[0]
        else:
            _die(f"Ambiguous or missing Archiso boot pair: kernels={kernels} initrds={initrds}")
        return f"arch/boot/x86_64/{chosen_k}", f"arch/boot/x86_64/{chosen_i}", label
    finally:
        _run(["sudo", "umount", str(mnt)])


def _read_part_extents_bytes(image_path: Path) -> dict[str, tuple[int, int]]:
    out = _run(["parted", "-sm", str(image_path), "unit", "B", "print"], capture=True).stdout
    extents: dict[str, tuple[int, int]] = {}
    for line in out.splitlines():
        cols = line.split(":")
        if cols[0].isdigit():
            extents[cols[0]] = (int(cols[1].rstrip("B")), int(cols[3].rstrip("B")))
    return extents


def _generate_signed_handoff(
    work: Path,
    *,
    run_id: str,
    iso_sha256: str,
    iso_size_bytes: int,
    root_uuid: str,
    disk_guid: str,
    esp_uuid: str,
    win_bootmgfw_sha: str,
) -> dict[str, str]:
    priv = work / "handoff-ed25519.pem"
    pub = work / "handoff-ed25519.pub"
    env_path = work / "handoff-envelope.json"
    sig_path = work / "handoff-envelope.sig"
    _run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(priv)])
    _run(["openssl", "pkey", "-in", str(priv), "-pubout", "-out", str(pub)])

    boot_nonce = hashlib.sha256(f"{run_id}:nonce".encode()).hexdigest()[:32]
    doc = {
        "schemaVersion": 1,
        "backend": "archiso-cachyos",
        "distribution": "cachyos",
        "runId": run_id,
        "bootNonce": boot_nonce,
        "firmware": "uefi",
        "partitionStyle": "gpt",
        "secureBootEnabled": False,
        "bootloader": "grub",
        "isoSha256": iso_sha256,
        "isoSizeBytes": iso_size_bytes,
        "isoStorageUuid": "11111111-2222-4333-8444-555555555555",
        "isoStorageFilesystem": "ext4",
        "isoRelativePath": f"/{CACHYOS_PINNED_ISO_NAME}",
        "rootUuid": root_uuid,
        "targetDiskId": f"gpt:{disk_guid}",
        "windowsEspUuid": esp_uuid,
        "windowsLoaderSha256": win_bootmgfw_sha,
    }
    raw = canonical_json(doc)
    env_path.write_bytes(raw)
    _run(
        [
            "openssl",
            "pkeyutl",
            "-sign",
            "-inkey",
            str(priv),
            "-rawin",
            "-in",
            str(env_path),
            "-out",
            str(sig_path),
        ]
    )
    plan_sha = hashlib.sha256(raw).hexdigest()
    key_sha = hashlib.sha256(pub.read_bytes()).hexdigest()
    boot_args = render_boot_args(
        run_id=run_id,
        boot_nonce=boot_nonce,
        plan_sha256=plan_sha,
        signer_sha256=key_sha,
    )
    return {
        "envelope": str(env_path),
        "sig": str(sig_path),
        "pub": str(pub),
        "boot_args": boot_args,
    }


def _create_disposable_target(work: Path, iso_sha256: str) -> dict:
    raw_disk = work / "target.raw"
    qcow2_disk = work / "target.qcow2"
    gib = 1024**3
    disk_bytes = 30 * gib
    _run(["truncate", "-s", str(disk_bytes), str(raw_disk)])
    _run(
        [
            "sgdisk",
            "--zap-all",
            "--new=1:2048:+256M",
            "--typecode=1:EF00",
            "--change-name=1:ESP",
            "--new=2:526336:+1G",
            "--typecode=2:0700",
            "--change-name=2:Windows",
            "--new=3:2623488:+64M",
            "--typecode=3:0700",
            "--change-name=3:WinRE",
            "--new=4:2754560:+26G",
            "--typecode=4:8300",
            "--change-name=4:GASLUX_CACHYOS",
            str(raw_disk),
        ]
    )
    sgdisk_info = _run(["sgdisk", "-p", str(raw_disk)], capture=True).stdout
    m = re.search(r"Disk identifier \(GUID\):\s*([0-9A-Fa-f-]+)", sgdisk_info)
    if not m:
        _die("Cannot read GPT disk GUID")
    disk_guid = m.group(1).lower()
    extents = _read_part_extents_bytes(raw_disk)
    esp_off, esp_sz = extents["1"]

    loop_dev = _run(["sudo", "losetup", "-fP", "--show", str(raw_disk)], capture=True).stdout.strip()
    try:
        _run(["sudo", "udevadm", "settle"])
        p1, p2, p3, p4 = f"{loop_dev}p1", f"{loop_dev}p2", f"{loop_dev}p3", f"{loop_dev}p4"
        _run(["sudo", "mkfs.vfat", "-F", "32", "-n", "ESP", p1])
        _run(["sudo", "mkfs.ntfs", "-F", "-Q", "-L", "Windows", p2])
        _run(["sudo", "mkfs.ntfs", "-F", "-Q", "-L", "WinRE", p3])
        _run(["sudo", "mkfs.ext4", "-F", "-L", "GASLUX_CACHYOS", p4])

        esp_uuid = _run(["sudo", "blkid", "-s", "UUID", "-o", "value", p1], capture=True).stdout.strip().upper()
        esp_partuuid = _run(["sudo", "blkid", "-s", "PARTUUID", "-o", "value", p1], capture=True).stdout.strip().lower()
        root_uuid = _run(["sudo", "blkid", "-s", "UUID", "-o", "value", p4], capture=True).stdout.strip().lower()

        mnt = work / "mnt"
        mnt.mkdir(parents=True, exist_ok=True)
        _run(["sudo", "mount", p1, str(mnt)])
        try:
            _run(["sudo", "mkdir", "-p", str(mnt / "EFI/Microsoft/Boot")])
            bm = mnt / "EFI/Microsoft/Boot/bootmgfw.efi"
            bcd = mnt / "EFI/Microsoft/Boot/BCD"
            _run(["sudo", "bash", "-c", f"printf 'MZ_SYNTHETIC_BOOTMGFW' > '{bm}'"])
            _run(["sudo", "bash", "-c", f"printf 'SYNTHETIC_BCD' > '{bcd}'"])
            win_bootmgfw_sha = _sha256_file(bm)
            win_bcd_sha = _sha256_file(bcd)
        finally:
            _run(["sudo", "umount", str(mnt)])

        _run(["sudo", "mount", "-t", "ntfs-3g", p2, str(mnt)])
        try:
            _run(["sudo", "mkdir", "-p", str(mnt / "Windows/System32/config")])
            sys_f = mnt / "Windows/System32/config/SYSTEM"
            can_f = mnt / "Windows/gaslux-canary.txt"
            _run(["sudo", "bash", "-c", f"printf 'GASLUX_SYNTHETIC_SYSTEM_HIVE_V1' > '{sys_f}'"])
            _run(["sudo", "bash", "-c", f"printf 'GASLUX_CACHYOS_WINDOWS_CANARY_V1' > '{can_f}'"])
            win_system_sha = _sha256_file(sys_f)
            win_canary_sha = _sha256_file(can_f)
        finally:
            _run(["sudo", "umount", str(mnt)])

        _run(["sudo", "mount", "-t", "ntfs-3g", p3, str(mnt)])
        try:
            _run(["sudo", "mkdir", "-p", str(mnt / "Recovery/WindowsRE")])
            winre_f = mnt / "Recovery/WindowsRE/winre.wim"
            _run(["sudo", "bash", "-c", f"printf 'GASLUX_SYNTHETIC_WINRE_WIM_V1' > '{winre_f}'"])
            winre_sha = _sha256_file(winre_f)
        finally:
            _run(["sudo", "umount", str(mnt)])
    finally:
        _run(["sudo", "losetup", "-d", loop_dev])

    _run(["qemu-img", "convert", "-f", "raw", "-O", "qcow2", str(raw_disk), str(qcow2_disk)])
    raw_disk.unlink()

    run_id = "c4" * 16
    plan_id = "d5" * 16
    plan = {
        "schemaVersion": 1,
        "planId": plan_id,
        "runtime": {
            "recoveryRunId": run_id,
            "secureBootEnabled": False,
        },
        "distribution": {
            "id": "cachyos",
            "isoSha256": iso_sha256,
        },
        "disk": {
            "partitionTableId": f"gpt:{disk_guid}",
            "boot": {
                "number": 1,
                "offsetBytes": esp_off,
                "sizeBytes": esp_sz,
                "partuuid": esp_partuuid,
                "uuid": esp_uuid,
            },
        },
    }
    state = {
        "planId": plan_id,
        "status": "running",
        "activeStep": "live.distribution-extracted",
        "completedSteps": [],
    }
    return {
        "qcow2": qcow2_disk,
        "disk_guid": disk_guid,
        "esp_uuid": esp_uuid,
        "esp_partuuid": esp_partuuid,
        "root_uuid": root_uuid,
        "run_id": run_id,
        "plan": plan,
        "state": state,
        "extents": extents,
        "win_bootmgfw_sha": win_bootmgfw_sha,
        "win_bcd_sha": win_bcd_sha,
        "win_system_sha": win_system_sha,
        "win_canary_sha": win_canary_sha,
        "winre_sha": winre_sha,
    }


def _create_seed_and_live_efi(
    work: Path,
    *,
    disk_info: dict,
    handoff: dict[str, str],
    kernel_path: str,
    initrd_path: str,
    iso_label: str,
    password_hash: str,
) -> tuple[Path, Path]:
    seed_img = work / "seed.img"
    _run(["truncate", "-s", "32M", str(seed_img)])
    _run(["mkfs.vfat", "-F", "32", "-n", "GASLUXSEED", str(seed_img)])
    _run(["mmd", "-i", str(seed_img), "::/live", "::/handoff", "::/scripts"])
    for item in sorted(ASSETS_LIVE.iterdir()):
        if item.is_file():
            _run(["mcopy", "-i", str(seed_img), str(item), f"::/live/{item.name}"])

    plan_file = work / "installation-plan.json"
    state_file = work / "installation-state.json"
    plan_file.write_text(json.dumps(disk_info["plan"], indent=2), encoding="utf-8")
    state_file.write_text(json.dumps(disk_info["state"], indent=2), encoding="utf-8")
    _run(["mcopy", "-i", str(seed_img), str(plan_file), "::/handoff/installation-plan.json"])
    _run(["mcopy", "-i", str(seed_img), str(state_file), "::/handoff/installation-state.json"])
    _run(["mcopy", "-i", str(seed_img), handoff["envelope"], "::/handoff/envelope.json"])
    _run(["mcopy", "-i", str(seed_img), handoff["sig"], "::/handoff/envelope.sig"])
    _run(["mcopy", "-i", str(seed_img), handoff["pub"], "::/handoff/signer.pub"])

    scripts_dir = work / "guest-scripts"
    scripts_dir.mkdir(parents=True, exist_ok=True)
    run_id = disk_info["run_id"]
    root_uuid = disk_info["root_uuid"]

    p1 = scripts_dir / "phase1-install.sh"
    p1.write_text(
        "#!/bin/bash\n"
        "set -Eeuo pipefail\n"
        "export GASLUX_LIB_DIR=/usr/local/lib/libertix\n"
        "mkdir -p \"$GASLUX_LIB_DIR\" /run/gaslux-state\n"
        "cp -rf /mnt/seed/live/* \"$GASLUX_LIB_DIR/\"\n"
        "chmod +x \"$GASLUX_LIB_DIR\"/*.sh \"$GASLUX_LIB_DIR\"/*.py\n"
        "cp /mnt/seed/handoff/installation-plan.json /run/gaslux-state/installation-plan.json\n"
        "cp /mnt/seed/handoff/installation-state.json /run/gaslux-state/installation-state.json\n"
        "export INSTALLATION_PLAN_PATH=/run/gaslux-state/installation-plan.json\n"
        "export INSTALLATION_STATE_PATH=/run/gaslux-state/installation-state.json\n"
        "export GASLUX_CACHYOS_HANDOFF_ENVELOPE=/mnt/seed/handoff/envelope.json\n"
        "export GASLUX_CACHYOS_HANDOFF_SIG=/mnt/seed/handoff/envelope.sig\n"
        "export GASLUX_CACHYOS_HANDOFF_PUBKEY=/mnt/seed/handoff/signer.pub\n"
        "export GASLUX_DISPOSABLE_VM=I_ACCEPT_DISPOSABLE_VM_ONLY\n"
        "export GASLUX_CACHYOS_SBCTL_ENROLLMENT_AUTHORIZATION=I_AUTHORIZE_CACHYOS_SBCTL_ENROLLMENT\n"
        "export GASLUX_CACHYOS_SERIAL_CONSOLE=1\n"
        "echo '=== CACHYOS PACMAN SIGLEVELS (RAW LIVE ISO) ==='\n"
        "for r in core extra cachyos; do echo \"repo=$r siglevel=$(pacman-conf --repo \"$r\" SigLevel 2>&1 || true)\"; done\n"
        "echo 'Enforcing strict Required DatabaseOptional TrustedOnly SigLevel (never weakening policy)'\n"
        "python3 - <<'PY'\n"
        "from pathlib import Path\n"
        "p = Path('/etc/pacman.conf')\n"
        "out = []\n"
        "for line in p.read_text(encoding='utf-8').splitlines():\n"
        "    if line.lstrip().startswith('SigLevel'):\n"
        "        continue\n"
        "    out.append(line)\n"
        "    if line.strip().startswith('[') and line.strip().endswith(']') and not line.strip().startswith('[#'):\n"
        "        out.append('SigLevel = Required DatabaseOptional TrustedOnly')\n"
        "p.write_text('\\n'.join(out) + '\\n', encoding='utf-8')\n"
        "PY\n"
        "for r in core extra cachyos; do echo \"repo=$r hardened=$(pacman-conf --repo \"$r\" SigLevel 2>&1 || true)\"; done\n"
        "pacman-key --init\n"
        "pacman-key --populate archlinux cachyos\n"
        "export LIBERTIX_FIRMWARE_MODE=uefi\n"
        "export SECURE_BOOT_ENABLED=false\n"
        f"export RECOVERY_RUN_ID='{run_id}'\n"
        f"export USERNAME='{TEST_USER}'\n"
        f"export COMPUTER_NAME='{TEST_HOSTNAME}'\n"
        f"export SYSTEM_LANG='{TEST_LOCALE}'\n"
        f"export TIMEZONE='{TEST_TIMEZONE}'\n"
        f"export PASSWORD_HASH='{password_hash}'\n"
        "export GRUB_DISPLAY_NAME='CachyOS Desktop 261123'\n"
        "export NEW_PART=\"$(blkid -L GASLUX_CACHYOS)\"\n"
        "export ESP_PART=\"$(blkid -L ESP)\"\n"
        "export WINDOWS_DISK=\"/dev/$(lsblk -dnro PKNAME \"$ESP_PART\" | head -n1)\"\n"
        "mkdir -p /mnt/target\n"
        "mountpoint -q /mnt/target || mount \"$NEW_PART\" /mnt/target\n"
        "run_logged() { echo \"+ $*\"; \"$@\"; }\n"
        "find_esp_partition() { printf '%s\\n' \"$ESP_PART\"; }\n"
        "partition_number() { lsblk -dnro PARTN \"$1\"; }\n"
        "_set_state_step() {\n"
        "  python3 - \"$INSTALLATION_STATE_PATH\" \"$1\" \"$2\" <<'PY'\n"
        "import json, sys\n"
        "p, mode, step = sys.argv[1:]\n"
        "d = json.load(open(p, encoding='utf-8'))\n"
        "if mode == 'start': d['activeStep'] = step\n"
        "else:\n"
        "    if step not in d['completedSteps']: d['completedSteps'].append(step)\n"
        "open(p, 'w', encoding='utf-8').write(json.dumps(d))\n"
        "PY\n"
        "}\n"
        "start_installation_state_step() { _set_state_step start \"$1\"; }\n"
        "complete_installation_state_step() { _set_state_step complete \"$1\"; }\n"
        "source \"$GASLUX_LIB_DIR/gaslux-cachyos-install.sh\"\n"
        "set +e\n"
        "( install_cachyos_target_and_bootloader_or_die )\n"
        "rc=$?\n"
        "set -e\n"
        "if [ \"$rc\" -eq 0 ]; then\n"
        "  curl -fsSL -o /mnt/target/var/tmp/linux-cachyos-old.pkg.tar.zst 'https://archive.cachyos.org/archive/cachyos/linux-cachyos-7.3.7-2-x86_64.pkg.tar.zst'\n"
        "  curl -fsSL -o /mnt/target/var/tmp/linux-cachyos-old.pkg.tar.zst.sig 'https://archive.cachyos.org/archive/cachyos/linux-cachyos-7.3.7-2-x86_64.pkg.tar.zst.sig'\n"
        "  pacman-key --verify /mnt/target/var/tmp/linux-cachyos-old.pkg.tar.zst.sig /mnt/target/var/tmp/linux-cachyos-old.pkg.tar.zst\n"
        "  arch-chroot /mnt/target pacman -U --noconfirm /var/tmp/linux-cachyos-old.pkg.tar.zst\n"
        "  rm -f /mnt/target/var/tmp/linux-cachyos-old.pkg.tar.zst /mnt/target/var/tmp/linux-cachyos-old.pkg.tar.zst.sig\n"
        "  arch-chroot /mnt/target mkinitcpio -P\n"
        "  cp \"$GASLUX_LIB_DIR/gaslux-cachyos-install.sh\" /mnt/target/usr/local/bin/gaslux-cachyos-install.sh\n"
        "  cp \"$GASLUX_LIB_DIR/libertix-uefi-bootentries.py\" /mnt/target/usr/local/bin/libertix-uefi-bootentries.py\n"
        "  chmod +x /mnt/target/usr/local/bin/gaslux-cachyos-install.sh /mnt/target/usr/local/bin/libertix-uefi-bootentries.py\n"
        "  mkdir -p /mnt/target/usr/local/lib/libertix\n"
        "  cp -rf \"$GASLUX_LIB_DIR\"/* /mnt/target/usr/local/lib/libertix/\n"
        "fi\n"
        "echo \"GASLUX_RECEIPT_INSTALL_RC=$rc\"\n"
        "exit \"$rc\"\n",
        encoding="utf-8",
    )
    _run(["mcopy", "-i", str(seed_img), str(p1), "::/scripts/phase1-install.sh"])

    grub_cfg = work / "grub.cfg"
    grub_cfg.write_text(
        "serial --unit=0 --speed=115200 --word=8 --parity=no --stop=1\n"
        "terminal_input serial\n"
        "terminal_output serial\n"
        "set timeout=0\n"
        "set default=0\n"
        "menuentry 'Gaslux CachyOS Archiso Lab' {\n"
        "  insmod iso9660\n"
        "  insmod part_gpt\n"
        "  insmod search_fs_file\n"
        f"  search --no-floppy --file --set=source /{kernel_path}\n"
        f"  linux ($source)/{kernel_path} archisobasedir=arch archisolabel={iso_label} "
        f"copytoram=n {handoff['boot_args']} "
        "console=tty0 console=ttyS0,115200n8 systemd.wants=serial-getty@ttyS0.service\n"
        f"  initrd ($source)/{initrd_path}\n"
        "}\n",
        encoding="utf-8",
    )
    boot_efi = work / "BOOTX64.EFI"
    _run(
        [
            "grub-mkstandalone",
            "--format=x86_64-efi",
            f"--output={boot_efi}",
            f"boot/grub/grub.cfg={grub_cfg}",
        ]
    )
    efi_disk = work / "efi-disk.img"
    efi_part = work / "efi-part.img"
    _run(["truncate", "-s", "256M", str(efi_disk)])
    _run(
        [
            "sgdisk",
            "--zap-all",
            "--new=1:2048:+128M",
            "--typecode=1:EF00",
            "--change-name=1:GASLUX-LAB-ESP",
            str(efi_disk),
        ]
    )
    _run(["truncate", "-s", "128M", str(efi_part)])
    _run(["mkfs.vfat", "-F", "32", "-n", "GASLUXLAB", str(efi_part)])
    _run(["mmd", "-i", str(efi_part), "::/EFI", "::/EFI/BOOT"])
    _run(["mcopy", "-i", str(efi_part), str(boot_efi), "::/EFI/BOOT/BOOTX64.EFI"])
    _run(
        [
            "dd",
            f"if={efi_part}",
            f"of={efi_disk}",
            "bs=512",
            "seek=2048",
            "conv=notrunc",
            "status=none",
        ]
    )
    _ = root_uuid
    return seed_img, efi_disk


def _verify_host_windows_baseline(work: Path, disk_info: dict, *, expect_efi_removed: bool) -> dict:
    raw_verify = work / "verify.raw"
    _run(["qemu-img", "convert", "-f", "qcow2", "-O", "raw", str(disk_info["qcow2"]), str(raw_verify)])
    try:
        extents_after = _read_part_extents_bytes(raw_verify)
        if extents_after != disk_info["extents"]:
            raise LifecycleError(f"GPT extents changed: {disk_info['extents']} != {extents_after}")
        loop_dev = _run(
            ["sudo", "losetup", "-fP", "--show", str(raw_verify)], capture=True
        ).stdout.strip()
        try:
            _run(["sudo", "udevadm", "settle"])
            p1, p2, p3 = f"{loop_dev}p1", f"{loop_dev}p2", f"{loop_dev}p3"
            mnt = work / "verify-mnt"
            mnt.mkdir(parents=True, exist_ok=True)
            _run(["sudo", "mount", "-o", "ro", p1, str(mnt)])
            try:
                bm_sha = _sha256_file(mnt / "EFI/Microsoft/Boot/bootmgfw.efi")
                bcd_sha = _sha256_file(mnt / "EFI/Microsoft/Boot/BCD")
                cachy_dir_exists = (mnt / "EFI/Gaslux-CachyOS").exists()
            finally:
                _run(["sudo", "umount", str(mnt)])

            _run(["sudo", "mount", "-t", "ntfs-3g", "-o", "ro", p2, str(mnt)])
            try:
                sys_sha = _sha256_file(mnt / "Windows/System32/config/SYSTEM")
                can_sha = _sha256_file(mnt / "Windows/gaslux-canary.txt")
            finally:
                _run(["sudo", "umount", str(mnt)])

            _run(["sudo", "mount", "-t", "ntfs-3g", "-o", "ro", p3, str(mnt)])
            try:
                winre_sha = _sha256_file(mnt / "Recovery/WindowsRE/winre.wim")
            finally:
                _run(["sudo", "umount", str(mnt)])
        finally:
            _run(["sudo", "losetup", "-d", loop_dev])
    finally:
        raw_verify.unlink(missing_ok=True)

    checks = {
        "bootmgfw": bm_sha == disk_info["win_bootmgfw_sha"],
        "bcd": bcd_sha == disk_info["win_bcd_sha"],
        "system": sys_sha == disk_info["win_system_sha"],
        "canary": can_sha == disk_info["win_canary_sha"],
        "winre": winre_sha == disk_info["winre_sha"],
        "gptExtents": True,
        "efiDirRemoved": (not cachy_dir_exists) if expect_efi_removed else True,
    }
    if not all(checks.values()):
        raise LifecycleError(f"Host Windows baseline check failed: {checks}")
    return checks


def _start_swtpm(work: Path) -> tuple[subprocess.Popen[str], Path]:
    """Start a disposable software TPM so GRUB's tpm verifier can register."""
    swtpm = shutil.which("swtpm")
    if not swtpm:
        _die("swtpm is required for the CachyOS Secure Boot TPM verifier")
    state_dir = work / "swtpm-state"
    state_dir.mkdir(parents=True, exist_ok=True)
    sock = work / "swtpm-sock"
    sock.unlink(missing_ok=True)
    proc = subprocess.Popen(
        [
            swtpm,
            "socket",
            "--tpm2",
            "--tpmstate",
            f"dir={state_dir}",
            "--ctrl",
            f"type=unixio,path={sock}",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    )
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        if sock.exists():
            return proc, sock
        if proc.poll() is not None:
            err = proc.stderr.read() if proc.stderr else ""
            _die(f"swtpm exited before creating its socket: {err.strip()}")
        time.sleep(0.1)
    proc.terminate()
    _die("Timed out waiting for the CachyOS swtpm socket")


def run_lifecycle(iso_path: Path, expected_sha256: str, evidence_dir: Path) -> dict:
    if str(iso_path).startswith("/dev/") or iso_path.is_symlink() or not iso_path.is_file():
        _die(f"Unsafe ISO path: {iso_path}")
    if not SHA256_RE.fullmatch(expected_sha256):
        _die("Invalid expected SHA-256")
    actual_sha = _sha256_file(iso_path)
    actual_size = iso_path.stat().st_size
    if actual_sha != expected_sha256 or actual_size != CACHYOS_PINNED_ISO_SIZE_BYTES:
        _die(
            f"ISO mismatch: size={actual_size} (expected {CACHYOS_PINNED_ISO_SIZE_BYTES}), "
            f"sha256={actual_sha} (expected {expected_sha256})"
        )

    ovmf_code, ovmf_vars = _find_ovmf()
    kvm_ok = os.access("/dev/kvm", os.R_OK | os.W_OK)
    accel = "kvm" if kvm_ok else "tcg,thread=multi"
    cpu = "host" if kvm_ok else "max"

    work = Path(tempfile.mkdtemp(prefix="gaslux-cachyos-lifecycle-"))
    evidence_dir.mkdir(parents=True, exist_ok=True)
    results: dict = {
        "distributionId": "cachyos",
        "isoName": iso_path.name,
        "isoSha256": actual_sha,
        "isoSizeBytes": actual_size,
        "kvmAccelerated": kvm_ok,
        "phases": {},
    }
    try:
        nvram = work / "nvram.fd"
        shutil.copy2(ovmf_vars, nvram)
        password_hash = _crypt_sha512(TEST_PASSWORD_PLAIN)
        kernel_path, initrd_path, iso_label = _discover_archiso_boot(iso_path, work)
        disk_info = _create_disposable_target(work, actual_sha)
        handoff = _generate_signed_handoff(
            work,
            run_id=disk_info["run_id"],
            iso_sha256=actual_sha,
            iso_size_bytes=actual_size,
            root_uuid=disk_info["root_uuid"],
            disk_guid=disk_info["disk_guid"],
            esp_uuid=disk_info["esp_uuid"],
            win_bootmgfw_sha=disk_info["win_bootmgfw_sha"],
        )
        seed_img, live_efi = _create_seed_and_live_efi(
            work,
            disk_info=disk_info,
            handoff=handoff,
            kernel_path=kernel_path,
            initrd_path=initrd_path,
            iso_label=iso_label,
            password_hash=password_hash,
        )
        qcow2 = disk_info["qcow2"]
        swtpm_proc = None
        swtpm_args: list[str] = []

        # PHASE 1: Authenticated Archiso live boot + native pacstrap install
        p1_cmd = [
            "qemu-system-x86_64",
            "-machine", "q35",
            "-accel", accel,
            "-cpu", cpu,
            "-smp", "4" if kvm_ok else "2",
            "-m", "4096",
            "-display", "none",
            "-monitor", "none",
            "-no-reboot",
            "-netdev", "user,id=net0",
            "-device", "virtio-net-pci,netdev=net0",
            "-drive", f"if=pflash,format=raw,readonly=on,file={ovmf_code}",
            "-drive", f"if=pflash,format=raw,file={nvram}",
            "-drive", f"if=none,id=targetdisk,file={qcow2},format=qcow2",
            "-device", "virtio-blk-pci,drive=targetdisk,bootindex=3",
            "-drive", f"if=none,id=liveefi,file={live_efi},format=raw,readonly=on",
            "-device", "virtio-blk-pci,drive=liveefi,bootindex=1",
            "-drive", f"if=none,id=labiso,file={iso_path},format=raw,readonly=on",
            "-device", "virtio-blk-pci,drive=labiso,bootindex=2",
            "-drive", f"if=none,id=seeddisk,file={seed_img},format=raw,readonly=on",
            "-device", "virtio-blk-pci,drive=seeddisk",
            "-serial", "stdio",
        ]
        p1_log = evidence_dir / "phase1-install.serial.log"
        c1 = SerialConsole(p1_cmd, p1_log)
        try:
            c1.read_until([b"login:"], timeout_s=360 if kvm_ok else 600)
            c1.sendline("root")
            c1.read_until([b"# ", b"Password:"], timeout_s=30)
            c1.clear_buf()
            c1.sendline(
                "mkdir -p /mnt/seed && mount -o ro LABEL=GASLUXSEED /mnt/seed "
                "&& bash /mnt/seed/scripts/phase1-install.sh"
            )
            c1.read_until(
                [b"\nGASLUX_RECEIPT_INSTALL_RC=0", b"\nGASLUX_RECEIPT_INSTALL_RC=1"],
                timeout_s=1500,
            )
            time.sleep(1)
            c1.sendline("sync && poweroff")
            c1.wait_exit(timeout_s=120)
        finally:
            c1.close()
        parse_phase_receipt(p1_log.read_text(errors="replace"), phase="INSTALL")
        results["phases"]["install"] = {"status": "PASS"}

        # PHASE 2 & 3: ISO-free boot + audit + native pacman update + reboot persistence
        swtpm_proc, swtpm_sock = _start_swtpm(work)
        swtpm_args = [
            "-chardev",
            f"socket,id=chrtpm,path={swtpm_sock}",
            "-tpmdev",
            "emulator,id=tpm0,chardev=chrtpm",
            "-device",
            "tpm-tis,tpmdev=tpm0",
        ]
        base_installed_cmd = [
            "qemu-system-x86_64",
            "-machine", "q35",
            "-accel", accel,
            "-cpu", cpu,
            "-smp", "4" if kvm_ok else "2",
            "-m", "4096",
            "-display", "none",
            "-monitor", "none",
            "-no-reboot",
            "-netdev", "user,id=net0",
            "-device", "virtio-net-pci,netdev=net0",
            "-drive", f"if=pflash,format=raw,readonly=on,file={ovmf_code}",
            "-drive", f"if=pflash,format=raw,file={nvram}",
            "-drive", f"if=none,id=targetdisk,file={qcow2},format=qcow2",
            "-device", "virtio-blk-pci,drive=targetdisk,bootindex=1",
            *swtpm_args,
            "-serial", "stdio",
        ]
        p2_log = evidence_dir / "phase2-boot-update.serial.log"
        c2 = SerialConsole(base_installed_cmd, p2_log)
        try:
            c2.read_until([b"login:"], timeout_s=240 if kvm_ok else 480)
            c2.sendline(TEST_USER)
            c2.read_until([b"Password:"], timeout_s=30)
            c2.sendline(TEST_PASSWORD_PLAIN)
            c2.read_until([b"$ ", b"# "], timeout_s=30)
            c2.sendline("sudo -i")
            c2.read_until([b"[sudo] password for", b"root@"], timeout_s=30)
            if b"[sudo] password for" in c2._buf:
                time.sleep(0.5)
                c2.sendline(TEST_PASSWORD_PLAIN)
                c2.read_until([b"root@"], timeout_s=30)
            c2.clear_buf()
            c2.sendline(
                "sb=$(od -An -tu1 -j4 -N1 /sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c); "
                "sm=$(od -An -tu1 -j4 -N1 /sys/firmware/efi/efivars/SetupMode-8be4df61-93ca-11d2-aa0d-00e098032b8c); "
                "echo \"GASLUX_RECEIPT_FIRST_BOOT_OS_ID=$(awk -F= '$1==\"ID\"{gsub(/\"/,\"\",$2);print $2}' /etc/os-release)\"; "
                "echo \"GASLUX_RECEIPT_FIRST_BOOT_KERNEL=$(uname -r)\"; "
                "grep -Eq '^[[:space:]]*\\[cachyos\\][[:space:]]*$' /etc/pacman.conf && echo GASLUX_RECEIPT_FIRST_BOOT_CACHY_REPO=present || echo GASLUX_RECEIPT_FIRST_BOOT_CACHY_REPO=missing; "
                "pacman -Q cachyos-keyring cachyos-mirrorlist cachyos-settings >/dev/null 2>&1 && echo GASLUX_RECEIPT_FIRST_BOOT_CACHY_PKGS=ok || echo GASLUX_RECEIPT_FIRST_BOOT_CACHY_PKGS=missing; "
                "echo \"GASLUX_RECEIPT_FIRST_BOOT_ROOT_SRC=$(findmnt -n -o SOURCE /)\"; "
                "echo \"GASLUX_RECEIPT_FIRST_BOOT_ROOT_FSTYPE=$(findmnt -n -o FSTYPE /)\"; "
                "echo \"GASLUX_RECEIPT_FIRST_BOOT_ROOT_UUID=$(findmnt -n -o UUID /)\"; "
                "echo \"GASLUX_RECEIPT_FIRST_BOOT_BOOT_ID=$(cat /proc/sys/kernel/random/boot_id)\"; "
                "echo \"GASLUX_RECEIPT_FIRST_BOOT_KERNEL=$(uname -r)\"; "
                "echo \"GASLUX_RECEIPT_FIRST_BOOT_SECUREBOOT=$(echo $sb)\"; "
                "echo \"GASLUX_RECEIPT_FIRST_BOOT_SETUPMODE=$(echo $sm)\"; "
                "echo \"GASLUX_RECEIPT_FIRST_BOOT_LOCKDOWN=$(cat /sys/kernel/security/lockdown 2>/dev/null || echo unavailable)\"; "
                "test -f /boot/efi/EFI/Gaslux-CachyOS/grubx64.efi && test -f /boot/efi/EFI/Gaslux-CachyOS/.gaslux-owner && "
                "sbctl verify /boot/efi/EFI/Gaslux-CachyOS/grubx64.efi && "
                "for k in /boot/vmlinuz-*; do sbctl verify \"$k\" || exit 1; done && "
                "test -z \"$(find /var/lib/sbctl \\( -type d -o -type f -name '*.key' \\) -perm /077 -print -quit)\" && "
                "echo GASLUX_RECEIPT_FIRST_BOOT_RC=0"
            )
            c2.read_until([b"\nGASLUX_RECEIPT_FIRST_BOOT_RC=0"], timeout_s=90)
            c2.clear_buf()
            c2.sendline(
                "pacman -Sy --noconfirm >/dev/null && "
                "pkg_name=$(pacman -Qu | awk 'NR==1{first=$1} $1==\"linux-cachyos\"{k=$1} END{if(k)print k; else print first}'); "
                "if [ -z \"$pkg_name\" ]; then "
                "pkg_name=tzdata; "
                "curl -fsSL -o /tmp/tzdata-old.pkg.tar.zst 'https://archive.archlinux.org/packages/t/tzdata/tzdata-2026e-1-x86_64.pkg.tar.zst' && "
                "curl -fsSL -o /tmp/tzdata-old.pkg.tar.zst.sig 'https://archive.archlinux.org/packages/t/tzdata/tzdata-2026e-1-x86_64.pkg.tar.zst.sig' && "
                "pacman-key --verify /tmp/tzdata-old.pkg.tar.zst.sig /tmp/tzdata-old.pkg.tar.zst && "
                "pacman -U --noconfirm /tmp/tzdata-old.pkg.tar.zst && "
                "rm -f /tmp/tzdata-old.pkg.tar.zst /tmp/tzdata-old.pkg.tar.zst.sig; "
                "fi; "
                "pkg_before=$(pacman -Q \"$pkg_name\" 2>/dev/null | awk '{print $2}'); "
                "kernel_before=$(uname -r); "
                "pacman -Syu --noconfirm; "
                "kernel_after=$(uname -r); "
                "sbctl verify /boot/efi/EFI/Gaslux-CachyOS/grubx64.efi; "
                "for k in /boot/vmlinuz-*; do sbctl verify \"$k\"; done; "
                "pkg_after=$(pacman -Q \"$pkg_name\" 2>/dev/null | awk '{print $2}'); "
                "echo \"GASLUX_RECEIPT_UPDATE_PKG_NAME=$pkg_name\"; "
                "echo \"GASLUX_RECEIPT_UPDATE_PKG_BEFORE=$pkg_before\"; "
                "echo \"GASLUX_RECEIPT_UPDATE_PKG_AFTER=$pkg_after\"; "
                "echo \"GASLUX_RECEIPT_UPDATE_KERNEL_BEFORE=$kernel_before\"; "
                "echo \"GASLUX_RECEIPT_UPDATE_KERNEL_AFTER=$kernel_after\"; "
                "if [ -n \"$pkg_before\" ] && [ \"$pkg_before\" != \"none\" ] && [ -n \"$pkg_after\" ] && [ \"$pkg_before\" != \"$pkg_after\" ]; then "
                "echo GASLUX_RECEIPT_UPDATE_RC=0; else echo GASLUX_RECEIPT_UPDATE_RC=1; fi"
            )
            c2.read_until([b"\nGASLUX_RECEIPT_UPDATE_RC=0", b"\nGASLUX_RECEIPT_UPDATE_RC=1"], timeout_s=900)
            time.sleep(1)
            c2.sendline("sync && poweroff")
            c2.wait_exit(timeout_s=120)
        finally:
            c2.close()
        p2_text = p2_log.read_text(errors="replace")
        first_boot = parse_phase_receipt(
            p2_text, phase="FIRST_BOOT", expected_root_uuid=disk_info["root_uuid"]
        )
        if first_boot.get("SECUREBOOT") != "1" or first_boot.get("SETUPMODE") != "0":
            raise LifecycleError(f"CachyOS first boot did not enforce Secure Boot: {first_boot!r}")
        results["phases"]["firstBoot"] = {
            "status": "PASS",
            "bootId": first_boot["BOOT_ID"],
            "osId": first_boot["OS_ID"],
            "kernel": first_boot.get("KERNEL"),
            "secureBoot": first_boot.get("SECUREBOOT"),
            "setupMode": first_boot.get("SETUPMODE"),
            "lockdown": first_boot.get("LOCKDOWN"),
        }
        update_receipt = parse_phase_receipt(p2_text, phase="UPDATE")
        if not update_receipt.get("KERNEL_AFTER"):
            raise LifecycleError("CachyOS update kernel receipt missing")
        upd_pkg_name = update_receipt.get("PKG_NAME", "tzdata")
        if update_receipt["PKG_BEFORE"] in ("", "none") or update_receipt["PKG_BEFORE"] == update_receipt["PKG_AFTER"]:
            raise LifecycleError(f"CachyOS pacman -Syu did not upgrade an existing package: {update_receipt!r}")
        results["phases"]["update"] = {
            "status": "PASS",
            "pkgName": upd_pkg_name,
            "pkgBefore": update_receipt["PKG_BEFORE"],
            "pkgAfter": update_receipt["PKG_AFTER"],
            "kernelBefore": update_receipt.get("KERNEL_BEFORE"),
        }

        # PHASE 4: Post-update reboot persistence + owned EFI/NVRAM rollback
        if swtpm_proc is not None and swtpm_proc.poll() is None:
            swtpm_proc.terminate()
            try:
                swtpm_proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                swtpm_proc.kill()
        swtpm_proc, _ = _start_swtpm(work)
        p3_log = evidence_dir / "phase3-reboot-rollback.serial.log"
        c3 = SerialConsole(base_installed_cmd, p3_log)
        try:
            c3.read_until([b"login:"], timeout_s=240 if kvm_ok else 480)
            c3.sendline(TEST_USER)
            c3.read_until([b"Password:"], timeout_s=30)
            c3.sendline(TEST_PASSWORD_PLAIN)
            c3.read_until([b"$ ", b"# "], timeout_s=30)
            c3.sendline("sudo -i")
            c3.read_until([b"[sudo] password for", b"root@"], timeout_s=30)
            if b"[sudo] password for" in c3._buf:
                time.sleep(0.5)
                c3.sendline(TEST_PASSWORD_PLAIN)
                c3.read_until([b"root@"], timeout_s=30)
            c3.clear_buf()
            c3.sendline(
                "sb=$(od -An -tu1 -j4 -N1 /sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c); "
                "sm=$(od -An -tu1 -j4 -N1 /sys/firmware/efi/efivars/SetupMode-8be4df61-93ca-11d2-aa0d-00e098032b8c); "
                "sbctl verify /boot/efi/EFI/Gaslux-CachyOS/grubx64.efi && "
                "for k in /boot/vmlinuz-*; do sbctl verify \"$k\" || exit 1; done; "
                "echo \"GASLUX_RECEIPT_POST_UPDATE_REBOOT_OS_ID=$(awk -F= '$1==\"ID\"{gsub(/\"/,\"\",$2);print $2}' /etc/os-release)\"; "
                "echo \"GASLUX_RECEIPT_POST_UPDATE_REBOOT_KERNEL=$(uname -r)\"; "
                "grep -Eq '^[[:space:]]*\\[cachyos\\][[:space:]]*$' /etc/pacman.conf && echo GASLUX_RECEIPT_POST_UPDATE_REBOOT_CACHY_REPO=present || echo GASLUX_RECEIPT_POST_UPDATE_REBOOT_CACHY_REPO=missing; "
                "pacman -Q cachyos-keyring cachyos-mirrorlist cachyos-settings >/dev/null 2>&1 && echo GASLUX_RECEIPT_POST_UPDATE_REBOOT_CACHY_PKGS=ok || echo GASLUX_RECEIPT_POST_UPDATE_REBOOT_CACHY_PKGS=missing; "
                f"echo \"GASLUX_RECEIPT_POST_UPDATE_REBOOT_PKG=$(pacman -Q '{upd_pkg_name}' 2>/dev/null | awk '{{print $2}}')\"; "
                "echo \"GASLUX_RECEIPT_POST_UPDATE_REBOOT_ROOT_SRC=$(findmnt -n -o SOURCE /)\"; "
                "echo \"GASLUX_RECEIPT_POST_UPDATE_REBOOT_ROOT_FSTYPE=$(findmnt -n -o FSTYPE /)\"; "
                "echo \"GASLUX_RECEIPT_POST_UPDATE_REBOOT_ROOT_UUID=$(findmnt -n -o UUID /)\"; "
                "echo \"GASLUX_RECEIPT_POST_UPDATE_REBOOT_BOOT_ID=$(cat /proc/sys/kernel/random/boot_id)\"; "
                "echo \"GASLUX_RECEIPT_POST_UPDATE_REBOOT_KERNEL=$(uname -r)\"; "
                "echo \"GASLUX_RECEIPT_POST_UPDATE_REBOOT_SECUREBOOT=$(echo $sb)\"; "
                "echo \"GASLUX_RECEIPT_POST_UPDATE_REBOOT_SETUPMODE=$(echo $sm)\"; "
                "echo GASLUX_RECEIPT_POST_UPDATE_REBOOT_RC=0"
            )
            c3.read_until([b"\nGASLUX_RECEIPT_POST_UPDATE_REBOOT_RC=0"], timeout_s=90)
            c3.clear_buf()
            c3.sendline(
                "ln -sfn / /mnt/target; "
                f"RECOVERY_RUN_ID='{disk_info['run_id']}' GASLUX_LIB_DIR=/usr/local/lib/libertix "
                "bash -c 'run_logged(){ \"$@\"; }; source /usr/local/bin/gaslux-cachyos-install.sh; "
                f"rollback_cachyos_efi_or_die \"{disk_info['run_id']}\"'; "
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
        p3_text = p3_log.read_text(errors="replace")
        post_boot = parse_phase_receipt(
            p3_text,
            phase="POST_UPDATE_REBOOT",
            expected_root_uuid=disk_info["root_uuid"],
            previous_boot_id=first_boot["BOOT_ID"],
        )
        if post_boot.get("SECUREBOOT") != "1" or post_boot.get("SETUPMODE") != "0":
            raise LifecycleError(f"CachyOS post-update boot lost Secure Boot enforcement: {post_boot!r}")
        if post_boot.get("KERNEL") == first_boot.get("KERNEL"):
            raise LifecycleError("CachyOS signed kernel did not change after package update")
        if post_boot.get("PKG") != update_receipt["PKG_AFTER"]:
            raise LifecycleError(
                f"Updated package {upd_pkg_name} did not persist across reboot: "
                f"expected {update_receipt['PKG_AFTER']!r}, got {post_boot.get('PKG')!r}"
            )
        parse_phase_receipt(p3_text, phase="ROLLBACK")
        results["phases"]["postUpdateReboot"] = {
            "status": "PASS",
            "bootId": post_boot["BOOT_ID"],
            "kernel": post_boot.get("KERNEL"),
            "secureBoot": post_boot.get("SECUREBOOT"),
            "setupMode": post_boot.get("SETUPMODE"),
            "pkgName": upd_pkg_name,
            "pkgVersion": post_boot.get("PKG"),
        }
        results["phases"]["rollback"] = {"status": "PASS"}

        results["hostWindowsBaseline"] = _verify_host_windows_baseline(
            work, disk_info, expect_efi_removed=True
        )
        results["status"] = "PASS"
    except Exception as exc:
        results["status"] = "FAIL"
        results["error"] = str(exc)
        raise
    finally:
        if swtpm_proc is not None and swtpm_proc.poll() is None:
            swtpm_proc.terminate()
            try:
                swtpm_proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                swtpm_proc.kill()
        (evidence_dir / "lifecycle-summary.json").write_text(
            json.dumps(results, indent=2), encoding="utf-8"
        )
        shutil.rmtree(work, ignore_errors=True)
    return results


def _bios_lab_common():
    tools_dir = str(Path(__file__).resolve().parent)
    if tools_dir not in sys.path:
        sys.path.insert(0, tools_dir)
    import gaslux_bios_mbr_lab_common as common
    return common


def _read_mbr_sig(raw_disk: Path) -> str:
    return _bios_lab_common().read_mbr_sig(raw_disk)


def _build_canonical_state_to_extract(work: Path, plan_id: str) -> dict:
    return _bios_lab_common().build_canonical_state_to_extract(work, plan_id)


def _create_disposable_bios_target(work: Path, iso_sha256: str) -> dict:
    return _bios_lab_common().create_disposable_bios_target(
        work,
        dist_id="cachyos",
        iso_sha256=iso_sha256,
        root_label="GASLUX_CACHYOS",
        run_id="b4" * 16,
        plan_id="b5" * 16,
        disk_gib=30,
    )


def _generate_signed_bios_handoff(
    work: Path,
    *,
    run_id: str,
    iso_sha256: str,
    iso_size_bytes: int,
    root_uuid: str,
    mbr_sig_hex: str,
    win_bootmgr_sha: str,
    win_bcd_sha: str,
) -> dict[str, str]:
    priv = work / "handoff-bios-ed25519.pem"
    pub = work / "handoff-bios-ed25519.pub"
    env_path = work / "handoff-bios-envelope.json"
    sig_path = work / "handoff-bios-envelope.sig"
    _run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(priv)])
    _run(["openssl", "pkey", "-in", str(priv), "-pubout", "-out", str(pub)])

    boot_nonce = hashlib.sha256(f"{run_id}:bios-nonce".encode()).hexdigest()[:32]
    doc = {
        "schemaVersion": 1,
        "backend": "archiso-cachyos",
        "distribution": "cachyos",
        "runId": run_id,
        "bootNonce": boot_nonce,
        "firmware": "bios",
        "partitionStyle": "mbr",
        "secureBootEnabled": False,
        "bootloader": "grub",
        "isoSha256": iso_sha256,
        "isoSizeBytes": iso_size_bytes,
        "isoStorageUuid": "11111111-2222-4333-8444-555555555555",
        "isoStorageFilesystem": "ext4",
        "isoRelativePath": f"/{CACHYOS_PINNED_ISO_NAME}",
        "rootUuid": root_uuid,
        "targetDiskId": f"mbr:{mbr_sig_hex}",
        "mbrDiskSignature": f"0x{mbr_sig_hex}",
        "windowsBootmgrSha256": win_bootmgr_sha,
        "windowsBcdSha256": win_bcd_sha,
    }
    raw = canonical_json(doc)
    env_path.write_bytes(raw)
    _run(["openssl", "pkeyutl", "-sign", "-inkey", str(priv), "-rawin", "-in", str(env_path), "-out", str(sig_path)])
    plan_sha = hashlib.sha256(raw).hexdigest()
    key_sha = hashlib.sha256(pub.read_bytes()).hexdigest()
    boot_args = render_boot_args(run_id=run_id, boot_nonce=boot_nonce, plan_sha256=plan_sha, signer_sha256=key_sha)
    return {
        "envelope": str(env_path),
        "sig": str(sig_path),
        "pub": str(pub),
        "boot_args": boot_args,
    }


def _create_bios_seed(work: Path, *, disk_info: dict, handoff: dict[str, str], password_hash: str) -> Path:
    seed_img = work / "seed-bios.img"
    _run(["truncate", "-s", "32M", str(seed_img)])
    _run(["mkfs.vfat", "-F", "32", "-n", "GASLUXSEED", str(seed_img)])
    _run(["mmd", "-i", str(seed_img), "::/live", "::/handoff", "::/scripts", "::/schemas"])
    for item in sorted(ASSETS_LIVE.iterdir()):
        if item.is_file():
            _run(["mcopy", "-i", str(seed_img), str(item), f"::/live/{item.name}"])
    schema_file = ASSETS_LIVE.parents[1] / "schemas" / "installation-state.schema.json"
    _run(["mcopy", "-i", str(seed_img), str(schema_file), "::/schemas/installation-state.schema.json"])

    plan_file = work / "installation-plan.json"
    state_file = work / "installation-state.json"
    plan_file.write_text(json.dumps(disk_info["plan"], indent=2), encoding="utf-8")
    state_file.write_text(json.dumps(disk_info["state"], indent=2), encoding="utf-8")
    _run(["mcopy", "-i", str(seed_img), str(plan_file), "::/handoff/installation-plan.json"])
    _run(["mcopy", "-i", str(seed_img), str(state_file), "::/handoff/installation-state.json"])
    _run(["mcopy", "-i", str(seed_img), handoff["envelope"], "::/handoff/envelope.json"])
    _run(["mcopy", "-i", str(seed_img), handoff["sig"], "::/handoff/envelope.sig"])
    _run(["mcopy", "-i", str(seed_img), handoff["pub"], "::/handoff/signer.pub"])

    scripts_dir = work / "guest-bios-scripts"
    scripts_dir.mkdir(parents=True, exist_ok=True)
    p1 = scripts_dir / "phase1-bios-install.sh"
    p1.write_text(
        "#!/bin/bash\n"
        "set -Eeuo pipefail\n"
        "export GASLUX_LIB_DIR=/usr/local/lib/libertix\n"
        "mkdir -p \"$GASLUX_LIB_DIR/schemas\" /run/gaslux-state /run/libertix\n"
        "cp -rf /mnt/seed/live/* \"$GASLUX_LIB_DIR/\"\n"
        "cp -rf /mnt/seed/schemas/* \"$GASLUX_LIB_DIR/schemas/\"\n"
        "chmod +x \"$GASLUX_LIB_DIR\"/*.sh \"$GASLUX_LIB_DIR\"/*.py\n"
        "cp /mnt/seed/handoff/installation-plan.json /run/gaslux-state/installation-plan.json\n"
        "cp /mnt/seed/handoff/installation-state.json /run/gaslux-state/installation-state.json\n"
        "export INSTALLATION_PLAN_PATH=/run/gaslux-state/installation-plan.json\n"
        "export INSTALLATION_STATE_PATH=/run/gaslux-state/installation-state.json\n"
        "export GASLUX_CACHYOS_HANDOFF_ENVELOPE=/mnt/seed/handoff/envelope.json\n"
        "export GASLUX_CACHYOS_HANDOFF_SIG=/mnt/seed/handoff/envelope.sig\n"
        "export GASLUX_CACHYOS_HANDOFF_PUBKEY=/mnt/seed/handoff/signer.pub\n"
        "export GASLUX_DISPOSABLE_VM=I_ACCEPT_DISPOSABLE_VM_ONLY\n"
        "export GASLUX_CACHYOS_SERIAL_CONSOLE=1\n"
        "python3 - <<'PY'\n"
        "from pathlib import Path\n"
        "p = Path('/etc/pacman.conf')\n"
        "out = []\n"
        "for line in p.read_text(encoding='utf-8').splitlines():\n"
        "    if line.lstrip().startswith('SigLevel'): continue\n"
        "    out.append(line)\n"
        "    if line.strip().startswith('[') and line.strip().endswith(']') and not line.strip().startswith('[#'):\n"
        "        out.append('SigLevel = Required DatabaseOptional TrustedOnly')\n"
        "p.write_text('\\n'.join(out) + '\\n', encoding='utf-8')\n"
        "PY\n"
        "pacman-key --init\n"
        "pacman-key --populate archlinux cachyos\n"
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
        f"export SYSTEM_LANG='{TEST_LOCALE}'\n"
        f"export TIMEZONE='{TEST_TIMEZONE}'\n"
        f"export PASSWORD_HASH='{password_hash}'\n"
        "export GRUB_DISPLAY_NAME='CachyOS Desktop 261123 BIOS'\n"
        "export NEW_PART=\"$(blkid -L GASLUX_CACHYOS)\"\n"
        "export WINDOWS_PART=\"$(blkid -L Windows)\"\n"
        "export WINDOWS_DISK=\"/dev/$(lsblk -dnro PKNAME \"$WINDOWS_PART\" | head -n1)\"\n"
        "export DISK=\"$WINDOWS_DISK\"\n"
        "mkdir -p /mnt/target\n"
        "mountpoint -q /mnt/target || mount \"$NEW_PART\" /mnt/target\n"
        "run_logged() { echo \"+ $*\"; \"$@\"; }\n"
        "partition_number() { lsblk -dnro PARTN \"$1\"; }\n"
        "windows_path_to_relative() { local p=\"${1#*:}\"; p=\"${p//\\\\//}\"; printf '%s\\n' \"${p#/}\"; }\n"
        "_set_state_step() {\n"
        "  python3 - \"$INSTALLATION_STATE_PATH\" \"$1\" \"$2\" <<'PY'\n"
        "import json, sys\n"
        "p, mode, step = sys.argv[1:]\n"
        "d = json.load(open(p, encoding='utf-8'))\n"
        "if mode == 'start': d['activeStep'] = step\n"
        "else:\n"
        "    if step not in d['completedSteps']: d['completedSteps'].append(step)\n"
        "open(p, 'w', encoding='utf-8').write(json.dumps(d))\n"
        "PY\n"
        "}\n"
        "start_installation_state_step() { _set_state_step start \"$1\"; }\n"
        "complete_installation_state_step() { _set_state_step complete \"$1\"; }\n"
        "source \"$GASLUX_LIB_DIR/libertix-storage-common.sh\"\n"
        "source \"$GASLUX_LIB_DIR/libertix-rollback-common.sh\"\n"
        "source \"$GASLUX_LIB_DIR/libertix-live-context.sh\"\n"
        "source \"$GASLUX_LIB_DIR/gaslux-cachyos-install.sh\"\n"
        "set +e\n"
        "( install_cachyos_bios_mbr_target_and_bootloader_or_die )\n"
        "rc=$?\n"
        "set -e\n"
        "if [ \"$rc\" -eq 0 ]; then\n"
        "  mkdir -p /mnt/target/usr/local/lib/libertix\n"
        "  cp -rf \"$GASLUX_LIB_DIR\"/* /mnt/target/usr/local/lib/libertix/\n"
        "  chmod +x /mnt/target/usr/local/lib/libertix/*.sh /mnt/target/usr/local/lib/libertix/*.py\n"
        "  cp /run/gaslux-state/installation-plan.json /mnt/target/usr/local/lib/libertix/\n"
        "  cp /run/gaslux-state/installation-state.json /mnt/target/usr/local/lib/libertix/\n"
        "fi\n"
        "echo \"GASLUX_RECEIPT_INSTALL_RC=$rc\"\n"
        "exit \"$rc\"\n",
        encoding="utf-8",
    )
    _run(["mcopy", "-i", str(seed_img), str(p1), "::/scripts/phase1-bios-install.sh"])
    return seed_img


def _verify_host_windows_bios_baseline(work: Path, disk_info: dict) -> dict:
    return _bios_lab_common().verify_host_windows_bios_baseline(work, disk_info)


def run_bios_lifecycle(iso_path: Path, expected_sha256: str, evidence_dir: Path) -> dict:
    if str(iso_path).startswith("/dev/") or iso_path.is_symlink() or not iso_path.is_file():
        _die(f"Unsafe ISO path: {iso_path}")
    if not SHA256_RE.fullmatch(expected_sha256):
        _die("Invalid expected SHA-256")
    actual_sha = _sha256_file(iso_path)
    actual_size = iso_path.stat().st_size
    if actual_sha != expected_sha256 or actual_size != CACHYOS_PINNED_ISO_SIZE_BYTES:
        _die(
            f"ISO mismatch: size={actual_size} (expected {CACHYOS_PINNED_ISO_SIZE_BYTES}), "
            f"sha256={actual_sha} (expected {expected_sha256})"
        )

    kvm_ok = os.access("/dev/kvm", os.R_OK | os.W_OK)
    accel = "kvm" if kvm_ok else "tcg,thread=multi"
    cpu = "host" if kvm_ok else "max"
    work = Path(tempfile.mkdtemp(prefix="gaslux-cachyos-bios-lifecycle-"))
    evidence_dir.mkdir(parents=True, exist_ok=True)
    results: dict = {
        "distributionId": "cachyos",
        "firmware": "bios",
        "partitionStyle": "mbr",
        "isoName": iso_path.name,
        "isoSha256": actual_sha,
        "isoSizeBytes": actual_size,
        "kvmAccelerated": kvm_ok,
        "phases": {},
    }
    try:
        password_hash = _crypt_sha512(TEST_PASSWORD_PLAIN)
        kernel_path, initrd_path, iso_label = _discover_archiso_boot(iso_path, work)
        kernel_file = work / "vmlinuz"
        initrd_file = work / "initramfs.img"
        _run(["xorriso", "-osirrox", "on", "-indev", str(iso_path), "-extract", f"/{kernel_path}", str(kernel_file)])
        _run(["xorriso", "-osirrox", "on", "-indev", str(iso_path), "-extract", f"/{initrd_path}", str(initrd_file)])
        import sys as _sys
        tools_dir = str(Path(__file__).resolve().parent)
        if tools_dir not in _sys.path:
            _sys.path.insert(0, tools_dir)
        from gaslux_bios_mbr_lab_common import (
            build_bios_rollback_script,
            build_bios_uninstall_script,
            capture_mbr_and_gap_digests,
            enter_root_and_verify_uid0,
            require_positive_rollback_restored,
            validate_rollback_and_uninstall_evidence,
            verify_host_windows_bios_baseline,
            verify_mbr_and_gap_restored,
            verify_post_uninstall_mbr_bytes,
        )

        disk_info = _create_disposable_bios_target(work, actual_sha)
        pre_raw = work / "pre-install-mbr.raw"
        _run(["qemu-img", "convert", "-f", "qcow2", "-O", "raw", str(disk_info["qcow2"]), str(pre_raw)])
        try:
            mbr_gap_before = capture_mbr_and_gap_digests(pre_raw)
        finally:
            pre_raw.unlink(missing_ok=True)
        handoff = _generate_signed_bios_handoff(
            work,
            run_id=disk_info["run_id"],
            iso_sha256=actual_sha,
            iso_size_bytes=actual_size,
            root_uuid=disk_info["root_uuid"],
            mbr_sig_hex=disk_info["mbr_sig_hex"],
            win_bootmgr_sha=disk_info["win_bootmgr_sha"],
            win_bcd_sha=disk_info["win_bcd_sha"],
        )
        seed_img = _create_bios_seed(work, disk_info=disk_info, handoff=handoff, password_hash=password_hash)
        qcow2 = disk_info["qcow2"]

        # PHASE 1: SeaBIOS Archiso live boot + native BIOS/MBR pacstrap + i386-pc GRUB install
        p1_cmd = [
            "qemu-system-x86_64",
            "-machine", "q35",
            "-accel", accel,
            "-cpu", cpu,
            "-smp", "4" if kvm_ok else "2",
            "-m", "4096",
            "-display", "none",
            "-monitor", "none",
            "-no-reboot",
            "-netdev", "user,id=net0",
            "-device", "virtio-net-pci,netdev=net0",
            "-kernel", str(kernel_file),
            "-initrd", str(initrd_file),
            "-append", (
                f"archisobasedir=arch archisolabel={iso_label} copytoram=n "
                f"{handoff['boot_args']} console=tty0 console=ttyS0,115200n8 "
                "systemd.wants=serial-getty@ttyS0.service"
            ),
            "-drive", f"if=none,id=targetdisk,file={qcow2},format=qcow2",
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
            c1.sendline("root")
            c1.read_until([b"# ", b"Password:"], timeout_s=30)
            c1.clear_buf()
            c1.sendline(
                "mkdir -p /mnt/seed && mount -o ro LABEL=GASLUXSEED /mnt/seed "
                "&& bash /mnt/seed/scripts/phase1-bios-install.sh"
            )
            c1.read_until([b"\nGASLUX_RECEIPT_INSTALL_RC=0", b"\nGASLUX_RECEIPT_INSTALL_RC=1"], timeout_s=1500)
            time.sleep(1)
            c1.sendline("sync && poweroff")
            c1.wait_exit(timeout_s=120)
        finally:
            c1.close()
        parse_phase_receipt(p1_log.read_text(errors="replace"), phase="INSTALL")
        results["phases"]["install"] = {"status": "PASS"}

        # PHASE 2: PURE ISO-FREE, KERNEL-FREE, OVMF-FREE SeaBIOS boot + native pacman -Syu
        installed_cmd = [
            "qemu-system-x86_64",
            "-machine", "q35",
            "-accel", accel,
            "-cpu", cpu,
            "-smp", "4" if kvm_ok else "2",
            "-m", "4096",
            "-display", "none",
            "-monitor", "none",
            "-no-reboot",
            "-netdev", "user,id=net0",
            "-device", "virtio-net-pci,netdev=net0",
            "-drive", f"if=none,id=targetdisk,file={qcow2},format=qcow2",
            "-device", "virtio-blk-pci,drive=targetdisk,bootindex=1",
            "-serial", "stdio",
        ]
        p2_log = evidence_dir / "phase2-bios-first-boot-update.serial.log"
        c2 = SerialConsole(installed_cmd, p2_log)
        try:
            c2.read_until([b"login:"], timeout_s=240 if kvm_ok else 480)
            c2.sendline(TEST_USER)
            c2.read_until([b"Password:"], timeout_s=30)
            c2.sendline(TEST_PASSWORD_PLAIN)
            c2.read_until([b"$ ", b"# "], timeout_s=30)
            c2.sendline("sudo -i")
            c2.read_until([b"[sudo] password for", b"root@"], timeout_s=30)
            if b"[sudo] password for" in c2._buf:
                time.sleep(0.5)
                c2.sendline(TEST_PASSWORD_PLAIN)
                c2.read_until([b"root@"], timeout_s=30)
            c2.clear_buf()
            c2.sendline(
                "test ! -d /sys/firmware/efi && echo GASLUX_RECEIPT_FIRST_BOOT_FW=bios || echo GASLUX_RECEIPT_FIRST_BOOT_FW=uefi; "
                "echo \"GASLUX_RECEIPT_FIRST_BOOT_OS_ID=$(awk -F= '$1==\"ID\"{gsub(/\"/,\"\",$2);print $2}' /etc/os-release)\"; "
                "echo \"GASLUX_RECEIPT_FIRST_BOOT_KERNEL=$(uname -r)\"; "
                "grep -Eq '^[[:space:]]*\\[cachyos\\][[:space:]]*$' /etc/pacman.conf && echo GASLUX_RECEIPT_FIRST_BOOT_CACHY_REPO=present || echo GASLUX_RECEIPT_FIRST_BOOT_CACHY_REPO=missing; "
                "pacman -Q cachyos-keyring cachyos-mirrorlist cachyos-settings >/dev/null 2>&1 && echo GASLUX_RECEIPT_FIRST_BOOT_CACHY_PKGS=ok || echo GASLUX_RECEIPT_FIRST_BOOT_CACHY_PKGS=missing; "
                "echo \"GASLUX_RECEIPT_FIRST_BOOT_ROOT_SRC=$(findmnt -n -o SOURCE /)\"; "
                "echo \"GASLUX_RECEIPT_FIRST_BOOT_ROOT_FSTYPE=$(findmnt -n -o FSTYPE /)\"; "
                "echo \"GASLUX_RECEIPT_FIRST_BOOT_ROOT_UUID=$(findmnt -n -o UUID /)\"; "
                "echo \"GASLUX_RECEIPT_FIRST_BOOT_BOOT_ID=$(cat /proc/sys/kernel/random/boot_id)\"; "
                "test -f /boot/grub/grub.cfg && test ! -d /sys/firmware/efi && echo GASLUX_RECEIPT_FIRST_BOOT_RC=0"
            )
            c2.read_until([b"\nGASLUX_RECEIPT_FIRST_BOOT_RC=0"], timeout_s=60)
            c2.clear_buf()
            c2.sendline(
                "pacman -Sy --noconfirm >/dev/null && "
                "pkg_name=$(pacman -Qu | awk 'NR==1{print $1}'); "
                "if [ -z \"$pkg_name\" ]; then "
                "pkg_name=tzdata; "
                "curl -fsSL -o /tmp/tzdata-old.pkg.tar.zst 'https://archive.archlinux.org/packages/t/tzdata/tzdata-2026e-1-x86_64.pkg.tar.zst' && "
                "curl -fsSL -o /tmp/tzdata-old.pkg.tar.zst.sig 'https://archive.archlinux.org/packages/t/tzdata/tzdata-2026e-1-x86_64.pkg.tar.zst.sig' && "
                "pacman-key --verify /tmp/tzdata-old.pkg.tar.zst.sig /tmp/tzdata-old.pkg.tar.zst && "
                "pacman -U --noconfirm /tmp/tzdata-old.pkg.tar.zst && "
                "rm -f /tmp/tzdata-old.pkg.tar.zst /tmp/tzdata-old.pkg.tar.zst.sig; "
                "fi; "
                "pkg_before=$(pacman -Q \"$pkg_name\" 2>/dev/null | awk '{print $2}'); "
                "pacman -Syu --noconfirm; "
                "pkg_after=$(pacman -Q \"$pkg_name\" 2>/dev/null | awk '{print $2}'); "
                "echo \"GASLUX_RECEIPT_UPDATE_PKG_NAME=$pkg_name\"; "
                "echo \"GASLUX_RECEIPT_UPDATE_PKG_BEFORE=$pkg_before\"; "
                "echo \"GASLUX_RECEIPT_UPDATE_PKG_AFTER=$pkg_after\"; "
                "if [ -n \"$pkg_before\" ] && [ \"$pkg_before\" != \"none\" ] && [ -n \"$pkg_after\" ] && [ \"$pkg_before\" != \"$pkg_after\" ]; then "
                "echo GASLUX_RECEIPT_UPDATE_RC=0; else echo GASLUX_RECEIPT_UPDATE_RC=1; fi"
            )
            c2.read_until([b"\nGASLUX_RECEIPT_UPDATE_RC=0", b"\nGASLUX_RECEIPT_UPDATE_RC=1"], timeout_s=600)
            time.sleep(1)
            c2.sendline("sync && poweroff")
            c2.wait_exit(timeout_s=120)
        finally:
            c2.close()
        p2_text = p2_log.read_text(errors="replace")
        first_boot = parse_phase_receipt(p2_text, phase="FIRST_BOOT", expected_root_uuid=disk_info["root_uuid"])
        if first_boot.get("FW") != "bios":
            raise LifecycleError(f"Expected BIOS firmware on ISO-free SeaBIOS boot, got {first_boot.get('FW')!r}")
        results["phases"]["firstBoot"] = {
            "status": "PASS",
            "firmware": first_boot["FW"],
            "bootId": first_boot["BOOT_ID"],
            "osId": first_boot["OS_ID"],
            "kernel": first_boot.get("KERNEL"),
        }
        update_receipt = parse_phase_receipt(p2_text, phase="UPDATE")
        if update_receipt["PKG_BEFORE"] in ("", "none") or update_receipt["PKG_BEFORE"] == update_receipt["PKG_AFTER"]:
            raise LifecycleError(f"CachyOS BIOS pacman -Syu did not upgrade a package: {update_receipt!r}")
        results["phases"]["update"] = {
            "status": "PASS",
            "pkgName": update_receipt.get("PKG_NAME", "tzdata"),
            "pkgBefore": update_receipt["PKG_BEFORE"],
            "pkgAfter": update_receipt["PKG_AFTER"],
        }

        # PHASE 3: Post-update ISO-free SeaBIOS reboot persistence
        p3_log = evidence_dir / "phase3-bios-reboot.serial.log"
        c3 = SerialConsole(installed_cmd, p3_log)
        try:
            c3.read_until([b"login:"], timeout_s=240 if kvm_ok else 480)
            c3.sendline(TEST_USER)
            c3.read_until([b"Password:"], timeout_s=30)
            c3.sendline(TEST_PASSWORD_PLAIN)
            c3.read_until([b"$ ", b"# "], timeout_s=30)
            enter_root_and_verify_uid0(c3, TEST_PASSWORD_PLAIN)
            c3.clear_buf()
            c3.sendline(
                "test ! -d /sys/firmware/efi && echo GASLUX_RECEIPT_POST_UPDATE_REBOOT_FW=bios || echo GASLUX_RECEIPT_POST_UPDATE_REBOOT_FW=uefi; "
                "echo \"GASLUX_RECEIPT_POST_UPDATE_REBOOT_OS_ID=$(awk -F= '$1==\"ID\"{gsub(/\"/,\"\",$2);print $2}' /etc/os-release)\"; "
                "echo \"GASLUX_RECEIPT_POST_UPDATE_REBOOT_KERNEL=$(uname -r)\"; "
                "grep -Eq '^[[:space:]]*\\[cachyos\\][[:space:]]*$' /etc/pacman.conf && echo GASLUX_RECEIPT_POST_UPDATE_REBOOT_CACHY_REPO=present || echo GASLUX_RECEIPT_POST_UPDATE_REBOOT_CACHY_REPO=missing; "
                "pacman -Q cachyos-keyring cachyos-mirrorlist cachyos-settings >/dev/null 2>&1 && echo GASLUX_RECEIPT_POST_UPDATE_REBOOT_CACHY_PKGS=ok || echo GASLUX_RECEIPT_POST_UPDATE_REBOOT_CACHY_PKGS=missing; "
                "echo \"GASLUX_RECEIPT_POST_UPDATE_REBOOT_ROOT_SRC=$(findmnt -n -o SOURCE /)\"; "
                "echo \"GASLUX_RECEIPT_POST_UPDATE_REBOOT_ROOT_FSTYPE=$(findmnt -n -o FSTYPE /)\"; "
                "echo \"GASLUX_RECEIPT_POST_UPDATE_REBOOT_ROOT_UUID=$(findmnt -n -o UUID /)\"; "
                "echo \"GASLUX_RECEIPT_POST_UPDATE_REBOOT_BOOT_ID=$(cat /proc/sys/kernel/random/boot_id)\"; "
                "test -f /boot/grub/grub.cfg && test ! -d /sys/firmware/efi && echo GASLUX_RECEIPT_POST_UPDATE_REBOOT_RC=0"
            )
            c3.read_until([b"\nGASLUX_RECEIPT_POST_UPDATE_REBOOT_RC=0"], timeout_s=60)
            time.sleep(1)
            c3.sendline("sync && poweroff")
            c3.wait_exit(timeout_s=120)
        finally:
            c3.close()
        reboot_receipt = parse_phase_receipt(
            p3_log.read_text(errors="replace"),
            phase="POST_UPDATE_REBOOT",
            expected_root_uuid=disk_info["root_uuid"],
            previous_boot_id=first_boot["BOOT_ID"],
        )
        if reboot_receipt.get("FW") != "bios":
            raise LifecycleError(f"Expected BIOS firmware on post-update reboot, got {reboot_receipt.get('FW')!r}")
        results["phases"]["postUpdateReboot"] = {
            "status": "PASS",
            "firmware": reboot_receipt["FW"],
            "bootId": reboot_receipt["BOOT_ID"],
            "osId": reboot_receipt["OS_ID"],
            "kernel": reboot_receipt.get("KERNEL"),
        }

        # Phase 4: Cold-boot SeaBIOS live rollback (verify ALL restored bytes BEFORE authorizing uninstall)
        p4_script = work / "phase4-bios-rollback.sh"
        p4_script.write_text(
            build_bios_rollback_script(
                lib_dir_var="CACHYOS_LIB_DIR",
                install_script_name="gaslux-cachyos-install.sh",
                rollback_fn="rollback_cachyos_bios_mbr_or_die",
                root_label="GASLUX_CACHYOS",
                disk_info=disk_info,
                extra_exports="export GASLUX_EXPERIMENTAL_CACHYOS_BACKEND=1\nexport GASLUX_CACHYOS_LAB_VM_WRITE_OPT_IN=1\n",
            ),
            encoding="utf-8",
        )
        _run(["mcopy", "-i", str(seed_img), str(p4_script), "::/scripts/phase4-bios-rollback.sh"])
        p4_log = evidence_dir / "phase4-bios-rollback.serial.log"
        c4 = SerialConsole(p1_cmd, p4_log)
        try:
            c4.read_until([b"login:"], timeout_s=360 if kvm_ok else 600)
            c4.sendline("root")
            c4.read_until([b"# ", b"Password:"], timeout_s=30)
            c4.clear_buf()
            c4.sendline("mkdir -p /mnt/seed && mount -o ro LABEL=GASLUXSEED /mnt/seed && bash /mnt/seed/scripts/phase4-bios-rollback.sh")
            c4.read_until([b"\nGASLUX_RECEIPT_ROLLBACK_RC=0", b"\nGASLUX_RECEIPT_ROLLBACK_RC=1"], timeout_s=600)
            c4.sendline("sync && poweroff")
            c4.wait_exit(timeout_s=120)
        finally:
            c4.close()
        p4_text = p4_log.read_text(errors="replace")
        parse_phase_receipt(p4_text, phase="ROLLBACK")
        require_positive_rollback_restored(p4_text)
        post_rb_raw = work / "post-rollback-pre-uninstall.raw"
        _run(["qemu-img", "convert", "-f", "qcow2", "-O", "raw", str(qcow2), str(post_rb_raw)])
        try:
            gap_checks = verify_mbr_and_gap_restored(post_rb_raw, mbr_gap_before)
        finally:
            post_rb_raw.unlink(missing_ok=True)
        results["phases"]["rollback"] = {"status": "PASS", "mbrGapChecks": gap_checks}

        # Phase 5: Only after RESTORED + host byte verify, remove owned partition 3
        p5_script = work / "phase5-bios-uninstall.sh"
        p5_script.write_text(
            build_bios_uninstall_script(root_label="GASLUX_CACHYOS", disk_info=disk_info, part_num=3),
            encoding="utf-8",
        )
        _run(["mcopy", "-i", str(seed_img), str(p5_script), "::/scripts/phase5-bios-uninstall.sh"])
        p5_log = evidence_dir / "phase5-bios-uninstall.serial.log"
        c5 = SerialConsole(p1_cmd, p5_log)
        try:
            c5.read_until([b"login:"], timeout_s=360 if kvm_ok else 600)
            c5.sendline("root")
            c5.read_until([b"# ", b"Password:"], timeout_s=30)
            c5.clear_buf()
            c5.sendline("mkdir -p /mnt/seed && mount -o ro LABEL=GASLUXSEED /mnt/seed && bash /mnt/seed/scripts/phase5-bios-uninstall.sh")
            c5.read_until([b"\nGASLUX_RECEIPT_UNINSTALL_RC=0", b"\nGASLUX_RECEIPT_UNINSTALL_RC=1"], timeout_s=600)
            c5.sendline("sync && poweroff")
            c5.wait_exit(timeout_s=120)
        finally:
            c5.close()
        un_rec = parse_phase_receipt(p5_log.read_text(errors="replace"), phase="UNINSTALL")
        if un_rec.get("PART_NUM") != "3" or un_rec.get("OWNER") != disk_info["run_id"]:
            raise LifecycleError(f"CachyOS BIOS uninstall receipt mismatch: {un_rec!r}")
        post_un_raw = work / "post-uninstall.raw"
        _run(["qemu-img", "convert", "-f", "qcow2", "-O", "raw", str(qcow2), str(post_un_raw)])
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
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--iso", type=Path, required=True)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--evidence-dir", type=Path, required=True)
    parser.add_argument("--firmware", choices=("uefi", "bios"), default="uefi")
    args = parser.parse_args()
    if args.firmware == "bios":
        res = run_bios_lifecycle(args.iso, args.sha256, args.evidence_dir)
    else:
        res = run_lifecycle(args.iso, args.sha256, args.evidence_dir)
    print(json.dumps(res, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
