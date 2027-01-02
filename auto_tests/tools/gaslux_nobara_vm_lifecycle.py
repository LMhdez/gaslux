#!/usr/bin/env python3
"""Disposable QEMU/KVM lifecycle harness for the Nobara 44 UEFI/GPT backend.

Executes on a strictly disposable sparse QCOW2 disk (34 GiB, 32 GiB target) and
OVMF NVRAM copy:
  1. Real Nobara 44 live boot + Gaslux transactional install (libertix-install-main.sh)
  2. Native ISO-free boot via installed EFI/Libertix/shimx64.efi -> grub2 + target audit
  3. Real dracut + update-grub regeneration, optional dnf check, and reboot (distinct boot_id)
  4. Delegated EFI/NVRAM rollback + Windows canary/SYSTEM SHA-256 preservation

Never touches /dev/* host block devices or production catalogs.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import select
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
ASSETS_LIVE = REPO_ROOT / "assets" / "live"
if str(ASSETS_LIVE) not in sys.path:
    sys.path.insert(0, str(ASSETS_LIVE))

from gaslux_lab_media_probe import ProbeRefusal  # noqa: E402
from gaslux_nobara_calamares_adapter import (  # noqa: E402
    NOBARA_PINNED_ISO_NAME,
    NOBARA_PINNED_ISO_SHA256,
    NOBARA_PINNED_ISO_SIZE_BYTES,
    NOBARA_PINNED_ISO_URL,
    verify_nobara_iso_provenance,
    verify_nobara_package_update_delta,
)

NOBARA_PINNED_SHA256 = NOBARA_PINNED_ISO_SHA256
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
UUID_RE = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")

TEST_USER = "gaslux"
TEST_PASSWORD_PLAIN = "gaslux-lab-pass"
TEST_HOSTNAME = "gaslux-nobara-lab"


class LifecycleReceiptError(RuntimeError):
    """Raised when guest serial receipts are missing, forged, echoed, or invalid."""


def _die(msg: str) -> None:
    raise SystemExit(f"GASLUX_NOBARA_VM_ERROR: {msg}")


def _run(
    cmd: list[str], *, check: bool = True, capture: bool = False
) -> subprocess.CompletedProcess:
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


def build_minimal_bcd_hive() -> bytes:
    """Build an 8192-byte valid binary Windows regf hive for synthetic ESP lab tests.

    Contains root -> Objects -> {9dea862c-5cdd-4e70-acc1-f32b344d4795} -> Elements
    so real libhivex and assets/live/cleanup-bcd-main.py parse and verify it cleanly.
    """
    def _cell(payload: bytes) -> bytes:
        raw_len = 4 + len(payload)
        padded = (raw_len + 7) & ~7
        return struct.pack("<i", -padded) + payload + (b"\x00" * (padded - raw_len))

    def _nk(
        name: str,
        parent_off: int,
        *,
        is_root: bool = False,
        subkey_count: int = 0,
        subkey_list_off: int = 0xFFFFFFFF,
    ) -> bytes:
        name_b = name.encode("ascii")
        flags = 0x002C if is_root else 0x0020
        body = struct.pack(
            "<2sHQIII IIII IIII IIII HH",
            b"nk",
            flags,
            0,
            0,
            parent_off,
            subkey_count,
            0,
            subkey_list_off,
            0xFFFFFFFF,
            0,
            0xFFFFFFFF,
            0xFFFFFFFF,
            0xFFFFFFFF,
            0,
            0,
            0,
            0,
            0,
            len(name_b),
            0,
        )
        return _cell(body + name_b)

    def _lf(entries: list[tuple[int, str]]) -> bytes:
        buf = struct.pack("<2sH", b"lf", len(entries))
        for off, name in entries:
            buf += struct.pack("<I4s", off, name.encode("ascii")[:4].ljust(4, b"\x00"))
        return _cell(buf)

    bootmgr_guid = "{9dea862c-5cdd-4e70-acc1-f32b344d4795}"
    off_root = 0x20
    off_lf_root = off_root + len(_nk("BCD", 0xFFFFFFFF, is_root=True, subkey_count=1, subkey_list_off=0))
    off_objects = off_lf_root + len(_lf([(0, "Objects")]))
    off_lf_objects = off_objects + len(_nk("Objects", off_root, subkey_count=1, subkey_list_off=0))
    off_bootmgr = off_lf_objects + len(_lf([(0, bootmgr_guid)]))
    off_lf_bootmgr = off_bootmgr + len(_nk(bootmgr_guid, off_objects, subkey_count=1, subkey_list_off=0))

    hbin_body = (
        _nk("BCD", 0xFFFFFFFF, is_root=True, subkey_count=1, subkey_list_off=off_lf_root)
        + _lf([(off_objects, "Objects")])
        + _nk("Objects", off_root, subkey_count=1, subkey_list_off=off_lf_objects)
        + _lf([(off_bootmgr, bootmgr_guid)])
        + _nk(bootmgr_guid, off_objects, subkey_count=1, subkey_list_off=off_lf_bootmgr)
        + _lf([(off_lf_bootmgr + len(_lf([(0, "Elements")])), "Elements")])
        + _nk("Elements", off_bootmgr)
    )
    hbin_size = 4096
    free_size = hbin_size - (0x20 + len(hbin_body))
    if free_size < 8:
        raise RuntimeError(f"minimal BCD hbin overflow: free_size={free_size}")
    hbin = (
        struct.pack("<4sIIQQI", b"hbin", 0, hbin_size, 0, 0, 0)
        + hbin_body
        + struct.pack("<i", free_size)
        + (b"\x00" * (free_size - 4))
    )
    hdr = bytearray(4096)
    struct.pack_into("<4sIIQIIIIII", hdr, 0, b"regf", 1, 1, 0, 1, 3, 0, 1, off_root, hbin_size)
    checksum = 0
    for i in range(0, 508, 4):
        checksum ^= struct.unpack_from("<I", hdr, i)[0]
    struct.pack_into("<I", hdr, 508, checksum)
    return bytes(hdr) + hbin


NOBARA_EAC_CA_SHA256 = "97d9ba02b5500536058ec8f34d4b607cabaf81fd5d8f21327e35e29d15863bc2"
NOBARA_SECURE_BOOT_CA_SHA256 = "a36d9c676fed15d645a3d2845fce8b73ab54cc2bdf33bda43705f74068416a2e"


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


def _find_secure_vars() -> Path:
    for candidate in (
        Path("/usr/share/OVMF/OVMF_VARS_4M.ms.fd"),
        Path("/usr/share/OVMF/OVMF_VARS.ms.fd"),
    ):
        if candidate.is_file():
            return candidate
    _die("OVMF Microsoft Secure Boot variable template not installed")
    raise AssertionError("unreachable")


def _enroll_nobara_cas(
    work: Path,
    ca_img: Path,
    secure_vars: Path,
    install_nvram: Path,
    nvram_secure: Path,
    evidence_dir: Path,
) -> dict[str, str]:
    cert_dir = work / "nobara-official-certs"
    cert_dir.mkdir(parents=True, exist_ok=True)
    listed = _run(["mdir", "-b", "-i", str(ca_img), "::/certs"], capture=True, check=False).stdout
    relative = [line.strip() for line in listed.splitlines() if line.strip().startswith("::/certs/")]
    if not relative:
        _die("Official Nobara CA certificates were not exported from the installed target")
    pems: dict[str, Path] = {}
    for idx, rel in enumerate(sorted(set(relative))):
        dest = cert_dir / f"cert-{idx}-{Path(rel).name}"
        _run(["mcopy", "-o", "-i", str(ca_img), rel, str(dest)])
        pem = cert_dir / f"cert-{idx}.pem"
        conv = _run(
            ["openssl", "x509", "-inform", "DER", "-in", str(dest), "-out", str(pem)],
            capture=True,
            check=False,
        )
        if conv.returncode != 0:
            _run(["openssl", "x509", "-in", str(dest), "-out", str(pem)])
        fp = _run(
            ["openssl", "x509", "-in", str(pem), "-noout", "-fingerprint", "-sha256"],
            capture=True,
        ).stdout.split("=", 1)[1].replace(":", "").strip().lower()
        pems[fp] = pem
    required = {NOBARA_EAC_CA_SHA256, NOBARA_SECURE_BOOT_CA_SHA256}
    missing = required - set(pems)
    if missing:
        _die(f"Official Nobara CA fingerprints not found in installed package: missing={sorted(missing)}")
    current = secure_vars
    for idx, (fp, pem) in enumerate(sorted((fp, p) for fp, p in pems.items() if fp in required)):
        out = work / f"nvram-mok-{idx}.fd"
        _run(
            [
                "virt-fw-vars",
                "--input",
                str(current),
                "--output",
                str(out),
                "--add-mok",
                "605dab50-e046-4300-abb6-3dd810dd8b23",
                str(pem),
            ],
            capture=True,
        )
        current = out
    shutil.copy2(current, nvram_secure)
    boot_vars_json = work / "install-boot-vars.json"
    boot_vars_only = work / "install-boot-vars-only.json"
    _run(["virt-fw-vars", "--input", str(install_nvram), "--output-json", str(boot_vars_json)])
    dumped = json.loads(boot_vars_json.read_text(encoding="utf-8"))
    boot_vars_only.write_text(
        json.dumps(
            {
                "version": 2,
                "variables": [
                    var
                    for var in dumped.get("variables", [])
                    if var.get("name") == "BootOrder"
                    or re.fullmatch(r"Boot[0-9A-Fa-f]{4}", str(var.get("name", "")))
                ],
            }
        ),
        encoding="utf-8",
    )
    _run([
        "virt-fw-vars",
        "--input", str(nvram_secure),
        "--set-json", str(boot_vars_only),
        "--output", str(nvram_secure),
    ])
    inspected = _run(
        ["virt-fw-vars", "--input", str(nvram_secure), "--print", "--verbose"],
        capture=True,
    ).stdout
    (evidence_dir / "nobara-mok-vars.txt").write_text(inspected, encoding="utf-8")
    if "Nobara" not in inspected:
        _die("Enrolled OVMF MokList does not contain Nobara certificates")
    return {
        "eacCaSha256": NOBARA_EAC_CA_SHA256,
        "secureBootCaSha256": NOBARA_SECURE_BOOT_CA_SHA256,
        "certificateCount": str(len(pems)),
    }


def _crypt_sha512(password: str) -> str:
    return subprocess.check_output(
        ["openssl", "passwd", "-6", "-salt", "gasluxlab01", password],
        text=True,
    ).strip()


def parse_phase_receipt(
    serial_text: str,
    *,
    phase: str,
    firmware: str = "uefi",
    expected_root_uuid: str | None = None,
    previous_boot_id: str | None = None,
) -> dict[str, str]:
    """Parse strict line-anchored guest receipts, rejecting command echo or live roots."""
    prefix = f"GASLUX_RECEIPT_{phase}_"
    fields: dict[str, str] = {}
    for raw_line in serial_text.splitlines():
        line = raw_line.strip()
        marker_at = line.find(prefix)
        if marker_at < 0:
            continue
        # Reject shell command echo lines; the marker may follow a shell
        # integration escape sequence on the same physical line.
        if any(tok in line[:marker_at] for tok in ("echo ", "printf ", "bash ", "$")):
            continue
        line = line[marker_at:]
        if any(tok in line for tok in ("echo ", "printf ", "bash ", "$", ";", "&&")):
            continue
        if "=" not in line:
            continue
        key, val = line[len(prefix) :].split("=", 1)
        key = key.strip()
        val = val.strip()
        if key in fields:
            raise LifecycleReceiptError(
                f"Phase {phase} contains duplicate receipt key {key!r}: {fields[key]!r} vs {val!r}"
            )
        fields[key] = val

    if fields.get("RC") != "0":
        raise LifecycleReceiptError(
            f"Phase {phase} missing RC=0 receipt (got RC={fields.get('RC')!r})"
        )

    if phase in {"FIRST_BOOT", "POST_UPDATE_REBOOT"}:
        if fields.get("OS_ID") != "nobara":
            raise LifecycleReceiptError(f"Phase {phase} OS_ID={fields.get('OS_ID')!r} != 'nobara'")
        if fields.get("ROOT_FSTYPE") != "ext4":
            raise LifecycleReceiptError(
                f"Phase {phase} ROOT_FSTYPE={fields.get('ROOT_FSTYPE')!r} != 'ext4'"
            )
        root_src = fields.get("ROOT_SRC", "")
        if not root_src.startswith("/dev/") or any(
            bad in root_src for bad in ("loop", "live", "overlay", "mapper/live")
        ):
            raise LifecycleReceiptError(
                f"Phase {phase} running from non-installed root: {root_src!r}"
            )
        root_uuid = fields.get("ROOT_UUID", "")
        if not UUID_RE.fullmatch(root_uuid):
            raise LifecycleReceiptError(f"Phase {phase} invalid ROOT_UUID: {root_uuid!r}")
        if expected_root_uuid is not None and root_uuid != expected_root_uuid:
            raise LifecycleReceiptError(
                f"Phase {phase} ROOT_UUID {root_uuid} != expected {expected_root_uuid}"
            )
        boot_id = fields.get("BOOT_ID", "")
        if not UUID_RE.fullmatch(boot_id):
            raise LifecycleReceiptError(f"Phase {phase} invalid BOOT_ID: {boot_id!r}")
        if previous_boot_id is not None and boot_id == previous_boot_id:
            raise LifecycleReceiptError(
                f"Phase {phase} BOOT_ID {boot_id} did not change across reboot"
            )
    elif phase == "UPDATE":
        status = fields.get("STATUS", "")
        gpg_raw = fields.get("GPG_VERIFIED", "").lower()
        if gpg_raw != "true":
            raise LifecycleReceiptError(
                f"Phase UPDATE missing GPG_VERIFIED=true (got {fields.get('GPG_VERIFIED')!r})"
            )
        changed_raw = fields.get("CHANGED_RPM_COUNT", "")
        if not changed_raw.isdigit() or int(changed_raw) <= 0:
            raise LifecycleReceiptError(
                f"Phase UPDATE CHANGED_RPM_COUNT must be > 0 (got {changed_raw!r})"
            )
        try:
            verify_nobara_package_update_delta(
                update_status=status,
                pkg_before=fields.get("PKG_BEFORE", ""),
                pkg_after=fields.get("PKG_AFTER", ""),
                kernel_before=fields.get("KERNEL_BEFORE", ""),
                kernel_after=fields.get("KERNEL_AFTER", ""),
                gpg_verified=True,
                repo_offline=status in {"SKIPPED_OFFLINE", "FAIL_OFFLINE"},
            )
        except ProbeRefusal as exc:
            raise LifecycleReceiptError(str(exc)) from exc
    elif phase == "ROLLBACK":
        if firmware not in {"uefi", "bios"}:
            raise LifecycleReceiptError(f"Phase ROLLBACK invalid firmware: {firmware!r}")
        if firmware == "uefi":
            if fields.get("BOOTNEXT_CLEARED") != "true":
                raise LifecycleReceiptError(
                    "Phase ROLLBACK missing BOOTNEXT_CLEARED=true "
                    f"(got {fields.get('BOOTNEXT_CLEARED')!r})"
                )
            if fields.get("WIN_BOOT_FIRST") != "true":
                raise LifecycleReceiptError(
                    f"Phase ROLLBACK missing WIN_BOOT_FIRST=true (got {fields.get('WIN_BOOT_FIRST')!r})"
                )

    return fields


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
                if idx == -1:
                    continue
                end = idx + len(pat)
                if b"GASLUX_RECEIPT_" in pat and (pat.endswith(b"=0") or pat.endswith(b"=1")):
                    if end >= len(self.buf) or self.buf[end] not in (0x0D, 0x0A):
                        continue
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
        timed_out = False
        try:
            rc = self.proc.wait(timeout=timeout_s)
        except subprocess.TimeoutExpired:
            timed_out = True
            self.proc.kill()
            rc = self.proc.wait()
        finally:
            if self.proc.stdout is not None:
                rest = self.proc.stdout.read()
                if rest:
                    self.log_fh.write(rest)
            self.log_fh.close()
        if timed_out:
            raise RuntimeError(f"Guest shutdown timed out after {timeout_s}s; process killed")
        if rc != 0:
            raise RuntimeError(f"Guest shutdown exited with nonzero status rc={rc}")
        return rc

    def close(self) -> None:
        if self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait()
        if not self.log_fh.closed:
            self.log_fh.close()


def preflight_runner_environment(work_dir: Path) -> dict[str, object]:
    """Verify host tools, canonical policy/schemas, and runner disk capacity."""
    required_tools = (
        "sgdisk",
        "parted",
        "mkfs.vfat",
        "mkfs.ntfs",
        "mmd",
        "mcopy",
        "grub-mkstandalone",
        "qemu-img",
        "qemu-system-x86_64",
        "openssl",
        "losetup",
        "udevadm",
        "mount.ntfs-3g",
    )
    missing_tools = [tool for tool in required_tools if shutil.which(tool) is None]
    if missing_tools:
        _die(f"Missing required host tools: {', '.join(missing_tools)}")

    required_files = (
        REPO_ROOT / "Scripts" / "config" / "Libertix.InstallationPolicy.json",
        REPO_ROOT / "schemas" / "installation-plan.schema.json",
        REPO_ROOT / "schemas" / "installation-state.schema.json",
        ASSETS_LIVE / "libertix-installation-plan.py",
        ASSETS_LIVE / "libertix-installation-state.py",
        ASSETS_LIVE / "libertix_json_schema.py",
    )
    missing_files = [str(p.relative_to(REPO_ROOT)) for p in required_files if not p.is_file()]
    if missing_files:
        _die(f"Missing required repo assets: {', '.join(missing_files)}")

    free_bytes = shutil.disk_usage(work_dir).free
    min_free_bytes = 16 * (1024**3)
    if free_bytes < min_free_bytes:
        _die(f"Insufficient free disk space in {work_dir}: {free_bytes} < {min_free_bytes}")
    return {"freeBytes": free_bytes, "toolsVerified": len(required_tools)}


def build_disposable_plan_and_state(
    *,
    iso_name: str,
    iso_sha256: str,
    disk_guid: str,
    disk_bytes: int,
    esp_off: int,
    esp_sz: int,
    win_off: int,
    win_orig_sz: int,
    rec_off: int,
    rec_sz: int,
    stg_off: int,
    stg_sz: int,
    final_sz: int,
    plan_id: str = "a1" * 16,
    run_id: str = "b2" * 16,
) -> tuple[dict, dict]:
    """Build the exact disposable VM installation plan and state documents."""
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
            "installerIsoFileName": iso_name,
            "installerIsoUrl": f"https://nobara-images.nobaraproject.org/{iso_name}",
            "installerIsoWindowsPath": (
                f"C:\\ProgramData\\Libertix\\Downloads\\{plan_id}\\{iso_name}"
            ),
            "installerIsoSha256": iso_sha256,
            "liveIsoUrl": f"https://nobara-images.nobaraproject.org/{iso_name}",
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
            "windows": {"number": 2, "offsetBytes": win_off, "sizeBytes": win_orig_sz},
            "boot": {"number": 1, "offsetBytes": esp_off, "sizeBytes": esp_sz},
            "recovery": {"number": 3, "offsetBytes": rec_off, "sizeBytes": rec_sz},
            "installer": {
                "number": 4,
                "offsetBytes": stg_off,
                "finalOffsetBytes": stg_off,
                "resizeMode": "windows-online",
                "finalSizeBytes": final_sz,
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
            "windows.artifacts-verified",
            "windows.recovery-armed",
            "windows.system-volume-shrunk",
            "windows.installer-partition-created",
            "windows.live-media-prepared",
            "windows.temporary-boot-prepared",
        ],
        "compensatedSteps": [],
        "failure": None,
        "updatedAtUtc": "2026-12-23T09:00:00Z",
    }
    return plan, state


def _create_disposable_target_qcow2(
    work: Path,
    iso_path: Path,
    iso_sha256: str,
    password_hash: str,
) -> dict:
    raw_disk = work / "target.raw"
    qcow2_disk = work / "target.qcow2"
    gib = 1024**3
    disk_bytes = 35 * gib
    _run(["truncate", "-s", str(disk_bytes), str(raw_disk)])
    _run(
        [
            "sgdisk",
            "--zap-all",
            "--new=1:2048:+256M",
            "--typecode=1:EF00",
            "--change-name=1:ESP",
            "--new=2:2097152:+1G",
            "--typecode=2:0700",
            "--change-name=2:Windows",
            "--new=3:71303168:+64M",
            "--typecode=3:0700",
            "--change-name=3:WinRE",
            "--new=4:4194304:+8G",
            "--typecode=4:0700",
            "--change-name=4:LIBERTIXSTG",
            str(raw_disk),
        ]
    )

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
    win_off, _win_shrunk_sz = _part_extent(2)
    rec_off, rec_sz = _part_extent(3)
    stg_off, stg_sz = _part_extent(4)
    # Windows was shrunk online from 33 GiB (1 GiB..34 GiB) to 1 GiB, leaving
    # 8 GiB FAT32 staging at 2 GiB that expands to 32 GiB ext4 (2 GiB..34 GiB).
    win_orig_sz = 33 * gib
    final_sz = 32 * gib

    plan_id = "a1" * 16
    run_id = "b2" * 16
    plan, state = build_disposable_plan_and_state(
        iso_name=iso_path.name,
        iso_sha256=iso_sha256,
        disk_guid=disk_guid,
        disk_bytes=disk_bytes,
        esp_off=esp_off,
        esp_sz=esp_sz,
        win_off=win_off,
        win_orig_sz=win_orig_sz,
        rec_off=rec_off,
        rec_sz=rec_sz,
        stg_off=stg_off,
        stg_sz=stg_sz,
        final_sz=final_sz,
        plan_id=plan_id,
        run_id=run_id,
    )

    plan_file = work / "installation-plan.json"
    state_file = work / "installation-state.json"
    plan_file.write_text(json.dumps(plan, indent=2), encoding="utf-8")
    state_file.write_text(json.dumps(state, indent=2), encoding="utf-8")

    env = os.environ.copy()
    env["GASLUX_EXPERIMENTAL_NOBARA_BACKEND"] = "1"
    subprocess.run(
        ["python3", str(ASSETS_LIVE / "libertix-installation-plan.py"), "validate", str(plan_file)],
        check=True,
        env=env,
    )
    subprocess.run(
        [
            "python3",
            str(ASSETS_LIVE / "libertix-installation-state.py"),
            "validate",
            str(state_file),
        ],
        check=True,
    )

    loop_dev = _run(
        ["sudo", "losetup", "-fP", "--show", str(raw_disk)], capture=True
    ).stdout.strip()
    win_system_sha = ""
    win_canary_sha = ""
    win_bootmgfw_sha = ""
    win_bcd_sha = ""
    try:
        _run(["sudo", "udevadm", "settle"])
        p1, p2, p3, p4 = f"{loop_dev}p1", f"{loop_dev}p2", f"{loop_dev}p3", f"{loop_dev}p4"
        _run(["sudo", "mkfs.vfat", "-F", "32", "-n", "ESP", p1])
        _run(["sudo", "mkfs.ntfs", "-F", "-Q", "-L", "Windows", p2])
        _run(["sudo", "mkfs.ntfs", "-F", "-Q", "-L", "WinRE", p3])
        _run(["sudo", "mkfs.vfat", "-F", "32", "-n", "LIBERTIXSTG", p4])

        mnt = work / "mnt"
        mnt.mkdir(parents=True, exist_ok=True)

        _run(["sudo", "mount", p1, str(mnt)])
        try:
            _run(["sudo", "mkdir", "-p", str(mnt / "EFI/Microsoft/Boot")])
            bootmgfw_file = mnt / "EFI/Microsoft/Boot/bootmgfw.efi"
            bcd_file = mnt / "EFI/Microsoft/Boot/BCD"
            _run(["sudo", "bash", "-c", f"printf 'MZ_SYNTHETIC_BOOTMGFW' > '{bootmgfw_file}'"])
            bcd_tmp = work / "minimal-bcd.hiv"
            bcd_tmp.write_bytes(build_minimal_bcd_hive())
            _run(["sudo", "install", "-m", "0644", str(bcd_tmp), str(bcd_file)])
            bcd_tmp.unlink(missing_ok=True)
            win_bootmgfw_sha = _sha256_file(bootmgfw_file)
            win_bcd_sha = _sha256_file(bcd_file)
        finally:
            _run(["sudo", "umount", str(mnt)])

        _run(["sudo", "mount", "-t", "ntfs-3g", p2, str(mnt)])
        try:
            _run(
                [
                    "sudo",
                    "mkdir",
                    "-p",
                    str(mnt / "Windows/System32/config"),
                    str(mnt / "ProgramData/Libertix/Recovery"),
                ]
            )
            sys_file = mnt / "Windows/System32/config/SYSTEM"
            canary_file = mnt / "Windows/gaslux-canary.txt"
            secret_file = mnt / "ProgramData/Libertix/Recovery/account-secret.env"
            _run(["sudo", "bash", "-c", f"printf 'GASLUX_SYNTHETIC_SYSTEM_HIVE_V1' > '{sys_file}'"])
            _run(
                [
                    "sudo",
                    "bash",
                    "-c",
                    f"printf 'GASLUX_NOBARA_WINDOWS_CANARY_V1' > '{canary_file}'",
                ]
            )
            _run(["sudo", "bash", "-c", f"printf '%s\\n' '{password_hash}' > '{secret_file}'"])
            win_system_sha = _sha256_file(sys_file)
            win_canary_sha = _sha256_file(canary_file)
        finally:
            _run(["sudo", "umount", str(mnt)])

        _run(["sudo", "mount", "-t", "ntfs-3g", p3, str(mnt)])
        try:
            _run(["sudo", "mkdir", "-p", str(mnt / "Recovery/WindowsRE")])
            winre_file = mnt / "Recovery/WindowsRE/winre.wim"
            _run(
                [
                    "sudo",
                    "bash",
                    "-c",
                    f"printf 'GASLUX_SYNTHETIC_WINRE_WIM_V1' > '{winre_file}'",
                ]
            )
            winre_wim_sha = _sha256_file(winre_file)
        finally:
            _run(["sudo", "umount", str(mnt)])

        p4_partuuid = (
            _run(
                ["sudo", "blkid", "-s", "PARTUUID", "-o", "value", p4],
                capture=True,
            )
            .stdout.strip()
            .lower()
        )
        if not UUID_RE.fullmatch(p4_partuuid):
            _die(f"Could not read valid partition 4 PARTUUID: {p4_partuuid!r}")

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
        "p4_partuuid": p4_partuuid,
        "win_system_sha": win_system_sha,
        "win_canary_sha": win_canary_sha,
        "win_bootmgfw_sha": win_bootmgfw_sha,
        "win_bcd_sha": win_bcd_sha,
        "winre_wim_sha": winre_wim_sha,
        "extents": {
            "1": (esp_off, esp_sz),
            "2": (win_off, _win_shrunk_sz),
            "3": (rec_off, rec_sz),
            "4_final": (stg_off, final_sz),
        },
    }


def _create_seed_and_live_boot_media(
    work: Path,
    run_id: str,
    win_bootmgfw_sha: str,
) -> tuple[Path, Path]:
    seed_img = work / "seed.img"
    _run(["truncate", "-s", "32M", str(seed_img)])
    _run(["mkfs.vfat", "-F", "32", "-n", "GASLUXSEED", str(seed_img)])
    _run(["mmd", "-i", str(seed_img), "::/live", "::/live/schemas", "::/live/pydeps", "::/scripts"])
    for item in sorted(ASSETS_LIVE.iterdir()):
        if item.is_file():
            _run(["mcopy", "-i", str(seed_img), str(item), f"::/live/{item.name}"])
    for schema_name in ("installation-plan.schema.json", "installation-state.schema.json"):
        schema_path = REPO_ROOT / "schemas" / schema_name
        if schema_path.is_file():
            _run(["mcopy", "-i", str(seed_img), str(schema_path), f"::/live/schemas/{schema_name}"])
    policy_path = REPO_ROOT / "Scripts" / "config" / "Libertix.InstallationPolicy.json"
    if policy_path.is_file():
        _run(
            [
                "mcopy",
                "-i",
                str(seed_img),
                str(policy_path),
                "::/live/Libertix.InstallationPolicy.json",
            ]
        )

    pydeps_dir = work / "pydeps"
    pydeps_dir.mkdir(parents=True, exist_ok=True)
    _run(
        [
            sys.executable,
            "-m",
            "pip",
            "install",
            "--quiet",
            "--target",
            str(pydeps_dir),
            "jsonschema==4.17.3",
        ]
    )
    for entry in sorted(pydeps_dir.iterdir()):
        _run(["mcopy", "-s", "-i", str(seed_img), str(entry), "::/live/pydeps/"])

    scripts_dir = work / "guest-scripts"
    scripts_dir.mkdir(parents=True, exist_ok=True)

    p1_script = scripts_dir / "phase1-install.sh"
    p1_script.write_text(
        "#!/bin/bash\n"
        "set -uo pipefail\n"
        "mkdir -p /usr/local/lib/libertix\n"
        "cp -rf /mnt/seed/live/* /usr/local/lib/libertix/\n"
        "chmod +x /usr/local/lib/libertix/*.sh /usr/local/lib/libertix/*.py\n"
        "if ! python3 -c 'import hivex' 2>/dev/null; then\n"
        "  echo 'GASLUX_NOBARA_LIVE: installing python3-hivex'\n"
        "  for _ in $(seq 1 30); do\n"
        "    dnf -y install python3-hivex && break\n"
        "    sleep 5\n"
        "  done\n"
        "fi\n"
        "if ! python3 -c 'import hivex' 2>/dev/null; then\n"
        "  echo 'GASLUX_NOBARA_ERROR: python3-hivex unavailable in live image'\n"
        "  echo 'GASLUX_RECEIPT_INSTALL_RC=1'\n"
        "  exit 1\n"
        "fi\n"
        'export PYTHONPATH="/usr/local/lib/libertix/pydeps${PYTHONPATH:+:$PYTHONPATH}"\n'
        "mkdir -p /mnt/chk && mount -o ro LABEL=LIBERTIXSTG /mnt/chk && {\n"
        "  GASLUX_EXPERIMENTAL_NOBARA_BACKEND=1 "
        "/usr/local/lib/libertix/libertix-installation-plan.py validate "
        "/mnt/chk/installation-plan.json || true\n"
        "  /usr/local/lib/libertix/libertix-installation-state.py validate "
        "/mnt/chk/installation-state.json || true\n"
        "  umount /mnt/chk\n"
        "}\n"
        "if ! python3 -c 'import hivex' >/dev/null 2>&1; then\n"
        "  dnf -y install --setopt=gpgcheck=1 --setopt=retries=3 --setopt=timeout=60 python3-hivex || {\n"
        "    echo 'ERROR: failed to provision trusted GPG-signed python3-hivex RPM' >&2\n"
        "    echo 'GASLUX_RECEIPT_INSTALL_RC=1'\n"
        "    exit 1\n"
        "  }\n"
        "fi\n"
        "python3 -c 'import hivex; print(\"HIVEX_OK=\" + str(hivex.__file__))' || {\n"
        "  echo 'ERROR: python3-hivex import verification failed' >&2\n"
        "  echo 'GASLUX_RECEIPT_INSTALL_RC=1'\n"
        "  exit 1\n"
        "}\n"
        "GASLUX_EXPERIMENTAL_NOBARA_BACKEND=1 \\\n"
        "GASLUX_NOBARA_LAB_VM_WRITE_OPT_IN=1 \\\n"
        "GASLUX_LAB_SYNTHETIC_ESP=1 \\\n"
        "GASLUX_NOBARA_SERIAL_CONSOLE=1 \\\n"
        "GASLUX_ISO_SOURCE_OVERRIDE=/dev/disk/by-id/virtio-GASLUXISO \\\n"
        "LIBERTIX_FIRMWARE_MODE=uefi \\\n"
        "bash /usr/local/lib/libertix/libertix-install-main.sh\n"
        "rc=$?\n"
        "if [ \"$rc\" -eq 0 ]; then\n"
        "  root_part=$(lsblk -nrpo NAME,FSTYPE | awk '$2==\"ext4\"{print $1; exit}')\n"
        "  if [ -n \"$root_part\" ]; then\n"
        "    mkdir -p /mnt/ca-export\n"
        "    mount -t vfat LABEL=GASLUXCA /mnt/ca-export\n"
        "    mkdir -p /mnt/ca-export/certs\n"
        "    cert_root=/run/rootfsbase\n"
        "    [ -d \"$cert_root/etc\" ] || cert_root=\"\"\n"
        "    if [ -n \"$cert_root\" ]; then\n"
        "      if rpm --root \"$cert_root\" -q nobara-eac >/dev/null 2>&1; then\n"
        '        rpm --root "$cert_root" -ql nobara-eac | grep -Ei \'\\.(der|cer|crt|pem)$\' | while IFS= read -r rel; do\n'
        "          [ -f \"$cert_root$rel\" ] && cp -f \"$cert_root$rel\" \"/mnt/ca-export/certs/$(basename \"$rel\")\" || true\n"
        "        done\n"
        "      fi\n"
        "      find \"$cert_root/etc\" \"$cert_root/usr/share\" \"$cert_root/usr/lib\" -maxdepth 6 -type f \\\n"
        "        \\( -iname '*.der' -o -iname '*.cer' -o -iname '*.crt' -o -iname '*.pem' \\) \\\n"
        "        -ipath '*nobara*' 2>/dev/null | while IFS= read -r cert; do\n"
        "          cp -f \"$cert\" \"/mnt/ca-export/certs/$(basename \"$cert\")\" || true\n"
        "        done\n"
        "      sync\n"
        "    fi\n"
        "  fi\n"
        "fi\n"
        'echo "GASLUX_RECEIPT_INSTALL_RC=$rc"\n'
        'exit "$rc"\n',
        encoding="utf-8",
    )

    p2_script = scripts_dir / "phase2-audit.sh"
    p2_script.write_text(
        "#!/bin/bash\n"
        "set -euo pipefail\n"
        'os_id=$(awk -F= \'$1=="ID"{gsub(/"/,"",$2); print $2}\' /etc/os-release)\n'
        "root_src=$(findmnt -n -o SOURCE /)\n"
        "root_fstype=$(findmnt -n -o FSTYPE /)\n"
        "root_uuid=$(findmnt -n -o UUID /)\n"
        "boot_id=$(cat /proc/sys/kernel/random/boot_id)\n"
        "esp_dev=$(findmnt -n -o SOURCE /boot/efi)\n"
        'esp_uuid=$(blkid -s UUID -o value "$esp_dev")\n'
        "efibootmgr -v\n"
        "test -f /boot/efi/EFI/Libertix/shimx64.efi\n"
        "test -f /boot/efi/EFI/Libertix/grubx64.efi\n"
        "test -f /boot/efi/EFI/Libertix/grub.cfg\n"
        "test -f /boot/efi/EFI/Libertix/.libertix-owner\n"
        "test ! -e /home/liveuser\n"
        "PYTHONPATH=/usr/local/lib/libertix python3 - <<PY\n"
        "from pathlib import Path\n"
        "from gaslux_candidate_target_audit import audit_candidate_target\n"
        "audit_candidate_target(\n"
        "    root=Path('/'), distribution_id='nobara', backend='nobara-calamares',\n"
        f"    run_id='{run_id}', expected_root_uuid='$root_uuid', firmware_layout='uefi/gpt',\n"
        f"    esp_uuid='$esp_uuid', windows_loader_sha256='{win_bootmgfw_sha}'\n"
        ")\n"
        "PY\n"
        "sb=$(od -An -tu1 -j4 -N1 /sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c)\n"
        "sm=$(od -An -tu1 -j4 -N1 /sys/firmware/efi/efivars/SetupMode-8be4df61-93ca-11d2-aa0d-00e098032b8c)\n"
        "kernel=$(uname -r)\n"
        "lockdown=$(cat /sys/kernel/security/lockdown 2>/dev/null || echo unavailable)\n"
        "nobara_enroll_list=$(nobara-eac-enroll --list 2>&1 | tr '\\n' '|' | cut -c1-200 || true)\n"
        'echo "GASLUX_RECEIPT_FIRST_BOOT_OS_ID=$os_id"\n'
        'echo "GASLUX_RECEIPT_FIRST_BOOT_ROOT_SRC=$root_src"\n'
        'echo "GASLUX_RECEIPT_FIRST_BOOT_ROOT_FSTYPE=$root_fstype"\n'
        'echo "GASLUX_RECEIPT_FIRST_BOOT_KERNEL=$kernel"\n'
        'echo "GASLUX_RECEIPT_FIRST_BOOT_SECUREBOOT=$(echo $sb)"\n'
        'echo "GASLUX_RECEIPT_FIRST_BOOT_SETUPMODE=$(echo $sm)"\n'
        'echo "GASLUX_RECEIPT_FIRST_BOOT_LOCKDOWN=$lockdown"\n'
        'echo "GASLUX_RECEIPT_FIRST_BOOT_EAC_ENROLL_LIST=$nobara_enroll_list"\n'
        'echo "GASLUX_RECEIPT_FIRST_BOOT_ROOT_UUID=$root_uuid"\n'
        'echo "GASLUX_RECEIPT_FIRST_BOOT_BOOT_ID=$boot_id"\n'
        'echo "GASLUX_RECEIPT_FIRST_BOOT_RC=0"\n',
        encoding="utf-8",
    )

    p3_script = scripts_dir / "phase3-update.sh"
    p3_script.write_text(
        "#!/bin/bash\n"
        "set -uo pipefail\n"
        "dracut -f && /usr/local/sbin/update-grub\n"
        "regen_rc=$?\n"
        'echo "GASLUX_RECEIPT_REGEN_RC=$regen_rc"\n'
        "update_rc=1\n"
        "update_status='FAIL_OFFLINE'\n"
        "gpg_verified='false'\n"
        "target_pkg=''\n"
        "pkg_before='unknown'\n"
        "pkg_after='unknown'\n"
        "kernel_before=$(rpm -q --last kernel kernel-core 2>/dev/null "
        "| head -n 1 | awk '{print $1}' || true)\n"
        '[ -n "$kernel_before" ] || kernel_before=$(uname -r)\n'
        'kernel_after="$kernel_before"\n'
        "changed_count=0\n"
        "before_tsv=$(mktemp)\n"
        "after_tsv=$(mktemp)\n"
        "avail_out=$(mktemp)\n"
        'trap \'rm -f "$before_tsv" "$after_tsv" "$avail_out"\' EXIT\n'
        "if ! PYTHONPATH=/usr/local/lib/libertix python3 - <<'PY'\n"
        "from pathlib import Path\n"
        "from gaslux_nobara_calamares_adapter import verify_nobara_rpm_gpg_policy\n"
        "verify_nobara_rpm_gpg_policy(Path('/'))\n"
        "PY\n"
        "then\n"
        "  update_status='FAIL_GPG_POLICY'\n"
        "  update_rc=1\n"
        "elif ! rpm -qa --qf '%{NAME}\\t%{NEVRA}\\n' | sort > \"$before_tsv\"; then\n"
        "  update_status='FAIL_RPM_INVENTORY'\n"
        "  update_rc=1\n"
        "elif dnf -q makecache --setopt=gpgcheck=1 --setopt=retries=3 --setopt=timeout=30; then\n"
        "  dnf check-upgrade --setopt=gpgcheck=1 --setopt=retries=3 --setopt=timeout=30 "
        '> "$avail_out" 2>&1\n'
        "  check_rc=$?\n"
        '  if [ "$check_rc" -eq 100 ]; then\n'
        "    for pref in kernel-core kernel tzdata ca-certificates curl bash nobara-release; do\n"
        '      cand=$(awk -v p="$pref" \'$1 ~ "^"p"(\\\\.|$)" {print $1; exit}\' '
        '"$avail_out")\n'
        '      if [ -n "$cand" ]; then\n'
        '        target_pkg="$cand"\n'
        "        break\n"
        "      fi\n"
        "    done\n"
        '    if [ -z "$target_pkg" ]; then\n'
        "      target_pkg=$(awk '/^Obsoleting/{exit} "
        "NF>=3 && $1 !~ /^(Security|Last|Updating|Installed)/ && "
        '$1 ~ /\\.[A-Za-z0-9_]+$/ {print $1; exit}\' "$avail_out")\n'
        "    fi\n"
        '    target_name="${target_pkg%.*}"\n'
        '    [ -n "$target_name" ] || target_name="nobara-release"\n'
        "    pkg_before=$(rpm -q --qf '%{NEVRA}\\n' \"$target_name\" 2>/dev/null "
        "| tail -n 1 || echo unknown)\n"
        "    if dnf -y upgrade --setopt=gpgcheck=1 --setopt=retries=3 --setopt=timeout=60 "
        '"$target_name"; then\n'
        "      gpg_verified='true'\n"
        "      pkg_after=$(rpm -q --qf '%{NEVRA}\\n' \"$target_name\" 2>/dev/null "
        "| tail -n 1 || echo unknown)\n"
        "      kernel_after=$(rpm -q --last kernel kernel-core 2>/dev/null "
        "| head -n 1 | awk '{print $1}' || true)\n"
        '      [ -n "$kernel_after" ] || kernel_after=$(uname -r)\n'
        "      if rpm -qa --qf '%{NAME}\\t%{NEVRA}\\n' | sort > \"$after_tsv\"; then\n"
        '        changed_count=$(comm -13 "$before_tsv" "$after_tsv" | wc -l | tr -d \' \')\n'
        '        if [ "$changed_count" -gt 0 ] && '
        '{ [ "$pkg_after" != "$pkg_before" ] '
        '|| [ "$kernel_after" != "$kernel_before" ]; }; then\n'
        "          update_status='PASS_VERSION_CHANGED'\n"
        "          update_rc=0\n"
        "        else\n"
        "          update_status='FAIL_NO_VERSION_CHANGE'\n"
        "          update_rc=1\n"
        "        fi\n"
        "      else\n"
        "        update_status='FAIL_RPM_INVENTORY'\n"
        "        update_rc=1\n"
        "      fi\n"
        "    else\n"
        "      update_status='FAIL_DNF_ERROR'\n"
        "      update_rc=1\n"
        "    fi\n"
        '  elif [ "$check_rc" -eq 0 ]; then\n'
        "    gpg_verified='true'\n"
        "    target_pkg='nobara-release'\n"
        "    pkg_before=$(rpm -q --qf '%{NEVRA}\\n' nobara-release 2>/dev/null "
        "| tail -n 1 || echo unknown)\n"
        '    pkg_after="$pkg_before"\n'
        "    update_status='FAIL_NO_VERSION_CHANGE'\n"
        "    update_rc=1\n"
        "  else\n"
        '    cat "$avail_out" >&2 || true\n'
        "    update_status='FAIL_DNF_ERROR'\n"
        "    update_rc=1\n"
        "  fi\n"
        "else\n"
        "  update_status='FAIL_OFFLINE'\n"
        "  update_rc=1\n"
        "fi\n"
        'echo "GASLUX_RECEIPT_UPDATE_PKG_NAME=${target_pkg:-none}"\n'
        'echo "GASLUX_RECEIPT_UPDATE_PKG_BEFORE=$pkg_before"\n'
        'echo "GASLUX_RECEIPT_UPDATE_PKG_AFTER=$pkg_after"\n'
        'echo "GASLUX_RECEIPT_UPDATE_KERNEL_BEFORE=$kernel_before"\n'
        'echo "GASLUX_RECEIPT_UPDATE_KERNEL_AFTER=$kernel_after"\n'
        'echo "GASLUX_RECEIPT_UPDATE_CHANGED_RPM_COUNT=$changed_count"\n'
        'echo "GASLUX_RECEIPT_UPDATE_GPG_VERIFIED=$gpg_verified"\n'
        'echo "GASLUX_RECEIPT_UPDATE_STATUS=$update_status"\n'
        'echo "GASLUX_RECEIPT_UPDATE_RC=$update_rc"\n'
        'echo "GASLUX_RECEIPT_PKG_BEFORE=$pkg_before"\n'
        'echo "GASLUX_RECEIPT_PKG_AFTER=$pkg_after"\n'
        'echo "GASLUX_RECEIPT_PKG_UPDATE=$update_status"\n'
        'if [ "$regen_rc" -ne 0 ]; then exit "$regen_rc"; fi\n'
        'exit "$update_rc"\n',
        encoding="utf-8",
    )

    p4_script = scripts_dir / "phase4-reboot-and-rollback.sh"
    p4_script.write_text(
        "#!/bin/bash\n"
        "set -euo pipefail\n"
        'os_id=$(awk -F= \'$1=="ID"{gsub(/"/,"",$2); print $2}\' /etc/os-release)\n'
        "root_src=$(findmnt -n -o SOURCE /)\n"
        "root_fstype=$(findmnt -n -o FSTYPE /)\n"
        "root_uuid=$(findmnt -n -o UUID /)\n"
        "boot_id=$(cat /proc/sys/kernel/random/boot_id)\n"
        "sb=$(od -An -tu1 -j4 -N1 /sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c)\n"
        "sm=$(od -An -tu1 -j4 -N1 /sys/firmware/efi/efivars/SetupMode-8be4df61-93ca-11d2-aa0d-00e098032b8c)\n"
        "kernel=$(uname -r)\n"
        "lockdown=$(cat /sys/kernel/security/lockdown 2>/dev/null || echo unavailable)\n"
        "test -f /boot/efi/EFI/Libertix/grub.cfg\n"
        "test -f /boot/efi/EFI/Libertix/.libertix-owner\n"
        "test -f /.gaslux-stage-owner\n"
        "esp_dev=$(findmnt -n -o SOURCE /boot/efi)\n"
        'esp_pk=$(lsblk -dnro PKNAME "$esp_dev")\n'
        'esp_num=$(cat /sys/class/block/$(basename "$esp_dev")/partition)\n'
        "esp_guid=$(blkid -s PARTUUID -o value \"$esp_dev\" | tr '[:upper:]' '[:lower:]')\n"
        "nvram_before=$(efibootmgr -v)\n"
        'PYTHONPATH=/usr/local/lib/libertix GASLUX_ROOT_UUID="$root_uuid" '
        'GASLUX_ESP_NUM="$esp_num" GASLUX_ESP_GUID="$esp_guid" '
        'GASLUX_NVRAM_TEXT="$nvram_before" python3 - <<PY\n'
        "import os\n"
        "from pathlib import Path\n"
        "from gaslux_nobara_calamares_adapter import plan_nobara_update_persistence\n"
        "plan_nobara_update_persistence(\n"
        "    root_uuid=os.environ['GASLUX_ROOT_UUID'],\n"
        f"    recovery_run_id='{run_id}',\n"
        "    grub_cfg_text=Path('/boot/grub2/grub.cfg').read_text(encoding='utf-8'),\n"
        "    efi_stub_text=Path('/boot/efi/EFI/Libertix/grub.cfg').read_text(encoding='utf-8'),\n"
        "    owner_marker_text=Path('/boot/efi/EFI/Libertix/.libertix-owner')"
        ".read_text(encoding='utf-8'),\n"
        "    nvram_verbose_output=os.environ['GASLUX_NVRAM_TEXT'],\n"
        "    esp_partition_number=int(os.environ['GASLUX_ESP_NUM']),\n"
        "    esp_partition_guid=os.environ['GASLUX_ESP_GUID'],\n"
        ")\n"
        "PY\n"
        'echo "GASLUX_RECEIPT_PERSISTENCE_RC=0"\n'
        'echo "GASLUX_RECEIPT_POST_UPDATE_REBOOT_OS_ID=$os_id"\n'
        'echo "GASLUX_RECEIPT_POST_UPDATE_REBOOT_ROOT_SRC=$root_src"\n'
        'echo "GASLUX_RECEIPT_POST_UPDATE_REBOOT_ROOT_FSTYPE=$root_fstype"\n'
        'echo "GASLUX_RECEIPT_POST_UPDATE_REBOOT_ROOT_UUID=$root_uuid"\n'
        'echo "GASLUX_RECEIPT_POST_UPDATE_REBOOT_BOOT_ID=$boot_id"\n'
        'echo "GASLUX_RECEIPT_POST_UPDATE_REBOOT_KERNEL=$kernel"\n'
        'echo "GASLUX_RECEIPT_POST_UPDATE_REBOOT_SECUREBOOT=$(echo $sb)"\n'
        'echo "GASLUX_RECEIPT_POST_UPDATE_REBOOT_SETUPMODE=$(echo $sm)"\n'
        'echo "GASLUX_RECEIPT_POST_UPDATE_REBOOT_LOCKDOWN=$lockdown"\n'
        'echo "GASLUX_RECEIPT_POST_UPDATE_REBOOT_RC=0"\n'
        "win_bootmgfw_before=$(sha256sum /boot/efi/EFI/Microsoft/Boot/bootmgfw.efi "
        "| awk '{print $1}')\n"
        "win_bcd_before=$(sha256sum /boot/efi/EFI/Microsoft/Boot/BCD | awk '{print $1}')\n"
        "root_owner=$(tr -d '\\r\\n' < /.gaslux-stage-owner)\n"
        'INSTALLATION_PLAN_PATH=/etc/libertix/installation-plan.json DISK="/dev/$esp_pk" '
        'WINDOWS_DISK="/dev/$esp_pk" GASLUX_NOBARA_LAB_VM_WRITE_OPT_IN=1 '
        "PYTHONPATH=/usr/local/lib/libertix bash /usr/local/lib/libertix/gaslux-nobara-efi-adapter.sh \\\n"
        '  --rollback-lab-vm --esp-mount /boot/efi --root-uuid "$root_uuid" \\\n'
        f'  --recovery-run-id {run_id} --esp-num "$esp_num" --esp-guid "$esp_guid"\n'
        "test ! -e /boot/efi/EFI/Libertix\n"
        "test ! -e /boot/efi/EFI/LibertixInstaller\n"
        "win_bootmgfw_after=$(sha256sum /boot/efi/EFI/Microsoft/Boot/bootmgfw.efi "
        "| awk '{print $1}')\n"
        "win_bcd_after=$(sha256sum /boot/efi/EFI/Microsoft/Boot/BCD | awk '{print $1}')\n"
        'test "$win_bootmgfw_after" = "$win_bootmgfw_before"\n'
        'test "$win_bcd_after" = "$win_bcd_before"\n'
        "nvram_after=$(efibootmgr -v)\n"
        "! printf '%s\\n' \"$nvram_after\" | grep -Eq '^BootNext:'\n"
        "first_boot=$(printf '%s\\n' \"$nvram_after\" | awk -F: "
        '\'/^BootOrder:/ {gsub(/[[:space:]]/,"",$2); split($2,a,","); '
        "print toupper(a[1]); exit}')\n"
        "printf '%s\\n' \"$nvram_after\" | "
        'grep -Eqi "^Boot${first_boot}\\*?\\s+Windows Boot Manager"\n'
        'echo "GASLUX_RECEIPT_ROLLBACK_ROOT_OWNER=$root_owner"\n'
        'echo "GASLUX_RECEIPT_ROLLBACK_BOOTNEXT_CLEARED=true"\n'
        'echo "GASLUX_RECEIPT_ROLLBACK_WIN_BOOT_FIRST=true"\n'
        'echo "GASLUX_RECEIPT_ROLLBACK_RC=0"\n',
        encoding="utf-8",
    )

    for s in (p1_script, p2_script, p3_script, p4_script):
        _run(["mcopy", "-i", str(seed_img), str(s), f"::/scripts/{s.name}"])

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
        "  linux ($source)/images/pxeboot/vmlinuz root=live:LABEL=Nobara-44 rd.live.image rd.live.ram=1 ro "
        "console=tty0 console=ttyS0,115200n8 systemd.unit=multi-user.target "
        "systemd.wants=serial-getty@ttyS0.service\n"
        "  initrd ($source)/images/pxeboot/initrd.img\n"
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

    efi_disk = work / "live-efi-disk.img"
    efi_part = work / "live-efi-part.img"
    _run(["truncate", "-s", "128M", str(efi_disk)])
    _run(
        [
            "sgdisk",
            "--zap-all",
            "--new=1:2048:+64M",
            "--typecode=1:EF00",
            "--change-name=1:GASLUXLIVE",
            str(efi_disk),
        ]
    )
    _run(["truncate", "-s", "64M", str(efi_part)])
    _run(["mkfs.vfat", "-F", "32", "-n", "GASLUXLIVE", str(efi_part)])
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
    return seed_img, efi_disk


def _read_part_extents_bytes(image_path: Path) -> dict[str, tuple[int, int]]:
    out = _run(["parted", "-sm", str(image_path), "unit", "B", "print"], capture=True).stdout
    extents: dict[str, tuple[int, int]] = {}
    for line in out.splitlines():
        cols = line.split(":")
        if len(cols) >= 4 and cols[0].isdigit():
            start = int(cols[1].rstrip("B"))
            size = int(cols[3].rstrip("B"))
            extents[cols[0]] = (start, size)
    return extents


def run_lifecycle(iso_path: Path, expected_sha256: str, evidence_dir: Path) -> dict:
    if str(iso_path).startswith("/dev/") or iso_path.is_symlink() or not iso_path.is_file():
        _die(f"Unsafe ISO path: {iso_path}")
    if not SHA256_RE.fullmatch(expected_sha256):
        _die("Invalid expected SHA-256")
    actual_sha = _sha256_file(iso_path)
    if actual_sha != expected_sha256:
        _die(f"ISO SHA-256 mismatch: expected {expected_sha256}, got {actual_sha}")
    try:
        provenance = verify_nobara_iso_provenance(
            iso_name=iso_path.name,
            iso_url=NOBARA_PINNED_ISO_URL,
            size_bytes=iso_path.stat().st_size,
            sha256=actual_sha,
        )
    except ProbeRefusal as exc:
        _die(
            f"ISO provenance check failed (expected {NOBARA_PINNED_ISO_NAME}, "
            f"{NOBARA_PINNED_ISO_SIZE_BYTES} bytes, {NOBARA_PINNED_ISO_SHA256}): {exc}"
        )
        raise AssertionError("unreachable") from exc

    ovmf_code, ovmf_vars = _find_ovmf()
    kvm_ok = os.access("/dev/kvm", os.R_OK | os.W_OK)
    accel = "kvm" if kvm_ok else "tcg,thread=multi"
    cpu = "host" if kvm_ok else "max"

    work = Path(tempfile.mkdtemp(prefix="gaslux-nobara-lifecycle-"))
    evidence_dir.mkdir(parents=True, exist_ok=True)
    preflight_runner_environment(work)
    results: dict = {
        "distributionId": "nobara",
        "isoName": provenance["isoName"],
        "isoSha256": actual_sha,
        "isoSizeBytes": provenance["sizeBytes"],
        "detachedIsoSignatureAvailable": provenance["detachedIsoSignatureAvailable"],
        "kvmAccelerated": kvm_ok,
        "phases": {},
    }

    try:
        secure_vars = _find_secure_vars()
        nvram = work / "nvram-install.fd"
        shutil.copy2(ovmf_vars, nvram)
        nvram_secure = work / "nvram-secure.fd"
        ca_img = work / "ca-export.img"
        _run(["truncate", "-s", "16M", str(ca_img)])
        _run(["mkfs.vfat", "-F", "32", "-n", "GASLUXCA", str(ca_img)])
        password_hash = _crypt_sha512(TEST_PASSWORD_PLAIN)
        disk_info = _create_disposable_target_qcow2(work, iso_path, actual_sha, password_hash)
        seed_img, live_efi_disk = _create_seed_and_live_boot_media(
            work, disk_info["run_id"], disk_info["win_bootmgfw_sha"]
        )
        qcow2 = disk_info["qcow2"]

        # ---------------- PHASE 1: Real Live Boot + Real Gaslux Install ----------------
        p1_cmd = [
            "qemu-system-x86_64",
            "-machine",
            "q35",
            "-accel",
            accel,
            "-cpu",
            cpu,
            "-smp",
            "4" if kvm_ok else "2",
            "-m",
            "13312",
            "-display",
            "none",
            "-monitor",
            "none",
            "-no-reboot",
            "-netdev",
            "user,id=net0",
            "-device",
            "virtio-net-pci,netdev=net0",
            "-drive",
            f"if=pflash,format=raw,readonly=on,file={ovmf_code}",
            "-drive",
            f"if=pflash,format=raw,file={nvram}",
            "-drive",
            f"if=none,id=targetdisk,file={qcow2},format=qcow2",
            "-device",
            "virtio-blk-pci,drive=targetdisk,bootindex=3",
            "-drive",
            f"if=none,id=liveefi,file={live_efi_disk},format=raw,readonly=on",
            "-device",
            "virtio-blk-pci,drive=liveefi,bootindex=1",
            "-drive",
            f"if=none,id=labiso,file={iso_path},format=raw,readonly=on",
            "-device",
            "virtio-blk-pci,drive=labiso,bootindex=2,serial=GASLUXISO",
            "-drive",
            f"if=none,id=seeddisk,file={seed_img},format=raw,readonly=on",
            "-device",
            "virtio-blk-pci,drive=seeddisk",
            "-drive",
            f"if=none,id=caexport,file={ca_img},format=raw",
            "-device",
            "virtio-blk-pci,drive=caexport",
            "-serial",
            "stdio",
        ]
        p1_log = evidence_dir / "phase1-install.serial.log"
        c1 = SerialConsole(p1_cmd, p1_log)
        try:
            c1.read_until([b"localhost-live login:"], timeout_s=300 if kvm_ok else 600)
            c1.sendline("liveuser")
            c1.read_until([b"$ ", b"# ", b"Password:"], timeout_s=30)
            c1.clear_buf()
            c1.sendline("sudo -i")
            c1.read_until([b"# "], timeout_s=30)
            c1.clear_buf()
            c1.sendline(
                "mkdir -p /mnt/seed && mount -o ro LABEL=GASLUXSEED /mnt/seed "
                "&& bash /mnt/seed/scripts/phase1-install.sh"
            )
            c1.read_until([b"GASLUX_RECEIPT_INSTALL_RC="], timeout_s=1200 if kvm_ok else 1800)
            time.sleep(1)
            c1.sendline("sync && poweroff")
            c1.wait_exit(timeout_s=120)
        finally:
            c1.close()
        parse_phase_receipt(p1_log.read_text(errors="replace"), phase="INSTALL")
        results["phases"]["install"] = {"status": "PASS"}
        results["phases"]["officialMokEnrollment"] = _enroll_nobara_cas(
            work, ca_img, secure_vars, nvram, nvram_secure, evidence_dir
        )

        # ---------------- PHASE 2 & 3: Native ISO-Free Boot + Audit + Regen/Update ----------------
        p2_cmd = [
            "qemu-system-x86_64",
            "-machine",
            "q35",
            "-accel",
            accel,
            "-cpu",
            cpu,
            "-smp",
            "4" if kvm_ok else "2",
            "-m",
            "4096",
            "-display",
            "none",
            "-monitor",
            "none",
            "-no-reboot",
            "-netdev",
            "user,id=net0",
            "-device",
            "virtio-net-pci,netdev=net0",
            "-drive",
            f"if=pflash,format=raw,readonly=on,file={ovmf_code}",
            "-drive",
            f"if=pflash,format=raw,file={nvram_secure}",
            "-drive",
            f"if=none,id=targetdisk,file={qcow2},format=qcow2",
            "-device",
            "virtio-blk-pci,drive=targetdisk",
            "-drive",
            f"if=none,id=seeddisk,file={seed_img},format=raw,readonly=on",
            "-device",
            "virtio-blk-pci,drive=seeddisk",
            "-serial",
            "stdio",
        ]
        p2_log = evidence_dir / "phase2-first-boot.serial.log"
        c2 = SerialConsole(p2_cmd, p2_log)
        try:
            c2.read_until([b"login:"], timeout_s=240 if kvm_ok else 480)
            c2.sendline(TEST_USER)
            c2.read_until([b"Password:"], timeout_s=30)
            c2.sendline(TEST_PASSWORD_PLAIN)
            c2.read_until([b"$ ", b"# "], timeout_s=30)
            c2.clear_buf()
            c2.sendline(f"echo '{TEST_PASSWORD_PLAIN}' | sudo -S -v && sudo -i")
            c2.read_until([b"# "], timeout_s=30)
            c2.clear_buf()
            c2.sendline(
                "mkdir -p /mnt/seed && mount -o ro LABEL=GASLUXSEED /mnt/seed "
                "&& bash /mnt/seed/scripts/phase2-audit.sh"
            )
            c2.read_until([b"GASLUX_RECEIPT_FIRST_BOOT_RC="], timeout_s=90)
            time.sleep(0.5)

            c2.clear_buf()
            c2.sendline("bash /mnt/seed/scripts/phase3-update.sh")
            c2.read_until([b"GASLUX_RECEIPT_PKG_UPDATE="], timeout_s=360)
            time.sleep(0.5)
            c2.sendline("sync && poweroff")
            c2.wait_exit(timeout_s=120)
        finally:
            c2.close()

        p2_text = p2_log.read_text(errors="replace")
        p2_receipt = parse_phase_receipt(p2_text, phase="FIRST_BOOT")
        if p2_receipt.get("SECUREBOOT") != "1" or p2_receipt.get("SETUPMODE") != "0":
            raise LifecycleReceiptError(f"Nobara first boot did not enforce Secure Boot: {p2_receipt!r}")
        regen_receipt = parse_phase_receipt(p2_text, phase="REGEN")
        boot_id_1 = p2_receipt["BOOT_ID"]
        root_uuid = p2_receipt["ROOT_UUID"]
        results["phases"]["linux_first_boot"] = {
            "status": "PASS",
            "bootId": boot_id_1,
            "rootUuid": root_uuid,
            "rootSrc": p2_receipt["ROOT_SRC"],
            "kernel": p2_receipt.get("KERNEL"),
            "secureBoot": p2_receipt.get("SECUREBOOT"),
            "setupMode": p2_receipt.get("SETUPMODE"),
            "lockdown": p2_receipt.get("LOCKDOWN"),
        }
        results["phases"]["initramfs_grub_regen"] = {
            "status": "PASS" if regen_receipt["RC"] == "0" else "FAIL"
        }
        try:
            upd_receipt = parse_phase_receipt(p2_text, phase="UPDATE")
            results["phases"]["package_update"] = {
                "status": upd_receipt["STATUS"],
                "packageName": upd_receipt.get("PKG_NAME", ""),
                "packageBefore": upd_receipt.get("PKG_BEFORE", ""),
                "packageAfter": upd_receipt.get("PKG_AFTER", ""),
                "kernelBefore": upd_receipt.get("KERNEL_BEFORE", ""),
                "kernelAfter": upd_receipt.get("KERNEL_AFTER", ""),
                "changedRpmCount": int(upd_receipt.get("CHANGED_RPM_COUNT", "0")),
                "gpgVerified": upd_receipt.get("GPG_VERIFIED") == "true",
            }
        except LifecycleReceiptError as exc:
            results["phases"]["package_update"] = {
                "status": "FAIL",
                "reason": str(exc),
            }

        # ---------------- PHASE 4: Post-Update Reboot + Persistence + EFI Rollback -----------
        p3_log = evidence_dir / "phase3-update-reboot.serial.log"
        c3 = SerialConsole(p2_cmd, p3_log)
        try:
            c3.read_until([b"login:"], timeout_s=240 if kvm_ok else 480)
            c3.sendline(TEST_USER)
            c3.read_until([b"Password:"], timeout_s=30)
            c3.sendline(TEST_PASSWORD_PLAIN)
            c3.read_until([b"$ ", b"# "], timeout_s=30)
            c3.clear_buf()
            c3.sendline(f"echo '{TEST_PASSWORD_PLAIN}' | sudo -S -v && sudo -i")
            c3.read_until([b"# "], timeout_s=30)
            c3.clear_buf()
            c3.sendline(
                "mkdir -p /mnt/seed && mount -o ro LABEL=GASLUXSEED /mnt/seed "
                "&& bash /mnt/seed/scripts/phase4-reboot-and-rollback.sh"
            )
            c3.read_until([b"GASLUX_RECEIPT_ROLLBACK_RC="], timeout_s=120)
            time.sleep(0.5)
            c3.sendline("sync && poweroff")
            c3.wait_exit(timeout_s=120)
        finally:
            c3.close()

        p3_text = p3_log.read_text(errors="replace")
        persistence_receipt = parse_phase_receipt(p3_text, phase="PERSISTENCE")
        p3_receipt = parse_phase_receipt(
            p3_text,
            phase="POST_UPDATE_REBOOT",
            expected_root_uuid=root_uuid,
            previous_boot_id=boot_id_1,
        )
        rb_receipt = parse_phase_receipt(p3_text, phase="ROLLBACK")
        results["phases"]["update_persistence"] = {
            "status": "PASS" if persistence_receipt["RC"] == "0" else "FAIL"
        }
        if p3_receipt.get("SECUREBOOT") != "1" or p3_receipt.get("SETUPMODE") != "0":
            raise LifecycleReceiptError(f"Nobara post-update boot lost Secure Boot enforcement: {p3_receipt!r}")
        results["phases"]["post_update_reboot"] = {
            "status": "PASS",
            "bootId": p3_receipt["BOOT_ID"],
            "kernel": p3_receipt.get("KERNEL"),
            "secureBoot": p3_receipt.get("SECUREBOOT"),
            "setupMode": p3_receipt.get("SETUPMODE"),
            "lockdown": p3_receipt.get("LOCKDOWN"),
        }
        results["phases"]["efi_rollback"] = {
            "status": "PASS" if rb_receipt["RC"] == "0" else "FAIL",
            "bootNextCleared": rb_receipt["BOOTNEXT_CLEARED"] == "true",
            "windowsBootManagerFirst": rb_receipt["WIN_BOOT_FIRST"] == "true",
        }

        # ---------------- PHASE 5: Offline Full Uninstall (root removal + integrity) -----------
        raw_verify = work / "verify.raw"
        try:
            _run(["qemu-img", "convert", "-f", "qcow2", "-O", "raw", str(qcow2), str(raw_verify)])
            extents_before = _read_part_extents_bytes(raw_verify)
            for pnum in ("1", "2", "3"):
                if extents_before.get(pnum) != disk_info["extents"][pnum]:
                    _die(
                        f"Protected partition {pnum} extent changed before uninstall: "
                        f"{extents_before.get(pnum)} != {disk_info['extents'][pnum]}"
                    )
            if extents_before.get("4") != disk_info["extents"]["4_final"]:
                _die(
                    "Linux root partition extent mismatch before uninstall: "
                    f"{extents_before.get('4')} != {disk_info['extents']['4_final']}"
                )

            loop_dev = _run(
                ["sudo", "losetup", "-fP", "--show", str(raw_verify)],
                capture=True,
            ).stdout.strip()
            try:
                _run(["sudo", "udevadm", "settle"])
                p4_partuuid_now = (
                    _run(
                        ["sudo", "blkid", "-s", "PARTUUID", "-o", "value", f"{loop_dev}p4"],
                        capture=True,
                    )
                    .stdout.strip()
                    .lower()
                )
                if p4_partuuid_now != disk_info["p4_partuuid"]:
                    _die(
                        "Partition 4 PARTUUID mismatch before uninstall: "
                        f"{p4_partuuid_now!r} != {disk_info['p4_partuuid']!r}"
                    )
                p4_uuid_now = (
                    _run(
                        ["sudo", "blkid", "-s", "UUID", "-o", "value", f"{loop_dev}p4"],
                        capture=True,
                    )
                    .stdout.strip()
                    .lower()
                )
                if p4_uuid_now != root_uuid.lower():
                    _die(
                        "Partition 4 filesystem UUID mismatch before uninstall: "
                        f"{p4_uuid_now!r} != {root_uuid.lower()!r}"
                    )
                mnt = work / "mnt-verify"
                mnt.mkdir(parents=True, exist_ok=True)
                _run(["sudo", "mount", "-o", "ro", f"{loop_dev}p4", str(mnt)])
                try:
                    owner_file = mnt / ".gaslux-stage-owner"
                    if (
                        owner_file.is_symlink()
                        or not owner_file.is_file()
                        or owner_file.read_text(encoding="utf-8").strip() != disk_info["run_id"]
                    ):
                        _die(
                            "Root partition .gaslux-stage-owner missing, symlinked, or "
                            "mismatched; refusing partition removal"
                        )
                finally:
                    _run(["sudo", "umount", str(mnt)])
            finally:
                _run(["sudo", "losetup", "-d", loop_dev])

            # Delete ONLY the ownership-verified Nobara root partition (partition 4).
            _run(["sgdisk", "--delete=4", str(raw_verify)])
            extents_after = _read_part_extents_bytes(raw_verify)
            if "4" in extents_after:
                _die("Nobara root partition 4 still exists after sgdisk --delete=4")
            for pnum in ("1", "2", "3"):
                if extents_after.get(pnum) != disk_info["extents"][pnum]:
                    _die(f"Protected partition {pnum} extent changed during uninstall!")

            loop_dev = _run(
                ["sudo", "losetup", "-fP", "--show", str(raw_verify)],
                capture=True,
            ).stdout.strip()
            try:
                _run(["sudo", "udevadm", "settle"])
                mnt = work / "mnt-verify"
                mnt.mkdir(parents=True, exist_ok=True)

                # ESP cleanup & Windows Boot Manager / BCD preservation
                _run(["sudo", "mount", "-o", "ro", f"{loop_dev}p1", str(mnt)])
                try:
                    if os.path.lexists(mnt / "EFI/Libertix"):
                        _die("EFI/Libertix still exists on ESP after uninstall")
                    if os.path.lexists(mnt / "EFI/LibertixInstaller"):
                        _die("EFI/LibertixInstaller still exists on ESP after uninstall")
                    bootmgfw_after = _sha256_file(mnt / "EFI/Microsoft/Boot/bootmgfw.efi")
                    bcd_after = _sha256_file(mnt / "EFI/Microsoft/Boot/BCD")
                    if bootmgfw_after != disk_info["win_bootmgfw_sha"]:
                        _die("Windows bootmgfw.efi modified during Nobara lifecycle!")
                    if bcd_after != disk_info["win_bcd_sha"]:
                        _die("Windows BCD modified during Nobara lifecycle!")
                finally:
                    _run(["sudo", "umount", str(mnt)])

                # Windows NTFS canary + SYSTEM hive preservation
                _run(["sudo", "mount", "-t", "ntfs-3g", "-o", "ro", f"{loop_dev}p2", str(mnt)])
                try:
                    sys_after = _sha256_file(mnt / "Windows/System32/config/SYSTEM")
                    canary_after = _sha256_file(mnt / "Windows/gaslux-canary.txt")
                    if (
                        sys_after != disk_info["win_system_sha"]
                        or canary_after != disk_info["win_canary_sha"]
                    ):
                        _die("Windows partition files modified during Nobara lifecycle!")
                finally:
                    _run(["sudo", "umount", str(mnt)])

                # WinRE NTFS partition & winre.wim integrity check
                _run(["sudo", "mount", "-t", "ntfs-3g", "-o", "ro", f"{loop_dev}p3", str(mnt)])
                try:
                    winre_after = mnt / "Recovery/WindowsRE/winre.wim"
                    if (
                        winre_after.is_symlink()
                        or not winre_after.is_file()
                        or winre_after.stat().st_size == 0
                    ):
                        _die("WinRE winre.wim missing, symlinked, or empty after uninstall!")
                    if _sha256_file(winre_after) != disk_info["winre_wim_sha"]:
                        _die("WinRE winre.wim modified during Nobara lifecycle!")
                finally:
                    _run(["sudo", "umount", str(mnt)])
            finally:
                _run(["sudo", "losetup", "-d", loop_dev])
        finally:
            raw_verify.unlink(missing_ok=True)

        results["phases"]["full_uninstall"] = {
            "status": "PASS",
            "scope": "disposable-vm-esp-nvram-and-linux-partition-removed-ntfs-expand-untested",
            "rootPartitionRemoved": True,
            "espWindowsBootmgfwPreserved": True,
            "espWindowsBcdPreserved": True,
            "winreExtentPreserved": True,
            "winreWimPreserved": True,
            "windowsExtentPreserved": True,
        }
        results["phases"]["windows_fixture_integrity"] = {"status": "PASS"}
        results["phases"]["genuine_windows_boot"] = {
            "status": "BLOCKED",
            "reason": (
                "Requires private Windows 11 base media in main environment "
                "gaslux-private-windows-media"
            ),
        }
        (evidence_dir / "nobara-lifecycle-report.json").write_text(
            json.dumps(results, indent=2), encoding="utf-8"
        )
        return results
    finally:
        shutil.rmtree(work, ignore_errors=True)


def _extract_iso_file_with_xorriso(iso_path: Path, iso_member: str, dest: Path) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    _run(["xorriso", "-osirrox", "on", "-indev", str(iso_path), "-extract", iso_member, str(dest)])
    if not dest.is_file() or dest.stat().st_size == 0:
        _die(f"Failed to extract {iso_member} from {iso_path}")


def run_bios_lifecycle(iso_path: Path, expected_sha256: str, evidence_dir: Path) -> dict:
    """Disposable SeaBIOS/MBR lifecycle for pinned Nobara 44 ISO (lab only)."""
    import re as _re

    tools_dir = str(Path(__file__).resolve().parent)
    if tools_dir not in sys.path:
        sys.path.insert(0, tools_dir)
    from gaslux_bios_mbr_lab_common import (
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
    if actual_sha != expected_sha256 or iso_path.stat().st_size != NOBARA_PINNED_ISO_SIZE_BYTES:
        _die(f"Nobara ISO mismatch: {actual_sha} / {iso_path.stat().st_size}")

    kvm_ok = os.access("/dev/kvm", os.R_OK | os.W_OK)
    accel = "kvm" if kvm_ok else "tcg,thread=multi"
    cpu = "host" if kvm_ok else "max"
    work = Path(tempfile.mkdtemp(prefix="gaslux-nobara-bios-lifecycle-"))
    evidence_dir.mkdir(parents=True, exist_ok=True)
    results: dict = {
        "distributionId": "nobara",
        "firmware": "bios",
        "partitionStyle": "mbr",
        "isoSha256": actual_sha,
        "kvmAccelerated": kvm_ok,
        "phases": {},
    }

    try:
        password_hash = _crypt_sha512(TEST_PASSWORD_PLAIN)
        disk_info = create_disposable_bios_target(
            work,
            dist_id="nobara",
            iso_sha256=actual_sha,
            root_label="GASLUX_NOBARA",
            run_id="nobara-bios-lab-run-01",
            plan_id="d4" * 16,
            disk_gib=36,
        )
        # Capture pre-install MBR 440-byte code, tail 440-511, and embedding gap digests.
        pre_raw = work / "pre-install-mbr-gap.raw"
        _run(["qemu-img", "convert", "-f", "qcow2", "-O", "raw", str(disk_info["qcow2"]), str(pre_raw)])
        try:
            mbr_gap_before = capture_mbr_and_gap_digests(pre_raw)
        finally:
            pre_raw.unlink(missing_ok=True)
        # Extract live kernel/initrd via xorriso (no loop mount required).
        kernel_file = work / "vmlinuz"
        initrd_file = work / "initrd.img"
        _extract_iso_file_with_xorriso(iso_path, "/images/pxeboot/vmlinuz", kernel_file)
        _extract_iso_file_with_xorriso(iso_path, "/images/pxeboot/initrd.img", initrd_file)

        # Build FAT32 seed disk matching Q4OS BIOS/MBR layout.
        seed_img = work / "seed-bios.img"
        _run(["truncate", "-s", "32M", str(seed_img)])
        _run(["mkfs.vfat", "-F", "32", "-n", "GASLUXSEED", str(seed_img)])
        _run(["mmd", "-i", str(seed_img), "::/live", "::/live/pydeps", "::/handoff", "::/scripts", "::/schemas"])
        for item in sorted(ASSETS_LIVE.iterdir()):
            if item.is_file():
                _run(["mcopy", "-i", str(seed_img), str(item), f"::/live/{item.name}"])
        for schema_name in ("installation-plan.schema.json", "installation-state.schema.json"):
            sp = REPO_ROOT / "schemas" / schema_name
            if sp.is_file():
                _run(["mcopy", "-i", str(seed_img), str(sp), f"::/schemas/{schema_name}"])
        pydeps_dir = work / "pydeps"
        pydeps_dir.mkdir(parents=True, exist_ok=True)
        _run([sys.executable, "-m", "pip", "install", "--quiet", "--target", str(pydeps_dir), "jsonschema==4.17.3"])
        for entry in sorted(pydeps_dir.iterdir()):
            _run(["mcopy", "-s", "-i", str(seed_img), str(entry), "::/live/pydeps/"])

        plan_json = work / "installation-plan.json"
        state_json = work / "installation-state.json"
        plan_json.write_text(json.dumps(disk_info["plan"], indent=2), encoding="utf-8")
        state_json.write_text(json.dumps(disk_info["state"], indent=2), encoding="utf-8")
        _run(["mcopy", "-i", str(seed_img), str(plan_json), "::/handoff/installation-plan.json"])
        _run(["mcopy", "-i", str(seed_img), str(state_json), "::/handoff/installation-state.json"])

        p1_script = work / "phase1-bios-install.sh"
        p1_script.write_text(
            "#!/usr/bin/env bash\n"
            "set -Eeuo pipefail\n"
            "export NOBARA_LIB_DIR=/usr/local/lib/libertix\n"
            "mkdir -p \"$NOBARA_LIB_DIR/schemas\" /run/gaslux-state /run/libertix /mnt/target\n"
            "cp -rf /mnt/seed/live/* \"$NOBARA_LIB_DIR/\"\n"
            "cp -rf /mnt/seed/schemas/* \"$NOBARA_LIB_DIR/schemas/\"\n"
            "chmod +x \"$NOBARA_LIB_DIR\"/*.sh \"$NOBARA_LIB_DIR\"/*.py\n"
            "export PYTHONPATH=\"$NOBARA_LIB_DIR/pydeps${PYTHONPATH:+:$PYTHONPATH}\"\n"
            "cp /mnt/seed/handoff/installation-plan.json /run/gaslux-state/installation-plan.json\n"
            "cp /mnt/seed/handoff/installation-state.json /run/gaslux-state/installation-state.json\n"
            "export INSTALLATION_PLAN_PATH=/run/gaslux-state/installation-plan.json\n"
            "export INSTALLATION_STATE_PATH=/run/gaslux-state/installation-state.json\n"
            "export GASLUX_DISPOSABLE_VM=I_ACCEPT_DISPOSABLE_VM_ONLY\n"
            "export GASLUX_CALLER_OWNS_EXTRACTION=1\n"
            "export LIBERTIX_FIRMWARE_MODE=bios\n"
            "export EXPECTED_PARTITION_STYLE=mbr\n"
            "export SECURE_BOOT_ENABLED=false\n"
            "export GASLUX_EXPERIMENTAL_NOBARA_BACKEND=1\n"
            "export GASLUX_NOBARA_LAB_VM_WRITE_OPT_IN=1\n"
            f"export RECOVERY_RUN_ID='{disk_info['run_id']}'\n"
            "export RECOVERY_ROOT_WINDOWS='C:\\LibertixRecovery'\n"
            f"export EXPECTED_MBR_DISK_SIG='{disk_info['mbr_sig']}'\n"
            f"export TARGET_DISK_SIZE_BYTES='{disk_info['disk_bytes']}'\n"
            f"export TARGET_DISK_PARTITION_TABLE_ID='mbr:{disk_info['mbr_sig_hex']}'\n"
            "export TARGET_LOGICAL_SECTOR_SIZE_BYTES=512\n"
            f"export WINDOWS_PARTITION_OFFSET_BYTES='{disk_info['win_off']}'\n"
            f"export WINDOWS_BOOT_PARTITION_OFFSET_BYTES='{disk_info['win_off']}'\n"
            f"export ISO_SHA256='{actual_sha}'\n"
            "export GASLUX_ISO_SOURCE_OVERRIDE=/dev/disk/by-id/virtio-GASLUXISO\n"
            "export MBR_BACKUP=/run/libertix/mbr-before-grub.bin\n"
            f"export USERNAME='{TEST_USER}'\n"
            f"export COMPUTER_NAME='{TEST_HOSTNAME}'\n"
            f"export PASSWORD_HASH='{password_hash}'\n"
            "export NEW_PART=\"$(blkid -L GASLUX_NOBARA)\"\n"
            "export WINDOWS_PART=\"$(blkid -L Windows)\"\n"
            "export WINDOWS_DISK=\"/dev/$(lsblk -dnro PKNAME \"$WINDOWS_PART\" | head -n1)\"\n"
            "export DISK=\"$WINDOWS_DISK\"\n"
            "mark() { echo \"STAGE: $1\"; }\n"
            "die() { echo \"ERROR: $*\" >&2; exit 1; }\n"
            "run_logged() { echo \"+ $*\"; \"$@\"; }\n"
            "partition_number() { lsblk -dnro PARTN \"$1\"; }\n"
            "windows_path_to_relative() { local p=\"${1#*:}\"; p=\"${p//\\\\//}\"; printf '%s\\n' \"${p#/}\"; }\n"
            "source \"$NOBARA_LIB_DIR/libertix-storage-common.sh\"\n"
            "source \"$NOBARA_LIB_DIR/libertix-rollback-common.sh\"\n"
            "source \"$NOBARA_LIB_DIR/libertix-live-context.sh\"\n"
            "source \"$NOBARA_LIB_DIR/libertix-target-common.sh\"\n"
            "source \"$NOBARA_LIB_DIR/gaslux-nobara-install.sh\"\n"
            "mount \"$NEW_PART\" /mnt/target\n"
            "set +e\n"
            "( install_nobara_bios_mbr_target_and_bootloader_or_die )\n"
            "rc=$?\n"
            "set -e\n"
            "if [ \"$rc\" -eq 0 ]; then\n"
            "  mountpoint -q /mnt/target || mount \"$NEW_PART\" /mnt/target\n"
            "  for mp in dev dev/pts proc sys run; do mountpoint -q \"/mnt/target/$mp\" || mount --bind \"/$mp\" \"/mnt/target/$mp\"; done\n"
            "  sed -i 's/^GRUB_CMDLINE_LINUX=.*/GRUB_CMDLINE_LINUX=\"console=tty0 console=ttyS0,115200n8 systemd.wants=serial-getty@ttyS0.service\"/' /mnt/target/etc/default/grub || true\n"
            "  grep -q '^GRUB_TERMINAL=' /mnt/target/etc/default/grub || echo 'GRUB_TERMINAL=\"console serial\"' >> /mnt/target/etc/default/grub\n"
            "  grep -q '^GRUB_SERIAL_COMMAND=' /mnt/target/etc/default/grub || echo 'GRUB_SERIAL_COMMAND=\"serial --speed=115200 --unit=0 --word=8 --parity=no --stop=1\"' >> /mnt/target/etc/default/grub\n"
            "  chroot /mnt/target /usr/sbin/grub2-mkconfig -o /boot/grub2/grub.cfg\n"
            "  chroot /mnt/target systemctl enable serial-getty@ttyS0.service || true\n"
            "  sync\n"
            "  echo \"GASLUX_RECEIPT_INSTALL_ROOT_UUID=$(blkid -p -s UUID -o value \"$NEW_PART\" | tr '[:upper:]' '[:lower:]')\"\n"
            "fi\n"
            "echo \"GASLUX_RECEIPT_INSTALL_RC=$rc\"\n"
            "exit \"$rc\"\n",
            encoding="utf-8",
        )
        _run(["mcopy", "-i", str(seed_img), str(p1_script), "::/scripts/phase1-bios-install.sh"])

        # Phase 1: SeaBIOS direct live kernel boot + native Nobara BIOS/MBR installation
        p1_cmd = [
            "qemu-system-x86_64", "-machine", "q35", "-accel", accel, "-cpu", cpu,
            "-smp", "4" if kvm_ok else "2", "-m", "13312" if kvm_ok else "6144",
            "-display", "none", "-monitor", "none", "-no-reboot",
            "-netdev", "user,id=net0", "-device", "virtio-net-pci,netdev=net0",
            "-kernel", str(kernel_file), "-initrd", str(initrd_file),
            "-append", (
                "root=live:LABEL=Nobara-44 rd.live.image ro console=tty0 "
                "console=ttyS0,115200n8 systemd.log_target=console "
                "systemd.unit=multi-user.target systemd.wants=serial-getty@ttyS0.service"
            ),
            "-drive", f"if=none,id=targetdisk,file={disk_info['qcow2']},format=qcow2",
            "-device", "virtio-blk-pci,drive=targetdisk,bootindex=3",
            "-drive", f"if=none,id=labiso,file={iso_path},format=raw,readonly=on",
            "-device", "virtio-blk-pci,drive=labiso,bootindex=2,serial=GASLUXISO",
            "-drive", f"if=none,id=seeddisk,file={seed_img},format=raw,readonly=on",
            "-device", "virtio-blk-pci,drive=seeddisk",
            "-serial", "stdio",
        ]
        p1_log = evidence_dir / "phase1-bios-install.serial.log"
        c1 = SerialConsole(p1_cmd, p1_log)
        try:
            c1.read_until([b"localhost-live login:"], timeout_s=300 if kvm_ok else 600)
            c1.sendline("liveuser")
            c1.read_until([b"$ ", b"# ", b"Password:"], timeout_s=30)
            c1.clear_buf()
            c1.sendline("sudo -i")
            c1.read_until([b"# "], timeout_s=30)
            c1.clear_buf()
            c1.sendline("mkdir -p /mnt/seed && mount -o ro LABEL=GASLUXSEED /mnt/seed && bash /mnt/seed/scripts/phase1-bios-install.sh")
            c1.read_until([b"\nGASLUX_RECEIPT_INSTALL_RC=0", b"\nGASLUX_RECEIPT_INSTALL_RC=1"], timeout_s=1200)
            time.sleep(2)
            c1.sendline("sync && poweroff")
            c1.wait_exit(timeout_s=120)
        finally:
            c1.close()
        install_rec = parse_phase_receipt(p1_log.read_text(errors="replace"), phase="INSTALL")
        results["phases"]["install"] = {"status": "PASS", "rootUuid": install_rec.get("ROOT_UUID")}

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
            # On Fedora/Nobara, /boot/grub2 is mode 0700 root:root, so verify grub.cfg as UID 0.
            enter_root_and_verify_uid0(c2, TEST_PASSWORD_PLAIN)
            c2.clear_buf()
            c2.sendline(
                "printf '\\n'; test ! -d /sys/firmware/efi && echo GASLUX_RECEIPT_FIRST_BOOT_FW=bios || echo GASLUX_RECEIPT_FIRST_BOOT_FW=uefi; "
                "echo \"GASLUX_RECEIPT_FIRST_BOOT_OS_ID=$(awk -F= '$1==\"ID\"{gsub(/\"/,\"\",$2);print $2}' /etc/os-release)\"; "
                "echo \"GASLUX_RECEIPT_FIRST_BOOT_KERNEL=$(uname -r)\"; "
                "echo \"GASLUX_RECEIPT_FIRST_BOOT_ROOT_SRC=$(findmnt -n -o SOURCE /)\"; "
                "echo \"GASLUX_RECEIPT_FIRST_BOOT_ROOT_FSTYPE=$(findmnt -n -o FSTYPE /)\"; "
                "echo \"GASLUX_RECEIPT_FIRST_BOOT_ROOT_UUID=$(findmnt -n -o UUID /)\"; "
                "echo \"GASLUX_RECEIPT_FIRST_BOOT_BOOT_ID=$(cat /proc/sys/kernel/random/boot_id)\"; "
                "test -f /boot/grub2/grub.cfg && test ! -d /sys/firmware/efi && echo GASLUX_RECEIPT_FIRST_BOOT_RC=0"
            )
            c2.read_until([b"\nGASLUX_RECEIPT_FIRST_BOOT_RC=0"], timeout_s=60)
            c2.clear_buf()
            # Native GPG-verified DNF upgrade (reusing Nobara UEFI update semantics, BIOS grub2-mkconfig).
            c2.sendline(
                "update_rc=1; update_status=FAIL_OFFLINE; gpg_verified=false; "
                "target_pkg=''; pkg_before=unknown; pkg_after=unknown; changed_count=0; "
                "raw_before=$(mktemp); raw_after=$(mktemp); before_tsv=$(mktemp); after_tsv=$(mktemp); avail_out=$(mktemp); "
                "if ! rpm -qa --qf '%{NAME}\\t%{NEVRA}\\n' > \"$raw_before\" || ! sort \"$raw_before\" > \"$before_tsv\"; then "
                "  update_status=FAIL_RPM_INVENTORY; "
                "elif dnf -q makecache --setopt=gpgcheck=1 --setopt=retries=3 --setopt=timeout=30; then "
                "  dnf check-upgrade --setopt=gpgcheck=1 --setopt=retries=3 --setopt=timeout=30 > \"$avail_out\" 2>&1; check_rc=$?; "
                "  if [ \"$check_rc\" -eq 100 ]; then "
                "    for pref in tzdata ca-certificates curl bash nobara-release; do "
                "      cand=$(awk -v p=\"$pref\" '$1 ~ \"^\"p\"(\\\\.|$)\" {print $1; exit}' \"$avail_out\"); "
                "      if [ -n \"$cand\" ]; then target_pkg=\"$cand\"; break; fi; "
                "    done; "
                "    if [ -z \"$target_pkg\" ]; then "
                "      target_pkg=$(awk '/^Obsoleting/{exit} NF>=3 && $1 !~ /^(Security|Last|Updating|Installed)/ && $1 ~ /\\.[A-Za-z0-9_]+$/ {print $1; exit}' \"$avail_out\"); "
                "    fi; "
                "    target_name=\"${target_pkg%.*}\"; [ -n \"$target_name\" ] || target_name=nobara-release; "
                "    pkg_before=$(rpm -q --qf '%{NEVRA}\\n' \"$target_name\" 2>/dev/null | tail -n 1 || true); "
                "    if [ -n \"$pkg_before\" ] && dnf -y upgrade --setopt=gpgcheck=1 --setopt=retries=3 --setopt=timeout=60 \"$target_name\"; then "
                "      gpg_verified=true; "
                "      pkg_after=$(rpm -q --qf '%{NEVRA}\\n' \"$target_name\" 2>/dev/null | tail -n 1 || true); "
                "      if rpm -qa --qf '%{NAME}\\t%{NEVRA}\\n' > \"$raw_after\" && sort \"$raw_after\" > \"$after_tsv\"; then "
                "        changed_count=$(comm -13 \"$before_tsv\" \"$after_tsv\" | wc -l | tr -d ' '); "
                "        if [ \"$changed_count\" -gt 0 ] && [ -n \"$pkg_after\" ] && [ \"$pkg_after\" != \"$pkg_before\" ] && test -f /boot/grub2/grub.cfg; then "
                "          update_status=PASS_VERSION_CHANGED; update_rc=0; "
                "        else update_status=FAIL_NO_VERSION_CHANGE; fi; "
                "      else update_status=FAIL_RPM_INVENTORY; fi; "
                "    else update_status=FAIL_DNF_ERROR; fi; "
                "  elif [ \"$check_rc\" -eq 0 ]; then update_status=UPDATE_NOT_AVAILABLE; "
                "  else update_status=FAIL_DNF_ERROR; fi; "
                "fi; rm -f \"$raw_before\" \"$raw_after\" \"$before_tsv\" \"$after_tsv\" \"$avail_out\"; "
                "echo \"GASLUX_RECEIPT_UPDATE_PKG_NAME=${target_pkg:-none}\"; "
                "echo \"GASLUX_RECEIPT_UPDATE_PKG_BEFORE=$pkg_before\"; "
                "echo \"GASLUX_RECEIPT_UPDATE_PKG_AFTER=$pkg_after\"; "
                "echo \"GASLUX_RECEIPT_UPDATE_CHANGED_RPM_COUNT=$changed_count\"; "
                "echo \"GASLUX_RECEIPT_UPDATE_GPG_VERIFIED=$gpg_verified\"; "
                "echo \"GASLUX_RECEIPT_UPDATE_STATUS=$update_status\"; "
                "echo \"GASLUX_RECEIPT_UPDATE_RC=$update_rc\""
            )
            c2.read_until([b"\nGASLUX_RECEIPT_UPDATE_RC=0", b"\nGASLUX_RECEIPT_UPDATE_RC=1"], timeout_s=1200)
            c2.sendline("sync && poweroff")
            c2.wait_exit(timeout_s=120)
        finally:
            c2.close()
        p2_text = p2_log.read_text(errors="replace")
        fb = parse_phase_receipt(
            p2_text,
            phase="FIRST_BOOT",
            expected_root_uuid=disk_info["root_uuid"],
        )
        if fb.get("FW") != "bios" or fb.get("ROOT_FSTYPE") != "ext4":
            _die(f"Nobara FIRST_BOOT BIOS check failed: {fb!r}")
        if fb.get("ROOT_UUID") != disk_info["root_uuid"]:
            _die(f"Nobara FIRST_BOOT ROOT_UUID mismatch: {fb!r}")
        if not _re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", fb.get("BOOT_ID", "")):
            _die(f"Nobara FIRST_BOOT invalid BOOT_ID: {fb!r}")
        results["phases"]["firstBoot"] = {
            "status": "PASS",
            "firmware": fb["FW"],
            "osId": fb.get("OS_ID"),
            "kernel": fb.get("KERNEL"),
            "bootId": fb["BOOT_ID"],
        }
        upd = parse_phase_receipt(p2_text, phase="UPDATE")
        if upd.get("STATUS") != "PASS_VERSION_CHANGED" or not upd.get("PKG_BEFORE") or not upd.get("PKG_AFTER") or upd.get("PKG_BEFORE") == upd.get("PKG_AFTER"):
            _die(f"Nobara BIOS UPDATE did not advance a real RPM version: {upd!r}")
        results["phases"]["update"] = {
            "status": upd["STATUS"],
            "pkgName": upd.get("PKG_NAME"),
            "pkgBefore": upd["PKG_BEFORE"],
            "pkgAfter": upd["PKG_AFTER"],
            "changedRpmCount": upd.get("CHANGED_RPM_COUNT"),
            "gpgVerified": upd.get("GPG_VERIFIED"),
        }

        # Phase 3: post-update ISO-free SeaBIOS reboot verifying new BOOT_ID and package persistence
        import shlex as _shlex

        p3_log = evidence_dir / "phase3-bios-post-update-reboot.serial.log"
        c3 = SerialConsole(p2_cmd, p3_log)
        upgraded_nevra = upd["PKG_AFTER"]
        upgraded_name = (upd.get("PKG_NAME") or "nobara-release").rsplit(".", 1)[0]
        q_name = _shlex.quote(upgraded_name)
        q_nevra = _shlex.quote(upgraded_nevra)
        try:
            c3.read_until([b"login:"], timeout_s=240 if kvm_ok else 480)
            c3.sendline(TEST_USER)
            c3.read_until([b"Password:"], timeout_s=30)
            c3.sendline(TEST_PASSWORD_PLAIN)
            c3.read_until([b"$ ", b"# "], timeout_s=30)
            enter_root_and_verify_uid0(c3, TEST_PASSWORD_PLAIN)
            c3.clear_buf()
            c3.sendline(
                "printf '\\n'; test ! -d /sys/firmware/efi && echo GASLUX_RECEIPT_POST_UPDATE_REBOOT_FW=bios || echo GASLUX_RECEIPT_POST_UPDATE_REBOOT_FW=uefi; "
                "echo \"GASLUX_RECEIPT_POST_UPDATE_REBOOT_OS_ID=$(awk -F= '$1==\"ID\"{gsub(/\"/,\"\",$2);print $2}' /etc/os-release)\"; "
                "echo \"GASLUX_RECEIPT_POST_UPDATE_REBOOT_KERNEL=$(uname -r)\"; "
                "echo \"GASLUX_RECEIPT_POST_UPDATE_REBOOT_ROOT_SRC=$(findmnt -n -o SOURCE /)\"; "
                "echo \"GASLUX_RECEIPT_POST_UPDATE_REBOOT_ROOT_FSTYPE=$(findmnt -n -o FSTYPE /)\"; "
                "echo \"GASLUX_RECEIPT_POST_UPDATE_REBOOT_ROOT_UUID=$(findmnt -n -o UUID /)\"; "
                "echo \"GASLUX_RECEIPT_POST_UPDATE_REBOOT_BOOT_ID=$(cat /proc/sys/kernel/random/boot_id)\"; "
                f"cur_nevra=$(rpm -q --qf '%{{NEVRA}}\\n' {q_name} 2>/dev/null | tail -n 1 || true); "
                "echo \"GASLUX_RECEIPT_POST_UPDATE_REBOOT_PKG_NEVRA=$cur_nevra\"; "
                f"test -f /boot/grub2/grub.cfg && test ! -d /sys/firmware/efi && [ \"$cur_nevra\" = {q_nevra} ] && echo GASLUX_RECEIPT_POST_UPDATE_REBOOT_RC=0 || echo GASLUX_RECEIPT_POST_UPDATE_REBOOT_RC=1"
            )
            c3.read_until([b"\nGASLUX_RECEIPT_POST_UPDATE_REBOOT_RC=0", b"\nGASLUX_RECEIPT_POST_UPDATE_REBOOT_RC=1"], timeout_s=60)
            c3.sendline("sync && poweroff")
            c3.wait_exit(timeout_s=120)
        finally:
            c3.close()
        rb = parse_phase_receipt(
            p3_log.read_text(errors="replace"),
            phase="POST_UPDATE_REBOOT",
            expected_root_uuid=disk_info["root_uuid"],
            previous_boot_id=fb["BOOT_ID"],
        )
        if rb.get("FW") != "bios" or rb.get("PKG_NEVRA") != upgraded_nevra:
            _die(f"Nobara BIOS POST_UPDATE_REBOOT verification failed: {rb!r}")
        results["phases"]["postUpdateReboot"] = {
            "status": "PASS",
            "firmware": rb["FW"],
            "osId": rb.get("OS_ID"),
            "kernel": rb.get("KERNEL"),
            "bootId": rb["BOOT_ID"],
            "pkgNevra": rb["PKG_NEVRA"],
        }

        # Phase 4: Cold-boot SeaBIOS live rollback (verify ALL restored bytes BEFORE authorizing uninstall)
        p4_script = work / "phase4-bios-rollback.sh"
        p4_script.write_text(
            "#!/usr/bin/env bash\n"
            "set -Eeuo pipefail\n"
            "export NOBARA_LIB_DIR=/usr/local/lib/libertix\n"
            "mkdir -p \"$NOBARA_LIB_DIR/schemas\" /run/gaslux-state /run/libertix\n"
            "cp -rf /mnt/seed/live/* \"$NOBARA_LIB_DIR/\"\n"
            "cp -rf /mnt/seed/schemas/* \"$NOBARA_LIB_DIR/schemas/\"\n"
            "chmod +x \"$NOBARA_LIB_DIR\"/*.sh \"$NOBARA_LIB_DIR\"/*.py\n"
            "export PYTHONPATH=\"$NOBARA_LIB_DIR/pydeps${PYTHONPATH:+:$PYTHONPATH}\"\n"
            "cp /mnt/seed/handoff/installation-plan.json /run/gaslux-state/installation-plan.json\n"
            "cp /mnt/seed/handoff/installation-state.json /run/gaslux-state/installation-state.json\n"
            "export INSTALLATION_PLAN_PATH=/run/gaslux-state/installation-plan.json\n"
            "export INSTALLATION_STATE_PATH=/run/gaslux-state/installation-state.json\n"
            "export GASLUX_DISPOSABLE_VM=I_ACCEPT_DISPOSABLE_VM_ONLY\n"
            "export LIBERTIX_FIRMWARE_MODE=bios\n"
            "export EXPECTED_PARTITION_STYLE=mbr\n"
            "export SECURE_BOOT_ENABLED=false\n"
            "export GASLUX_EXPERIMENTAL_NOBARA_BACKEND=1\n"
            "export GASLUX_NOBARA_LAB_VM_WRITE_OPT_IN=1\n"
            f"export RECOVERY_RUN_ID='{disk_info['run_id']}'\n"
            "export RECOVERY_ROOT_WINDOWS='C:\\LibertixRecovery'\n"
            f"export EXPECTED_MBR_DISK_SIG='{disk_info['mbr_sig']}'\n"
            f"export TARGET_DISK_SIZE_BYTES='{disk_info['disk_bytes']}'\n"
            f"export TARGET_DISK_PARTITION_TABLE_ID='mbr:{disk_info['mbr_sig_hex']}'\n"
            "export TARGET_LOGICAL_SECTOR_SIZE_BYTES=512\n"
            f"export WINDOWS_PARTITION_OFFSET_BYTES='{disk_info['win_off']}'\n"
            f"export WINDOWS_BOOT_PARTITION_OFFSET_BYTES='{disk_info['win_off']}'\n"
            "export MBR_BACKUP=/run/libertix/mbr-before-grub.bin\n"
            "export NEW_PART=\"$(blkid -L GASLUX_NOBARA)\"\n"
            "export WINDOWS_PART=\"$(blkid -L Windows)\"\n"
            "export WINDOWS_DISK=\"/dev/$(lsblk -dnro PKNAME \"$WINDOWS_PART\" | head -n1)\"\n"
            "export DISK=\"$WINDOWS_DISK\"\n"
            "die() { echo \"ERROR: $*\" >&2; exit 1; }\n"
            "run_logged() { echo \"+ $*\"; \"$@\"; }\n"
            "partition_number() { lsblk -dnro PARTN \"$1\"; }\n"
            "windows_path_to_relative() { local p=\"${1#*:}\"; p=\"${p//\\\\//}\"; printf '%s\\n' \"${p#/}\"; }\n"
            "source \"$NOBARA_LIB_DIR/libertix-storage-common.sh\"\n"
            "source \"$NOBARA_LIB_DIR/libertix-rollback-common.sh\"\n"
            "source \"$NOBARA_LIB_DIR/libertix-live-context.sh\"\n"
            "source \"$NOBARA_LIB_DIR/gaslux-nobara-install.sh\"\n"
            "set +e\n"
            "( rollback_nobara_bios_mbr_or_die )\n"
            "rb_rc=$?\n"
            "set -e\n"
            "printf '\\nGASLUX_RECEIPT_ROLLBACK_RC=%s\\n' \"$rb_rc\"\n"
            "exit \"$rb_rc\"\n",
            encoding="utf-8",
        )
        _run(["mcopy", "-i", str(seed_img), str(p4_script), "::/scripts/phase4-bios-rollback.sh"])
        p4_log = evidence_dir / "phase4-bios-rollback.serial.log"
        c4 = SerialConsole(p1_cmd, p4_log)
        try:
            c4.read_until([b"localhost-live login:"], timeout_s=300 if kvm_ok else 600)
            c4.sendline("liveuser")
            c4.read_until([b"$ ", b"# ", b"Password:"], timeout_s=30)
            enter_root_and_verify_uid0(c4, TEST_PASSWORD_PLAIN)
            c4.clear_buf()
            c4.sendline("mkdir -p /mnt/seed && mount -o ro LABEL=GASLUXSEED /mnt/seed && bash /mnt/seed/scripts/phase4-bios-rollback.sh")
            c4.read_until([b"\nGASLUX_RECEIPT_ROLLBACK_RC=0", b"\nGASLUX_RECEIPT_ROLLBACK_RC=1"], timeout_s=600)
            c4.sendline("sync && poweroff")
            c4.wait_exit(timeout_s=120)
        finally:
            c4.close()
        p4_text = p4_log.read_text(errors="replace")
        parse_phase_receipt(p4_text, phase="ROLLBACK", firmware="bios")
        require_positive_rollback_restored(p4_text)

        # Step 2: Host verifies ALL restored regions (0-439, 440-511, embedding gap) BEFORE uninstall!
        post_rb_raw = work / "post-rollback-pre-uninstall.raw"
        _run(["qemu-img", "convert", "-f", "qcow2", "-O", "raw", str(disk_info["qcow2"]), str(post_rb_raw)])
        try:
            gap_checks = verify_mbr_and_gap_restored(post_rb_raw, mbr_gap_before)
        finally:
            post_rb_raw.unlink(missing_ok=True)
        results["phases"]["rollback"] = {"status": "PASS", "mbrGapChecks": gap_checks}

        # Phase 5: Only after RESTORED + host byte verify, remove owned partition 3
        p5_script = work / "phase5-bios-uninstall.sh"
        p5_script.write_text(
            "#!/usr/bin/env bash\n"
            "set -Eeuo pipefail\n"
            f"RECOVERY_RUN_ID='{disk_info['run_id']}'\n"
            f"EXPECTED_SIG='{disk_info['mbr_sig']}'\n"
            "NEW_PART=\"$(blkid -L GASLUX_NOBARA)\"\n"
            "WINDOWS_PART=\"$(blkid -L Windows)\"\n"
            "WINDOWS_DISK=\"/dev/$(lsblk -dnro PKNAME \"$WINDOWS_PART\" | head -n1)\"\n"
            "NEW_PARENT=\"/dev/$(lsblk -dnro PKNAME \"$NEW_PART\" | head -n1)\"\n"
            "ACTUAL_SIG=\"$(sfdisk --disk-id \"$WINDOWS_DISK\" | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]')\"\n"
            "PART_NUM=\"$(lsblk -dnro PARTN \"$NEW_PART\")\"\n"
            "un_rc=1\n"
            "if [ \"$NEW_PARENT\" = \"$WINDOWS_DISK\" ] && [ \"$ACTUAL_SIG\" = \"$(printf '%s' \"$EXPECTED_SIG\" | tr '[:upper:]' '[:lower:]')\" ] && [ \"$PART_NUM\" = \"3\" ]; then\n"
            "  mkdir -p /mnt/uninst\n"
            "  if mount -o ro \"$NEW_PART\" /mnt/uninst && [ -f /mnt/uninst/.gaslux-stage-owner ]; then\n"
            "    owner=$(tr -d '\\r\\n' < /mnt/uninst/.gaslux-stage-owner)\n"
            "    umount /mnt/uninst\n"
            "    if [ \"$owner\" = \"$RECOVERY_RUN_ID\" ]; then\n"
            "      wipefs -a \"$NEW_PART\" && parted -s \"$WINDOWS_DISK\" rm 3 && udevadm settle && sync && un_rc=0\n"
            "    fi\n"
            "  else\n"
            "    umount /mnt/uninst 2>/dev/null || true\n"
            "  fi\n"
            "fi\n"
            "printf '\\nGASLUX_RECEIPT_UNINSTALL_RC=%s\\n' \"$un_rc\"\n"
            "exit \"$un_rc\"\n",
            encoding="utf-8",
        )
        _run(["mcopy", "-i", str(seed_img), str(p5_script), "::/scripts/phase5-bios-uninstall.sh"])
        p5_log = evidence_dir / "phase5-bios-uninstall.serial.log"
        c5 = SerialConsole(p1_cmd, p5_log)
        try:
            c5.read_until([b"localhost-live login:"], timeout_s=300 if kvm_ok else 600)
            c5.sendline("liveuser")
            c5.read_until([b"$ ", b"# ", b"Password:"], timeout_s=30)
            enter_root_and_verify_uid0(c5, TEST_PASSWORD_PLAIN)
            c5.clear_buf()
            c5.sendline("mkdir -p /mnt/seed && mount -o ro LABEL=GASLUXSEED /mnt/seed && bash /mnt/seed/scripts/phase5-bios-uninstall.sh")
            c5.read_until([b"\nGASLUX_RECEIPT_UNINSTALL_RC=0", b"\nGASLUX_RECEIPT_UNINSTALL_RC=1"], timeout_s=300)
            c5.sendline("sync && poweroff")
            c5.wait_exit(timeout_s=120)
        finally:
            c5.close()
        parse_phase_receipt(p5_log.read_text(errors="replace"), phase="UNINSTALL")

        # Step 6: Host verifies ONLY partition entry 3 cleared; 0-439, sig, reserved, p1/p2/p4, 0x55AA & gap exact.
        post_un_raw = work / "post-uninstall.raw"
        _run(["qemu-img", "convert", "-f", "qcow2", "-O", "raw", str(disk_info["qcow2"]), str(post_un_raw)])
        try:
            post_un_bytes = verify_post_uninstall_mbr_bytes(post_un_raw, mbr_gap_before, removed_part_num=3)
        finally:
            post_un_raw.unlink(missing_ok=True)
        gate_res = validate_rollback_and_uninstall_evidence(
            p4_text,
            rollback_ok=True,
            uninstall_ok=True,
            mbr_gap_restored=all(gap_checks.values()) and all(post_un_bytes.values()),
        )
        results["phases"]["uninstall"] = {"status": gate_res["uninstall"], "mbrByteChecks": post_un_bytes}

        results["hostWindowsBaseline"] = verify_host_windows_bios_baseline(
            work,
            disk_info,
            expect_target_part_removed=3,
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
    parser = argparse.ArgumentParser(description="Nobara 44 disposable QEMU/KVM lifecycle harness")
    parser.add_argument("--iso", type=Path, required=True)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--evidence-dir", type=Path, required=True)
    parser.add_argument("--firmware", choices=("uefi", "bios"), default="uefi")
    args = parser.parse_args()
    if args.firmware == "bios":
        report = run_bios_lifecycle(args.iso, args.sha256, args.evidence_dir)
        print(json.dumps(report, indent=2))
        phases = report.get("phases", {})
        if report.get("status") != "PASS":
            return 1
        if phases.get("install", {}).get("status") != "PASS":
            return 1
        if phases.get("firstBoot", {}).get("status") != "PASS":
            return 1
        if phases.get("update", {}).get("status") != "PASS_VERSION_CHANGED":
            return 1
        if phases.get("postUpdateReboot", {}).get("status") != "PASS":
            return 1
        if phases.get("rollback", {}).get("status") != "PASS":
            return 1
        if phases.get("uninstall", {}).get("status") != "PASS":
            return 1
        if not report.get("hostWindowsBaseline"):
            return 1
        return 0
    report = run_lifecycle(args.iso, args.sha256, args.evidence_dir)
    print(json.dumps(report, indent=2))
    phases = report.get("phases", {})
    if phases.get("package_update", {}).get("status") != "PASS_VERSION_CHANGED":
        return 1
    if phases.get("efi_rollback", {}).get("status") != "PASS":
        return 1
    if phases.get("full_uninstall", {}).get("status") != "PASS":
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
