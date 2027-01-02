"""Shared disposable SeaBIOS/MBR lab fixture helpers (reused by distro lifecycle harnesses).

Never touches physical disks; operates exclusively on temporary sparse images inside ``work``.
Synthetic Windows fixtures here are strictly for preliminary Linux laboratory testing,
never for genuine Windows acceptance.
"""

from __future__ import annotations

import hashlib
import json
import re
import struct
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
ASSETS_LIVE = REPO_ROOT / "assets" / "live"

ORDERED_PRE_EXTRACT_STEPS = (
    "windows.preflight-verified",
    "windows.artifacts-verified",
    "windows.recovery-armed",
    "windows.system-volume-shrunk",
    "windows.installer-partition-created",
    "windows.live-media-prepared",
    "windows.temporary-boot-prepared",
    "live.preflight-verified",
    "live.installer-partition-expanded",
    "live.target-filesystem-created",
)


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
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def read_mbr_sig(raw_disk: Path) -> str:
    with raw_disk.open("rb") as fh:
        data = fh.read(512)
    if len(data) != 512 or data[510:512] != b"\x55\xaa":
        raise RuntimeError(f"Invalid MBR boot signature on disposable disk: {raw_disk}")
    return f"{int.from_bytes(data[440:444], byteorder='little'):08x}"


def _read_part_extents_bytes(image_path: Path) -> dict[str, tuple[int, int]]:
    import re
    out = _run(["sfdisk", "-d", str(image_path)], capture=True).stdout
    extents: dict[str, tuple[int, int]] = {}
    for line in out.splitlines():
        if ":" not in line or "start=" not in line or "size=" not in line:
            continue
        dev = line.split(":", 1)[0].strip()
        m = re.search(r"(\d+)$", dev)
        if not m:
            continue
        num = m.group(1)
        start_s = int(line.split("start=", 1)[1].split(",", 1)[0].strip())
        size_s = int(line.split("size=", 1)[1].split(",", 1)[0].strip())
        extents[num] = (start_s * 512, size_s * 512)
    return extents


def build_canonical_state_to_extract(work: Path, plan_id: str) -> dict:
    state_cli = ASSETS_LIVE / "libertix-installation-state.py"
    state_path = work / f"canonical-state-{plan_id[:8]}.json"
    _run([sys.executable, str(state_cli), "init", str(state_path), plan_id])
    for step in ORDERED_PRE_EXTRACT_STEPS:
        _run([sys.executable, str(state_cli), "start", str(state_path), step])
        _run([sys.executable, str(state_cli), "complete", str(state_path), step])
    _run([sys.executable, str(state_cli), "start", str(state_path), "live.distribution-extracted"])
    return json.loads(state_path.read_text(encoding="utf-8"))


def create_disposable_bios_target(
    work: Path,
    *,
    dist_id: str,
    iso_sha256: str,
    root_label: str,
    run_id: str,
    plan_id: str,
    disk_gib: int = 30,
) -> dict:
    raw_disk = work / f"target-{dist_id}-bios.raw"
    qcow2_disk = work / f"target-{dist_id}-bios.qcow2"
    disk_bytes = disk_gib * 1024**3
    _run(["truncate", "-s", str(disk_bytes), str(raw_disk)])
    _run(
        [
            "parted", "-s", str(raw_disk),
            "mklabel", "msdos",
            "mkpart", "primary", "ntfs", "2048s", "2099199s",
            "set", "1", "boot", "on",
            "mkpart", "primary", "ntfs", "2099200s", "2230271s",
            "mkpart", "primary", "ext4", "2230272s", "100%",
        ]
    )
    _rewrite_mbr_chs_for_block_device_geometry(raw_disk)
    mbr_sig_hex = read_mbr_sig(raw_disk)
    if mbr_sig_hex == "00000000":
        _run(["sfdisk", "--disk-id", str(raw_disk), "0x1234abcd"])
        mbr_sig_hex = read_mbr_sig(raw_disk)
    mbr_layout_before = _run(["sfdisk", "-d", str(raw_disk)], capture=True).stdout
    extents = _read_part_extents_bytes(raw_disk)
    win_off, win_sz = extents["1"]

    loop_dev = _run(["sudo", "losetup", "-fP", "--show", str(raw_disk)], capture=True).stdout.strip()
    try:
        _run(["sudo", "udevadm", "settle"])
        p1, p2, p3 = f"{loop_dev}p1", f"{loop_dev}p2", f"{loop_dev}p3"
        _run(["sudo", "mkfs.ntfs", "-F", "-Q", "-L", "Windows", p1])
        _run(["sudo", "mkfs.ntfs", "-F", "-Q", "-L", "WinRE", p2])
        _run(["sudo", "mkfs.ext4", "-F", "-L", root_label, p3])
        root_uuid = _run(["sudo", "blkid", "-s", "UUID", "-o", "value", p3], capture=True).stdout.strip().lower()
        win_uuid = _run(["sudo", "blkid", "-s", "UUID", "-o", "value", p1], capture=True).stdout.strip().upper()

        mnt = work / f"mnt-{dist_id}-bios"
        mnt.mkdir(parents=True, exist_ok=True)
        _run(["sudo", "mount", "-t", "ntfs-3g", p1, str(mnt)])
        try:
            _run(["sudo", "mkdir", "-p", str(mnt / "Boot"), str(mnt / "Windows/System32/config"), str(mnt / "LibertixRecovery")])
            bm = mnt / "bootmgr"
            bcd = mnt / "Boot/BCD"
            sys_f = mnt / "Windows/System32/config/SYSTEM"
            can_f = mnt / "Windows/gaslux-canary.txt"
            _run(["sudo", "bash", "-c", f"printf 'MZ_SYNTHETIC_BOOTMGFW' > '{bm}'"])
            _run(["sudo", "bash", "-c", f"printf 'SYNTHETIC_BCD_BIOS' > '{bcd}'"])
            _run(["sudo", "bash", "-c", f"printf 'GASLUX_SYNTHETIC_SYSTEM_HIVE_BIOS_V1' > '{sys_f}'"])
            _run(["sudo", "bash", "-c", f"printf 'GASLUX_{dist_id.upper()}_BIOS_CANARY_V1' > '{can_f}'"])
            win_bootmgr_sha = _sha256_file(bm)
            win_bcd_sha = _sha256_file(bcd)
            win_system_sha = _sha256_file(sys_f)
            win_canary_sha = _sha256_file(can_f)
        finally:
            _run(["sudo", "umount", str(mnt)])

        _run(["sudo", "mount", "-t", "ntfs-3g", p2, str(mnt)])
        try:
            _run(["sudo", "mkdir", "-p", str(mnt / "Recovery/WindowsRE")])
            winre_f = mnt / "Recovery/WindowsRE/winre.wim"
            _run(["sudo", "bash", "-c", f"printf 'GASLUX_SYNTHETIC_WINRE_BIOS_V1' > '{winre_f}'"])
            winre_sha = _sha256_file(winre_f)
        finally:
            _run(["sudo", "umount", str(mnt)])
    finally:
        _run(["sudo", "losetup", "-d", loop_dev])

    _run(["qemu-img", "convert", "-f", "raw", "-O", "qcow2", str(raw_disk), str(qcow2_disk)])
    raw_disk.unlink()

    plan = {
        "schemaVersion": 1,
        "planId": plan_id,
        "runtime": {
            "recoveryRunId": run_id,
            "secureBootEnabled": False,
        },
        "distribution": {
            "id": dist_id,
            "isoSha256": iso_sha256,
        },
        "disk": {
            "partitionTableId": f"mbr:{mbr_sig_hex}",
            "sizeBytes": disk_bytes,
            "logicalSectorSizeBytes": 512,
            "windows": {"number": 1, "offsetBytes": win_off, "sizeBytes": win_sz, "uuid": win_uuid},
            "boot": {"number": 1, "offsetBytes": win_off, "sizeBytes": win_sz, "uuid": win_uuid},
        },
    }
    state = build_canonical_state_to_extract(work, plan_id)
    return {
        "qcow2": qcow2_disk,
        "disk_bytes": disk_bytes,
        "mbr_sig_hex": mbr_sig_hex,
        "mbr_sig": f"0x{mbr_sig_hex}",
        "mbr_layout_before": mbr_layout_before,
        "win_off": win_off,
        "win_uuid": win_uuid,
        "root_uuid": root_uuid,
        "run_id": run_id,
        "plan_id": plan_id,
        "plan": plan,
        "state": state,
        "extents": extents,
        "win_bootmgr_sha": win_bootmgr_sha,
        "win_bcd_sha": win_bcd_sha,
        "win_system_sha": win_system_sha,
        "win_canary_sha": win_canary_sha,
        "winre_sha": winre_sha,
    }


def _sector_to_mbr_chs(sector: int, heads: int = 255, sectors: int = 63) -> bytes:
    """Encode an LBA sector as MBR CHS bytes (head, sector, cylinder) like libparted."""
    real_c = sector // (heads * sectors)
    real_h = (sector // sectors) % heads
    real_s = sector % sectors
    if real_c > 1021:  # libparted MAX_CHS_CYLINDER
        real_c = 1023
        real_h = heads - 1
        real_s = sectors - 1
    head = real_h & 0xFF
    sector_byte = (real_s + 1 + ((real_c >> 8) << 6)) & 0xFF
    cylinder = real_c & 0xFF
    return bytes((head, sector_byte, cylinder))


def _rewrite_mbr_chs_for_block_device_geometry(
    raw_disk: Path, *, heads: int = 255, sectors: int = 63
) -> None:
    """Align fixture MBR CHS with what libparted reports for a real block device.

    libparted on a regular file defaults to a 4-head/32-sector CHS geometry, while
    Linux block devices (including virtio-blk) expose a 255-head/63-sector bios_geom.
    When an installer recreates the owned partition, libparted recomputes that entry's
    CHS from the block-device geometry; unmodified entries keep their original bytes.
    Rewriting the fixture entries to the block-device geometry removes this host-file
    artifact so exact MBR preservation checks remain strict.
    """
    with raw_disk.open("rb") as fh:
        data = bytearray(fh.read(512))
    if len(data) != 512 or data[510:512] != b"\x55\xaa":
        raise RuntimeError(f"Invalid fixture MBR while aligning CHS geometry: {raw_disk}")
    for idx in range(4):
        off = 446 + idx * 16
        lba, length = struct.unpack_from("<II", data, off + 8)
        if data[off + 4] == 0 or lba == 0 or length == 0:
            continue
        data[off + 1 : off + 4] = _sector_to_mbr_chs(lba, heads, sectors)
        data[off + 5 : off + 8] = _sector_to_mbr_chs(lba + length - 1, heads, sectors)
    with raw_disk.open("r+b") as fh:
        fh.seek(0)
        fh.write(data)


def _describe_mbr_tail_changes(before_mbr: bytes, after_mbr: bytes) -> str:
    changes: list[str] = []
    for label, lo, hi in (("signature", 440, 444), ("reserved", 444, 446), ("bootsig", 510, 512)):
        if before_mbr[lo:hi] != after_mbr[lo:hi]:
            changes.append(f"{label}:{before_mbr[lo:hi].hex()}->{after_mbr[lo:hi].hex()}")
    for idx in range(4):
        off = 446 + idx * 16
        before_entry = before_mbr[off : off + 16]
        after_entry = after_mbr[off : off + 16]
        if before_entry != after_entry:
            changes.append(f"p{idx + 1}:{before_entry.hex()}->{after_entry.hex()}")
    return ",".join(changes) or "none"


def _normalize_sfdisk_layout(text: str) -> str:
    """Drop the temporary image filename from sfdisk -d while preserving label, label-id, sector-size, and every partition entry."""
    lines: list[str] = []
    for raw in text.splitlines():
        if raw.startswith("device:"):
            continue
        if " : start=" in raw:
            _, rest = raw.split(" : ", 1)
            lines.append(f"PART : {rest}")
        else:
            lines.append(raw)
    return "\n".join(lines)


def _parse_sfdisk_entries(text: str) -> tuple[list[str], list[dict[str, str]]]:
    """Parse normalized sfdisk -d output into (header_lines, partition_dicts)."""
    headers: list[str] = []
    parts: list[dict[str, str]] = []
    for raw in _normalize_sfdisk_layout(text).splitlines():
        if not raw.strip():
            continue
        if raw.startswith("PART : "):
            body = raw[len("PART : "):]
            entry: dict[str, str] = {"bootable": "false"}
            for token in (t.strip() for t in body.split(",")):
                if token == "bootable":
                    entry["bootable"] = "true"
                elif "=" in token:
                    k, v = token.split("=", 1)
                    entry[k.strip()] = v.strip()
            parts.append(entry)
        else:
            headers.append(raw.strip())
    return headers, parts


def verify_mbr_layout_preservation(
    before_text: str,
    after_text: str,
    *,
    owned_target_part_num: int | None = None,
    owned_target_max_shrink_sectors: int = 0,
    expect_target_part_removed: int | None = None,
) -> tuple[bool, int]:
    """Verify MBR headers and every unowned partition are strictly identical.

    Returns (ok, owned_target_shrink_sectors). By default requires exact
    normalized identity across all partitions. When expect_target_part_removed
    is set (post-uninstall), requires that exact owned partition to be absent
    and every other partition + header to remain strictly identical.
    """
    if expect_target_part_removed is not None:
        b_hdr, b_parts = _parse_sfdisk_entries(before_text)
        a_hdr, a_parts = _parse_sfdisk_entries(after_text)
        rem_idx = expect_target_part_removed - 1
        if b_hdr != a_hdr or rem_idx < 0 or rem_idx >= len(b_parts):
            return False, 0
        expected_remaining = [p for i, p in enumerate(b_parts) if i != rem_idx]
        return (a_parts == expected_remaining), 0
    if _normalize_sfdisk_layout(after_text) == _normalize_sfdisk_layout(before_text):
        return True, 0
    if owned_target_part_num is None or owned_target_max_shrink_sectors <= 0:
        return False, 0

    b_hdr, b_parts = _parse_sfdisk_entries(before_text)
    a_hdr, a_parts = _parse_sfdisk_entries(after_text)
    if b_hdr != a_hdr or len(b_parts) != len(a_parts):
        return False, 0

    owned_idx = owned_target_part_num - 1
    if owned_idx < 0 or owned_idx >= len(b_parts):
        return False, 0

    shrink = 0
    for idx, (bp, ap) in enumerate(zip(b_parts, a_parts)):
        if idx != owned_idx:
            if bp != ap:
                return False, 0
            continue
        # Owned partition may only shrink by <= owned_target_max_shrink_sectors;
        # start, type, and bootable flag must remain strictly identical.
        for key in ("start", "type", "bootable"):
            if bp.get(key) != ap.get(key):
                return False, 0
        try:
            b_sz = int(bp["size"])
            a_sz = int(ap["size"])
        except (KeyError, ValueError):
            return False, 0
        delta = b_sz - a_sz
        if delta < 0 or delta > owned_target_max_shrink_sectors:
            return False, 0
        shrink = delta
    return True, shrink


def verify_host_windows_bios_baseline(
    work: Path,
    disk_info: dict,
    *,
    owned_target_part_num: int | None = None,
    owned_target_max_shrink_sectors: int = 0,
    expect_target_part_removed: int | None = None,
) -> dict[str, bool | int]:
    raw_check = work / "verify-bios.raw"
    _run(["qemu-img", "convert", "-f", "qcow2", "-O", "raw", str(disk_info["qcow2"]), str(raw_check)])
    try:
        mbr_sig_after = read_mbr_sig(raw_check)
        mbr_layout_after = _run(["sfdisk", "-d", str(raw_check)], capture=True).stdout
        layout_identical = _normalize_sfdisk_layout(mbr_layout_after) == _normalize_sfdisk_layout(disk_info["mbr_layout_before"])
        layout_preserved, owned_shrink_sectors = verify_mbr_layout_preservation(
            disk_info["mbr_layout_before"],
            mbr_layout_after,
            owned_target_part_num=owned_target_part_num,
            owned_target_max_shrink_sectors=owned_target_max_shrink_sectors,
            expect_target_part_removed=expect_target_part_removed,
        )
        loop_dev = _run(["sudo", "losetup", "-fP", "--show", str(raw_check)], capture=True).stdout.strip()
        try:
            _run(["sudo", "udevadm", "settle"])
            p1, p2 = f"{loop_dev}p1", f"{loop_dev}p2"
            mnt = work / "verify-bios-mnt"
            mnt.mkdir(parents=True, exist_ok=True)
            _run(["sudo", "mount", "-t", "ntfs-3g", "-o", "ro", p1, str(mnt)])
            try:
                bm_sha = _sha256_file(mnt / "bootmgr")
                bcd_sha = _sha256_file(mnt / "Boot/BCD")
                sys_sha = _sha256_file(mnt / "Windows/System32/config/SYSTEM")
                can_sha = _sha256_file(mnt / "Windows/gaslux-canary.txt")
            finally:
                _run(["sudo", "umount", str(mnt)])
            _run(["sudo", "mount", "-t", "ntfs-3g", "-o", "ro", p2, str(mnt)])
            try:
                winre_sha = _sha256_file(mnt / "Recovery/WindowsRE/winre.wim")
            finally:
                _run(["sudo", "umount", str(mnt)])
        finally:
            _run(["sudo", "losetup", "-d", loop_dev])
    finally:
        raw_check.unlink(missing_ok=True)

    checks: dict[str, bool | int] = {
        "mbrSignatureUnchanged": mbr_sig_after == disk_info["mbr_sig_hex"],
        "mbrLayoutPreserved": layout_preserved,
        "mbrLayoutExact": layout_identical,
        "mbrOwnedTargetShrinkSectors": owned_shrink_sectors,
        "bootmgrUnchanged": bm_sha == disk_info["win_bootmgr_sha"],
        "bcdUnchanged": bcd_sha == disk_info["win_bcd_sha"],
        "systemHiveUnchanged": sys_sha == disk_info["win_system_sha"],
        "canaryUnchanged": can_sha == disk_info["win_canary_sha"],
        "winreUnchanged": winre_sha == disk_info["winre_sha"],
    }
    required_ok = all(
        v for k, v in checks.items()
        if k not in ("mbrLayoutExact", "mbrOwnedTargetShrinkSectors")
    )
    if not required_ok:
        detail = ""
        if not layout_preserved:
            detail = (
                f"\n--- mbrLayoutBefore ---\n{_normalize_sfdisk_layout(disk_info['mbr_layout_before'])}"
                f"\n--- mbrLayoutAfter ---\n{_normalize_sfdisk_layout(mbr_layout_after)}"
            )
        raise RuntimeError(f"Host Windows BIOS/MBR baseline verification failed: {checks!r}{detail}")
    return checks


def enter_root_and_verify_uid0(console: object, password: str, *, timeout_s: int = 30) -> None:
    """Elevate to root via sudo -i using only the public SerialConsole contract.

    Works identically across Pop!_OS/Q4OS/CachyOS (_buf) and Nobara (buf) without
    accessing private buffer attributes, and verifies guest UID 0 explicitly.
    """
    console.clear_buf()
    console.sendline("sudo -i")
    resp = console.read_until([b"password for ", b"Password:", b"root@", b"# "], timeout_s=timeout_s)
    if b"password for " in resp or b"Password:" in resp:
        console.sendline(password)
        auth_resp = console.read_until(
            [b"Sorry, try again", b"incorrect password", b"root@", b"# "],
            timeout_s=timeout_s,
        )
        if b"Sorry, try again" in auth_resp or b"incorrect password" in auth_resp:
            raise RuntimeError("sudo authentication failed during root elevation")
    console.clear_buf()
    console.sendline(
        'test "$(id -u)" -eq 0 && printf "\\nGASLUX_PRIV_UID_OK=0\\n" || printf "\\nGASLUX_PRIV_UID_OK=1\\n"'
    )
    uid_resp = console.read_until(
        [
            b"\nGASLUX_PRIV_UID_OK=0\r",
            b"\nGASLUX_PRIV_UID_OK=0\n",
            b"\nGASLUX_PRIV_UID_OK=1\r",
            b"\nGASLUX_PRIV_UID_OK=1\n",
        ],
        timeout_s=timeout_s,
    )
    if b"\nGASLUX_PRIV_UID_OK=0\r" not in uid_resp and b"\nGASLUX_PRIV_UID_OK=0\n" not in uid_resp:
        raise RuntimeError("Privilege escalation failed: guest UID is not 0")


def build_apt_update_check_script(grub_cfg_path: str = "/boot/grub/grub.cfg") -> str:
    """Return a fail-closed bash command that performs a real APT upgrade check.

    Requires (without pipeline exit-status masking):
    - Successful repository metadata refresh (bounded lock wait).
    - Successful `apt-get -s upgrade` simulation and deterministic candidate selection.
    - Explicit `UPDATE_NOT_AVAILABLE` when no upgrade candidate exists.
    - Nonempty installed before/after versions and strict `dpkg --compare-versions gt`.
    - Successful `dpkg --audit` with empty output and existing GRUB config.
    """
    return (
        "export DEBIAN_FRONTEND=noninteractive; "
        "upd_ok=0; "
        "for _i in $(seq 1 40); do "
        "  if apt-get -o DPkg::Lock::Timeout=120 update -qq; then upd_ok=1; break; fi; "
        "  sleep 3; "
        "done; "
        "pkg_name=\"\"; pkg_before=\"\"; pkg_after=\"\"; upd_status=\"\"; upd_rc=1; "
        "if [ \"$upd_ok\" -ne 1 ]; then "
        "  upd_status=REPO_REFRESH_FAILED; "
        "elif ! sim_out=$(apt-get -s upgrade); then "
        "  upd_status=SIMULATION_FAILED; "
        "else "
        "  pkg_name=$(printf '%s\\n' \"$sim_out\" | awk '/^Inst /{print $2; exit}'); "
        "  if [ -z \"$pkg_name\" ]; then "
        "    upd_status=UPDATE_NOT_AVAILABLE; "
        "  else "
        "    pkg_before=$(dpkg-query -W -f='${Version}' \"$pkg_name\" 2>/dev/null || true); "
        "    if [ -z \"$pkg_before\" ]; then "
        "      upd_status=PACKAGE_NOT_INSTALLED; "
        "    elif ! apt-get -y -o DPkg::Lock::Timeout=120 -o Dpkg::Options::='--force-confold' install --only-upgrade \"$pkg_name\"; then "
        "      upd_status=UPGRADE_COMMAND_FAILED; "
        "    elif ! audit_out=$(dpkg --audit); then "
        "      upd_status=DPKG_AUDIT_FAILED; "
        "    elif [ -n \"$audit_out\" ]; then "
        "      upd_status=DPKG_AUDIT_DIRTY; "
        "    else "
        "      pkg_after=$(dpkg-query -W -f='${Version}' \"$pkg_name\" 2>/dev/null || true); "
        "      if [ -n \"$pkg_before\" ] && [ -n \"$pkg_after\" ] "
        "         && dpkg --compare-versions \"$pkg_after\" gt \"$pkg_before\" "
        f"         && [ -f \"{grub_cfg_path}\" ]; then "
        "        upd_status=UPDATED; upd_rc=0; "
        "      else "
        "        upd_status=VERSION_ADVANCE_FAILED; "
        "      fi; "
        "    fi; "
        "  fi; "
        "fi; "
        "echo \"GASLUX_RECEIPT_UPDATE_PKG_NAME=$pkg_name\"; "
        "echo \"GASLUX_RECEIPT_UPDATE_PKG_BEFORE=$pkg_before\"; "
        "echo \"GASLUX_RECEIPT_UPDATE_PKG_AFTER=$pkg_after\"; "
        "echo \"GASLUX_RECEIPT_UPDATE_STATUS=$upd_status\"; "
        "echo \"GASLUX_RECEIPT_UPDATE_RC=$upd_rc\""
    )


def capture_mbr_and_gap_digests(raw_disk: Path, *, first_part_sector: int = 2048) -> dict[str, str | int]:
    """Capture SHA-256 digests of 440-byte MBR code, protected tail (440-511), and post-MBR gap."""
    gap_bytes = (first_part_sector - 1) * 512
    if gap_bytes <= 0:
        raise RuntimeError(f"Invalid post-MBR embedding gap size: {gap_bytes}")
    with raw_disk.open("rb") as fh:
        mbr = fh.read(512)
        gap = fh.read(gap_bytes)
    if len(mbr) != 512 or len(gap) != gap_bytes:
        raise RuntimeError(f"Short read capturing MBR/gap from {raw_disk}")
    return {
        "mbrCode440Sha256": hashlib.sha256(mbr[:440]).hexdigest(),
        "mbrTail72Sha256": hashlib.sha256(mbr[440:512]).hexdigest(),
        "embeddingGapSha256": hashlib.sha256(gap).hexdigest(),
        "embeddingGapBytes": gap_bytes,
        "mbrBeforeHex": mbr.hex(),
    }


def verify_mbr_and_gap_restored(
    raw_disk: Path,
    expected: dict[str, str | int],
    *,
    owned_target_part_num: int | None = None,
    owned_target_max_shrink_sectors: int = 0,
) -> dict[str, bool]:
    """Independently compare restored 440-byte MBR code, tail 440-511, and embedding gap.

    By default (owned_target_part_num=None), all 72 bytes of 440-511 must match exactly.
    When authorized (e.g. Pop!_OS distinst/libparted 1-sector rounding on owned p3), ONLY
    that owned entry's uint32 LE sector count may shrink by up to
    owned_target_max_shrink_sectors; all unowned entries, status/type/start bytes,
    disk signature, reserved bytes, boot signature, bootcode, and gap must stay exact.
    """
    gap_bytes = int(expected["embeddingGapBytes"])
    first_part_sector = (gap_bytes // 512) + 1
    actual = capture_mbr_and_gap_digests(raw_disk, first_part_sector=first_part_sector)
    tail_exact = actual["mbrTail72Sha256"] == expected["mbrTail72Sha256"]
    tail_ok = tail_exact
    if not tail_exact and owned_target_part_num is not None and owned_target_max_shrink_sectors > 0:
        if owned_target_part_num < 1 or owned_target_part_num > 4:
            raise RuntimeError(f"Invalid owned MBR partition number: {owned_target_part_num}")
        before_mbr = bytes.fromhex(str(expected["mbrBeforeHex"]))
        after_mbr = bytes.fromhex(str(actual["mbrBeforeHex"]))
        entry_off = 446 + (owned_target_part_num - 1) * 16
        entry_end = entry_off + 16
        protected_ok = (
            after_mbr[440:446] == before_mbr[440:446]
            and after_mbr[446:entry_off] == before_mbr[446:entry_off]
            and after_mbr[entry_end:510] == before_mbr[entry_end:510]
            and after_mbr[510:512] == before_mbr[510:512]
        )
        # First 12 bytes = status(1) + chs_first(3) + type(1) + chs_last(3) + lba_start(4).
        # Last 4 bytes = uint32 LE sector count. Every byte except the owned entry's
        # sector count must stay exact; only a bounded sector-count shrink is allowed.
        before_entry = before_mbr[entry_off:entry_end]
        after_entry = after_mbr[entry_off:entry_end]
        before_sectors = int.from_bytes(before_entry[12:16], "little")
        after_sectors = int.from_bytes(after_entry[12:16], "little")
        delta = before_sectors - after_sectors
        owned_entry_ok = (
            after_entry[:12] == before_entry[:12]
            and 0 <= delta <= owned_target_max_shrink_sectors
        )
        tail_ok = protected_ok and owned_entry_ok

    checks = {
        "mbrCode440Restored": actual["mbrCode440Sha256"] == expected["mbrCode440Sha256"],
        "mbrTail72Preserved": tail_ok,
        "embeddingGapRestored": actual["embeddingGapSha256"] == expected["embeddingGapSha256"],
    }
    if not all(checks.values()):
        before_mbr = bytes.fromhex(str(expected["mbrBeforeHex"]))
        after_mbr = bytes.fromhex(str(actual["mbrBeforeHex"]))
        tail_changes = _describe_mbr_tail_changes(before_mbr, after_mbr)
        raise RuntimeError(
            f"MBR/embedding-gap restoration readback failed: {checks!r} tailChanges={tail_changes}"
        )
    return checks


def verify_post_uninstall_mbr_bytes(
    raw_disk: Path,
    expected: dict[str, str | int],
    *,
    removed_part_num: int = 3,
) -> dict[str, bool]:
    """BIOS-781-17: after owned partition removal, verify ONLY that 16-byte entry was cleared.

    Checks bytes 0-439 (bootstrap), 440-443 (disk signature), 444-445 (reserved),
    all unrelated 16-byte partition entries, 510-511 (0x55AA), and embedding gap
    remain strictly identical to the pre-install snapshot.
    """
    if removed_part_num < 1 or removed_part_num > 4:
        raise RuntimeError(f"Invalid MBR partition number: {removed_part_num}")
    before_mbr = bytes.fromhex(str(expected["mbrBeforeHex"]))
    gap_bytes = int(expected["embeddingGapBytes"])
    with raw_disk.open("rb") as fh:
        after_mbr = fh.read(512)
        after_gap = fh.read(gap_bytes)
    if len(after_mbr) != 512 or len(after_gap) != gap_bytes:
        raise RuntimeError(f"Short read verifying post-uninstall MBR/gap on {raw_disk}")

    entry_off = 446 + (removed_part_num - 1) * 16
    entry_end = entry_off + 16
    unrelated_entries_ok = (
        after_mbr[446:entry_off] == before_mbr[446:entry_off]
        and after_mbr[entry_end:510] == before_mbr[entry_end:510]
    )
    checks = {
        "mbrCode440Unchanged": after_mbr[:440] == before_mbr[:440],
        "diskSignatureUnchanged": after_mbr[440:444] == before_mbr[440:444],
        "reservedBytesUnchanged": after_mbr[444:446] == before_mbr[444:446],
        "unrelatedEntriesUnchanged": unrelated_entries_ok,
        "removedEntryCleared": after_mbr[entry_off:entry_end] == b"\x00" * 16,
        "bootSignatureUnchanged": after_mbr[510:512] == before_mbr[510:512],
        "embeddingGapUnchanged": hashlib.sha256(after_gap).hexdigest() == expected["embeddingGapSha256"],
    }
    if not all(checks.values()):
        raise RuntimeError(f"BIOS-781-17 post-uninstall MBR/gap byte verification failed: {checks!r}")
    return checks


def require_positive_rollback_restored(
    rollback_serial_text: str,
    *,
    allowed_modes: tuple[str, ...] = ("mbr-and-gap",),
) -> str:
    """BIOS-781-19/20: enforce authoritative ROLLBACK_STATUS=RESTORED mode=<mode> contract.

    Matches assets/live/libertix-rollback-common.sh:
      - ROLLBACK_STATUS=RESTORED mode=mbr-and-gap
      - ROLLBACK_STATUS=RESTORED mode=legacy-mbr-only
    Rejects NOT_REQUIRED, RECOVERY_REQUIRED, missing, bare status without mode=,
    disallowed/unknown modes, or contradictory multiple status/mode lines.
    """
    matches = re.findall(
        r"(?m)^ROLLBACK_STATUS=([A-Z0-9_]+)(?:[ \t]+([^\r\n]*))?\r?$",
        rollback_serial_text,
    )
    if not matches:
        raise RuntimeError(
            "BIOS-781-19/20: explicit ROLLBACK_STATUS=RESTORED mode=... required before authorizing uninstall"
        )
    if any(status == "NOT_REQUIRED" for status, _detail in matches):
        raise RuntimeError(
            "BIOS-781-16/19/20: ROLLBACK_STATUS=NOT_REQUIRED rejected when restoration is expected"
        )
    non_restored = [(s, d) for s, d in matches if s != "RESTORED"]
    if non_restored:
        raise RuntimeError(
            f"BIOS-781-19/20: contradictory or non-RESTORED rollback statuses rejected: {non_restored!r}"
        )
    modes: set[str] = set()
    for _status, detail in matches:
        m = re.fullmatch(r"mode=([a-z0-9-]+)", detail.strip())
        if not m:
            raise RuntimeError(
                f"BIOS-781-20: ROLLBACK_STATUS=RESTORED requires exact 'mode=<mode>', got {detail!r}"
            )
        mode = m.group(1)
        if mode not in allowed_modes:
            raise RuntimeError(
                f"BIOS-781-20: ROLLBACK_STATUS=RESTORED mode={mode!r} not in allowed modes {allowed_modes!r}"
            )
        modes.add(mode)
    if len(modes) != 1:
        raise RuntimeError(
            f"BIOS-781-20: contradictory rollback restore modes rejected: {sorted(modes)!r}"
        )
    return next(iter(modes))


def validate_rollback_and_uninstall_evidence(
    rollback_serial_text: str,
    *,
    rollback_ok: bool,
    uninstall_ok: bool,
    mbr_gap_restored: bool,
    allowed_modes: tuple[str, ...] = ("mbr-and-gap",),
) -> dict[str, str]:
    """Enforce BIOS-781-16/17/19/20: require explicit RESTORED mode, verified bytes, and independent uninstall."""
    mode = require_positive_rollback_restored(rollback_serial_text, allowed_modes=allowed_modes)
    if not rollback_ok:
        raise RuntimeError("BIOS-781-16: bootloader rollback did not succeed")
    if not mbr_gap_restored:
        raise RuntimeError("BIOS-781-16: host-side MBR/embedding-gap byte restoration not verified")
    if not uninstall_ok:
        raise RuntimeError(
            "BIOS-781-16: rollback alone cannot certify Linux uninstall; uninstall phase did not pass"
        )
    return {"rollback": "PASS", "rollbackMode": mode, "uninstall": "PASS", "mbrGapVerified": "PASS"}


def build_bios_rollback_script(
    *,
    lib_dir_var: str,
    install_script_name: str,
    rollback_fn: str,
    root_label: str,
    disk_info: dict,
    extra_exports: str = "",
) -> str:
    """Build the guest Phase 4 BIOS/MBR cold-boot rollback script (shared across distros)."""
    return (
        "#!/usr/bin/env bash\n"
        "set -Eeuo pipefail\n"
        f"export {lib_dir_var}=/usr/local/lib/libertix\n"
        f"mkdir -p \"${lib_dir_var}/schemas\" /run/gaslux-state /run/libertix\n"
        f"cp -rf /mnt/seed/live/* \"${lib_dir_var}/\"\n"
        f"cp -rf /mnt/seed/schemas/* \"${lib_dir_var}/schemas/\"\n"
        f"chmod +x \"${lib_dir_var}\"/*.sh \"${lib_dir_var}\"/*.py\n"
        f"export PYTHONPATH=\"${lib_dir_var}/pydeps${{PYTHONPATH:+:$PYTHONPATH}}\"\n"
        "cp /mnt/seed/handoff/installation-plan.json /run/gaslux-state/installation-plan.json\n"
        "cp /mnt/seed/handoff/installation-state.json /run/gaslux-state/installation-state.json\n"
        "export INSTALLATION_PLAN_PATH=/run/gaslux-state/installation-plan.json\n"
        "export INSTALLATION_STATE_PATH=/run/gaslux-state/installation-state.json\n"
        "export GASLUX_DISPOSABLE_VM=I_ACCEPT_DISPOSABLE_VM_ONLY\n"
        "export LIBERTIX_FIRMWARE_MODE=bios\n"
        "export EXPECTED_PARTITION_STYLE=mbr\n"
        "export SECURE_BOOT_ENABLED=false\n"
        f"{extra_exports}"
        f"export RECOVERY_RUN_ID='{disk_info['run_id']}'\n"
        "export RECOVERY_ROOT_WINDOWS='C:\\LibertixRecovery'\n"
        f"export EXPECTED_MBR_DISK_SIG='{disk_info['mbr_sig']}'\n"
        f"export TARGET_DISK_SIZE_BYTES='{disk_info['disk_bytes']}'\n"
        f"export TARGET_DISK_PARTITION_TABLE_ID='mbr:{disk_info['mbr_sig_hex']}'\n"
        "export TARGET_LOGICAL_SECTOR_SIZE_BYTES=512\n"
        f"export WINDOWS_PARTITION_OFFSET_BYTES='{disk_info['win_off']}'\n"
        f"export WINDOWS_BOOT_PARTITION_OFFSET_BYTES='{disk_info['win_off']}'\n"
        "export MBR_BACKUP=/run/libertix/mbr-before-grub.bin\n"
        f"export NEW_PART=\"$(blkid -L {root_label})\"\n"
        "export WINDOWS_PART=\"$(blkid -L Windows)\"\n"
        "export WINDOWS_DISK=\"/dev/$(lsblk -dnro PKNAME \"$WINDOWS_PART\" | head -n1)\"\n"
        "export DISK=\"$WINDOWS_DISK\"\n"
        "die() { echo \"ERROR: $*\" >&2; exit 1; }\n"
        "run_logged() { echo \"+ $*\"; \"$@\"; }\n"
        "partition_number() { lsblk -dnro PARTN \"$1\"; }\n"
        "windows_path_to_relative() { local p=\"${1#*:}\"; p=\"${p//\\\\//}\"; printf '%s\\n' \"${p#/}\"; }\n"
        f"source \"${lib_dir_var}/libertix-storage-common.sh\"\n"
        f"source \"${lib_dir_var}/libertix-rollback-common.sh\"\n"
        f"source \"${lib_dir_var}/libertix-live-context.sh\"\n"
        f"source \"${lib_dir_var}/{install_script_name}\"\n"
        "set +e\n"
        f"( {rollback_fn} )\n"
        "rb_rc=$?\n"
        "set -e\n"
        "printf '\\nGASLUX_RECEIPT_ROLLBACK_RC=%s\\n' \"$rb_rc\"\n"
        "exit \"$rb_rc\"\n"
    )


def build_bios_uninstall_script(
    *,
    root_label: str,
    disk_info: dict,
    part_num: int = 3,
) -> str:
    """Build the guest Phase 5 owned-partition uninstall script (runs only after verified RESTORED)."""
    return (
        "#!/usr/bin/env bash\n"
        "set -Eeuo pipefail\n"
        f"RECOVERY_RUN_ID='{disk_info['run_id']}'\n"
        f"EXPECTED_SIG='{disk_info['mbr_sig']}'\n"
        f"NEW_PART=\"$(blkid -L {root_label})\"\n"
        "WINDOWS_PART=\"$(blkid -L Windows)\"\n"
        "WINDOWS_DISK=\"/dev/$(lsblk -dnro PKNAME \"$WINDOWS_PART\" | head -n1)\"\n"
        "NEW_PARENT=\"/dev/$(lsblk -dnro PKNAME \"$NEW_PART\" | head -n1)\"\n"
        "ACTUAL_SIG=\"$(sfdisk --disk-id \"$WINDOWS_DISK\" | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]')\"\n"
        "PART_NUM=\"$(lsblk -dnro PARTN \"$NEW_PART\")\"\n"
        "un_rc=1\n"
        f"if [ \"$NEW_PARENT\" = \"$WINDOWS_DISK\" ] && [ \"$ACTUAL_SIG\" = \"$(printf '%s' \"$EXPECTED_SIG\" | tr '[:upper:]' '[:lower:]')\" ] && [ \"$PART_NUM\" = \"{part_num}\" ]; then\n"
        "  mkdir -p /mnt/uninst\n"
        "  if mount -o ro \"$NEW_PART\" /mnt/uninst && [ -f /mnt/uninst/.gaslux-stage-owner ]; then\n"
        "    OWNER=\"$(tr -d '[:space:]' < /mnt/uninst/.gaslux-stage-owner)\"\n"
        "    umount /mnt/uninst\n"
        "    if [ \"$OWNER\" = \"$RECOVERY_RUN_ID\" ]; then\n"
        "      wipefs -a \"$NEW_PART\"\n"
        f"      parted -s \"$WINDOWS_DISK\" rm {part_num}\n"
        "      udevadm settle || true\n"
        "      printf '\\nGASLUX_RECEIPT_UNINSTALL_PART_NUM=%s\\n' \"$PART_NUM\"\n"
        "      printf 'GASLUX_RECEIPT_UNINSTALL_OWNER=%s\\n' \"$OWNER\"\n"
        "      un_rc=0\n"
        "    fi\n"
        "  else\n"
        "    umount /mnt/uninst 2>/dev/null || true\n"
        "  fi\n"
        "fi\n"
        "printf '\\nGASLUX_RECEIPT_UNINSTALL_RC=%s\\n' \"$un_rc\"\n"
        "exit \"$un_rc\"\n"
    )
