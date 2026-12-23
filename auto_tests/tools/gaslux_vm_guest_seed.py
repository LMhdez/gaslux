#!/usr/bin/env python3
"""Generate real guest-instrumentation seed scripts and verify serial integrity receipts.

This module provides the missing guest-side instrumentation contract for
`auto_tests/tools/gaslux_vm_lifecycle_runner.py`:
- Windows PowerShell collector (`collect-windows-integrity.ps1`) that reads real
  ESP/BCD/WinRE/canary-data SHA-256 digests and writes structured markers to COM1.
- Linux POSIX collector (`collect-linux-evidence.sh`) that reads real `/etc/os-release`,
  kernel/initrd digests, and root mount state and writes structured markers to the
  serial console.
- Fail-closed parser (`verify_windows_integrity_pair`) that ONLY marks
  `esp`, `bcd`, `winre`, and `windows_data` verified when BOTH baseline and
  windows-return serial logs contain valid 64-hex SHA-256 digests that match
  byte-for-byte.

No simulated/default markers are ever emitted.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
from typing import Any

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

INTEGRITY_FIELDS: tuple[str, ...] = ("esp", "bcd", "winre", "windows_data")

INTEGRITY_MARKER_RE = re.compile(
    r"^GASLUX_INTEGRITY_(ESP|BCD|WINRE|DATA)=([0-9a-fA-F]{64})\s*$",
    re.MULTILINE,
)

FIELD_MAP = {
    "ESP": "esp",
    "BCD": "bcd",
    "WINRE": "winre",
    "DATA": "windows_data",
}

WINDOWS_COLLECTOR_PS1 = r"""# Gaslux disposable-VM guest integrity collector
param(
  [ValidateSet("baseline", "return")]
  [string]$Phase = "baseline",
  [switch]$ScheduleReturn,
  [string]$SerialPort = "COM1",
  [string]$CanaryPath = "C:\ProgramData\Gaslux\canary.txt"
)
$ErrorActionPreference = "Stop"

function Send-Serial([string]$Line) {
  $port = New-Object System.IO.Ports.SerialPort $SerialPort, 115200, "None", 8, "One"
  $port.NewLine = "`n"
  $port.Open()
  try {
    $port.WriteLine($Line)
  } finally {
    $port.Close()
  }
}

function Get-FileSha256Lower([string]$Path) {
  if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
    throw "Missing required integrity file: $Path"
  }
  return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

$stage = "start"
trap {
  Send-Serial "GASLUX_COLLECTOR_ERROR=$Phase/$stage"
  exit 1
}
Send-Serial "GASLUX_COLLECTOR_START=$Phase"
if ($ScheduleReturn) {
  $stage = "schedule"
  if ($Phase -ne "baseline") { throw "Invalid scheduling phase" }
  $action = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File C:\Windows\GasluxIntegrity.ps1 -Phase return'
  Register-ScheduledTask -TaskName GasluxIntegrityReturn -Action $action -Trigger (New-ScheduledTaskTrigger -AtStartup) -User SYSTEM -RunLevel Highest | Out-Null
}

$stage = "esp"
# Resolve ESP BCD via temporary drive letter only if not already mounted.
$espPart = Get-Partition | Where-Object { $_.GptType -eq "{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}" } | Select-Object -First 1
if (-not $espPart) { throw "ESP partition not found" }
$assigned = $null
$espRoot = if ($espPart.DriveLetter) { "$($espPart.DriveLetter):" } else {
  $free = [char[]]([int][char]'S'..[int][char]'Z') | Where-Object { -not (Get-PSDrive -Name $_ -ErrorAction SilentlyContinue) } | Select-Object -First 1
  if (-not $free) { throw "No free drive letter for read-only ESP inspection" }
  Add-PartitionAccessPath -DiskNumber $espPart.DiskNumber -PartitionNumber $espPart.PartitionNumber -AccessPath "${free}:\"
  $assigned = $free
  "${free}:"
}

try {
  $stage = "bcd"
  $bcdHash = Get-FileSha256Lower "$espRoot\EFI\Microsoft\Boot\BCD"
  $stage = "bootmgfw"
  $espBootHash = Get-FileSha256Lower "$espRoot\EFI\Microsoft\Boot\bootmgfw.efi"
} finally {
  if ($assigned) {
    Remove-PartitionAccessPath -DiskNumber $espPart.DiskNumber -PartitionNumber $espPart.PartitionNumber -AccessPath "${assigned}:\" -ErrorAction SilentlyContinue
  }
}

$stage = "winre"
$winreInfo = (reagentc /info) -join "`n"
# Match the device path independently of the Windows display language.
$winreMatch = [regex]::Match($winreInfo, '(?i)\\\\\?\\GLOBALROOT\\device\\harddisk\d+\\partition\d+\\[^\r\n]+')
if ($LASTEXITCODE -ne 0 -or -not $winreMatch.Success) { throw "WinRE location unavailable" }
$winreDir = $winreMatch.Value.Trim()
$stream = [System.IO.File]::OpenRead("$winreDir\winre.wim")
try {
  $winreHash = (Get-FileHash -InputStream $stream -Algorithm SHA256).Hash.ToLowerInvariant()
} finally {
  $stream.Dispose()
}

$stage = "canary"
if ($Phase -eq "baseline" -and -not (Test-Path -LiteralPath $CanaryPath)) {
  $dir = Split-Path -Parent $CanaryPath
  New-Item -ItemType Directory -Force -Path $dir | Out-Null
  Set-Content -LiteralPath $CanaryPath -Value "GASLUX_CANARY_V1" -NoNewline -Encoding ASCII
}
$dataHash = Get-FileSha256Lower $CanaryPath

Send-Serial "GASLUX_INTEGRITY_ESP=$espBootHash"
Send-Serial "GASLUX_INTEGRITY_BCD=$bcdHash"
Send-Serial "GASLUX_INTEGRITY_WINRE=$winreHash"
Send-Serial "GASLUX_INTEGRITY_DATA=$dataHash"

if ($Phase -eq "baseline") {
  Send-Serial "GASLUX_WIN_READY"
} else {
  Send-Serial "GASLUX_WINDOWS_RETURN_OK"
}
"""

LINUX_COLLECTOR_SH = r"""#!/bin/sh
# Gaslux disposable-VM Linux guest evidence collector (read-only, fail-closed)
set -eu

PHASE="${1:-}"
EXPECTED_DISTRO="${2:-}"
SERIAL_DEV="${GASLUX_SERIAL_DEV:-/dev/ttyS0}"
OS_RELEASE="${GASLUX_OS_RELEASE:-/etc/os-release}"
FSTAB_PATH="${GASLUX_FSTAB_PATH:-/etc/fstab}"
BOOT_ID_PATH="${GASLUX_BOOT_ID_PATH:-/proc/sys/kernel/random/boot_id}"
BOOT_DIR="${GASLUX_BOOT_DIR:-/boot}"

emit() {
  printf '%s\n' "$1" > "$SERIAL_DEV"
}

if [ ! -r "$OS_RELEASE" ]; then
  emit "GASLUX_ERROR=missing_os_release"
  exit 1
fi

# shellcheck disable=SC1090
. "$OS_RELEASE"
DISTRO_ID="${ID:-unknown}"
emit "GASLUX_LINUX_ID=${DISTRO_ID}"

if [ -n "$EXPECTED_DISTRO" ] && [ "$DISTRO_ID" != "$EXPECTED_DISTRO" ]; then
  emit "GASLUX_ERROR=distro_mismatch:${DISTRO_ID}!=${EXPECTED_DISTRO}"
  exit 1
fi

ROOT_DEV="${GASLUX_ROOT_DEV_OVERRIDE:-$(findmnt -n -o SOURCE / 2>/dev/null || true)}"
ROOT_FSTYPE="${GASLUX_ROOT_FSTYPE_OVERRIDE:-$(findmnt -n -o FSTYPE / 2>/dev/null || true)}"
KERNEL_PATH="$(ls -1 "$BOOT_DIR"/vmlinuz-* 2>/dev/null | sort | tail -n 1 || true)"
KERNEL_SHA=""
if [ -n "$KERNEL_PATH" ] && [ -r "$KERNEL_PATH" ]; then
  KERNEL_SHA="$(sha256sum "$KERNEL_PATH" | awk '{print $1}')"
  emit "GASLUX_KERNEL_SHA256=${KERNEL_SHA}"
fi
if [ -n "$ROOT_DEV" ]; then
  emit "GASLUX_ROOT_DEV=${ROOT_DEV}"
fi
if [ -n "$ROOT_FSTYPE" ]; then
  emit "GASLUX_ROOT_FSTYPE=${ROOT_FSTYPE}"
fi

is_live_fs() {
  case "${ROOT_FSTYPE}" in
    overlay|tmpfs|squashfs|ramfs|aufs|"") return 0 ;;
    *) return 1 ;;
  esac
}

case "$PHASE" in
  install_handoff)
    if is_live_fs || [ -z "$ROOT_DEV" ] || [ ! -r "$FSTAB_PATH" ] || [ -z "$KERNEL_SHA" ]; then
      emit "GASLUX_UNVERIFIED_PHASE=install_handoff"
      exit 3
    fi
    emit "GASLUX_INSTALL_STATE_VERIFIED=1"
    emit "GASLUX_INSTALL_OK"
    ;;
  first_boot)
    if is_live_fs || [ -z "$ROOT_DEV" ] || [ -z "$KERNEL_SHA" ]; then
      emit "GASLUX_UNVERIFIED_PHASE=first_boot"
      exit 3
    fi
    emit "GASLUX_LINUX_BOOT_OK"
    ;;
  update_reboot)
    PREV_BOOT_ID="${GASLUX_PREV_BOOT_ID:-}"
    CUR_BOOT_ID=""
    if [ -r "$BOOT_ID_PATH" ]; then
      CUR_BOOT_ID="$(tr -d ' \t\r\n' < "$BOOT_ID_PATH")"
    fi
    if is_live_fs || [ -z "$KERNEL_SHA" ] || [ -z "$PREV_BOOT_ID" ] || [ -z "$CUR_BOOT_ID" ] || [ "$CUR_BOOT_ID" = "$PREV_BOOT_ID" ]; then
      emit "GASLUX_UNVERIFIED_PHASE=update_reboot"
      exit 3
    fi
    emit "GASLUX_BOOT_ID=${CUR_BOOT_ID}"
    emit "GASLUX_UPDATE_REBOOT_OK"
    ;;
  rollback)
    # Rollback cannot be self-certified solely by passing phase=rollback from a
    # Linux shell; require independent Windows-side verification in the runner.
    emit "GASLUX_UNVERIFIED_PHASE=rollback"
    exit 3
    ;;
  *)
    emit "GASLUX_ERROR=unknown_phase:${PHASE}"
    exit 2
    ;;
esac
"""


def parse_windows_integrity_markers(serial_text: str) -> dict[str, str]:
    """Parse real 64-hex SHA-256 integrity markers from a Windows COM1 serial log."""
    found: dict[str, str] = {}
    duplicates: set[str] = set()
    for match in INTEGRITY_MARKER_RE.finditer(serial_text):
        key = FIELD_MAP[match.group(1)]
        digest = match.group(2).lower()
        if not SHA256_RE.fullmatch(digest):
            continue
        if key in found:
            duplicates.add(key)
        found[key] = digest
    return {key: digest for key, digest in found.items() if key not in duplicates}


def verify_windows_integrity_pair(
    baseline_serial_log: Path,
    return_serial_log: Path,
) -> tuple[dict[str, bool], dict[str, str], dict[str, str]]:
    """Verify ESP, BCD, WinRE, and canary data hashes match between baseline and return boots.

    Returns (verified_flags, baseline_hashes, return_hashes).
    Never returns True for any field that is missing or mismatched.
    """
    baseline_text = (
        baseline_serial_log.read_text(encoding="utf-8", errors="replace")
        if baseline_serial_log.exists()
        else ""
    )
    return_text = (
        return_serial_log.read_text(encoding="utf-8", errors="replace")
        if return_serial_log.exists()
        else ""
    )
    baseline = parse_windows_integrity_markers(baseline_text)
    returned = parse_windows_integrity_markers(return_text)
    verified = {
        field: (
            field in baseline
            and field in returned
            and SHA256_RE.fullmatch(baseline[field]) is not None
            and baseline[field] == returned[field]
        )
        for field in INTEGRITY_FIELDS
    }
    return verified, baseline, returned


def write_guest_seed_bundle(
    output_dir: Path,
    *,
    distro: str,
    firmware: str,
    candidate_head: str | None = None,
) -> dict[str, Any]:
    """Write the disposable VM guest instrumentation bundle and manifest with SHA-256 digests."""
    output_dir.mkdir(parents=True, exist_ok=True)
    ps1_path = output_dir / "collect-windows-integrity.ps1"
    sh_path = output_dir / "collect-linux-evidence.sh"
    ps1_bytes = WINDOWS_COLLECTOR_PS1.encode("utf-8")
    sh_bytes = LINUX_COLLECTOR_SH.encode("utf-8")
    ps1_path.write_bytes(ps1_bytes)
    sh_path.write_bytes(sh_bytes)
    sh_path.chmod(0o755)
    manifest = {
        "schema": "gaslux-vm-guest-seed-v1",
        "distro": distro,
        "firmware": firmware,
        "candidate_head": candidate_head,
        "files": {
            ps1_path.name: hashlib.sha256(ps1_bytes).hexdigest(),
            sh_path.name: hashlib.sha256(sh_bytes).hexdigest(),
        },
        "simulated_markers": False,
    }
    manifest_path = output_dir / "seed-manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return manifest
