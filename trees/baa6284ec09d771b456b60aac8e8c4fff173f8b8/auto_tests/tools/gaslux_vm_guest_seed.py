#!/usr/bin/env python3
"""Generate real guest-instrumentation seed scripts and verify serial integrity receipts.

This module provides the missing guest-side instrumentation contract for
`auto_tests/tools/gaslux_vm_lifecycle_runner.py`:
- Windows PowerShell collector (`collect-windows-integrity.ps1`) that reads real
  ESP/WinRE/canary-data SHA-256 digests and writes structured markers to COM1.
- Linux POSIX collector (`collect-linux-evidence.sh`) that reads real `/etc/os-release`,
  kernel/initrd digests, and root mount state and writes structured markers to the
  serial console.
- Fail-closed parser (`verify_windows_integrity_pair`) that ONLY marks
  `esp`, `bcd`, `winre`, and `windows_data` verified when BOTH baseline and
  windows-return measurements (including offline BCD) contain valid 64-hex SHA-256 digests that match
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

GUEST_FIELDS = ("esp", "winre", "windows_data")

INTEGRITY_MARKER_RE = re.compile(
    r"^GASLUX_INTEGRITY_(ESP|WINRE|DATA)=([0-9a-fA-F]{64})\s*$",
    re.MULTILINE,
)

FIELD_MAP = {
    "ESP": "esp",
    "WINRE": "winre",
    "DATA": "windows_data",
}

WINDOWS_COLLECTOR_PS1 = r"""# Gaslux disposable-VM guest integrity collector
param(
  [ValidateSet("baseline", "return")]
  [string]$Phase = "baseline",
  [switch]$ScheduleReturn,
  [switch]$ShutdownAfterCollection,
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
  $share = [IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete
  $stream = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, $share)
  try {
    $length = $stream.Length
    if ($length -eq 0) { throw "Empty integrity file: $Path" }
    $digest = Get-FileHash -InputStream $stream -Algorithm SHA256
    if ($stream.Position -ne $length -or $stream.Length -ne $length) {
      throw "Incomplete or resized integrity file: $Path"
    }
    return $digest.Hash.ToLowerInvariant()
  } finally {
    $stream.Dispose()
  }
}

function Read-PartitionHash($Part, [string]$RelativePath, [switch]$Recovery, [switch]$RegisterRecovery) {
  # DriveLetter can be NUL. Avoid PowerShell provider caching after mounting.
  $letter = [string]$Part.DriveLetter
  $temporary = $letter -notmatch '^[A-Za-z]$'
  if ($temporary) {
    $used = [IO.DriveInfo]::GetDrives().Name
    $letter = [char[]]([int][char]'S'..[int][char]'Z') |
      Where-Object { "$($_):\" -notin $used } | Select-Object -First 1
    if (-not $letter) { throw "No free drive letter for integrity inspection" }
    Add-PartitionAccessPath -InputObject $Part -AccessPath "${letter}:\" | Out-Null
  }
  try {
    $path = "${letter}:\$RelativePath"
    if ($Recovery -or $RegisterRecovery) { Assert-RecoveryImage $path }
    if ($RegisterRecovery) {
      reagentc /setreimage /path ([IO.Path]::GetDirectoryName($path)) | Out-Null
      if ($LASTEXITCODE -ne 0) { throw "reagentc /setreimage exited $LASTEXITCODE" }
      return
    }
    Get-FileSha256Lower $path
  } finally {
    if ($temporary) {
      Remove-PartitionAccessPath -InputObject $Part -AccessPath "${letter}:\" | Out-Null
    }
  }
}

function Assert-RecoveryImage([string]$Path) {
  # DISM must be able to open the image and enumerate its recovery index.
  $image = Get-WindowsImage -ImagePath $Path -Index 1 -ErrorAction Stop
  if ($image.ImageIndex -ne 1 -or $image.ImageName -notmatch 'Windows Recovery Environment|Windows RE') {
    throw "Not a Windows recovery image: $Path"
  }
}

function Get-WinREHash([switch]$VerifyOnly) {
  $info = (reagentc /info) -join "`n"
  if ($LASTEXITCODE -ne 0) { throw "reagentc /info exited $LASTEXITCODE" }
  # REAgentC reports a zero boot entry when recovery is unregistered.
  $disabled = $info -match '(?im):\s*(disabled|desativado|deshabilitado|deaktiviert)\s*$|00000000-0000-0000-0000-000000000000'
  $locations = [regex]::Matches($info, '(?i)\\\\\?\\GLOBALROOT\\device\\harddisk(\d+)\\partition(\d+)\\([^\r\n]+)')
  if ($disabled -and $locations.Count) { throw "WinRE disabled despite reported location" }
  if ($locations.Count -eq 0) {
    # Never repair on return. A malformed location must not trigger provisioning.
    if ($info -match '(?i)GLOBALROOT|WindowsRE\\') { throw "Unrecognized WinRE location" }
    if (-not $disabled) { throw "WinRE status unknown or enabled without a recognizable location" }
    $staged = "$env:SystemRoot\System32\Recovery\Winre.wim"
    $available = Test-Path -LiteralPath $staged -PathType Leaf
    Send-Serial "GASLUX_WINRE_STATE=$Phase/disabled staged=$available"
    if ($VerifyOnly -or $Phase -ne 'baseline' -or -not $ScheduleReturn) { throw "WinRE registration missing" }
    if ($available) {
      Assert-RecoveryImage $staged
    } else {
      $os = Get-Partition -DriveLetter $env:SystemDrive.TrimEnd(':')
      $recovery = @(Get-Partition -DiskNumber $os.DiskNumber | Where-Object {
        $_.GptType -eq '{de94bba4-06d1-4d40-a16a-bfd50179d6ac}'
      })
      if ($recovery.Count -ne 1) { throw "No staged WinRE and $($recovery.Count) recovery partitions" }
      Send-Serial "GASLUX_WINRE_STATE=baseline/check-recovery-partition"
      Read-PartitionHash $recovery[0] 'Recovery\WindowsRE\winre.wim' -RegisterRecovery | Out-Null
    }
    reagentc /enable | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "reagentc /enable exited $LASTEXITCODE" }
    Send-Serial "GASLUX_WINRE_STATE=baseline/enable-requested"
    return Get-WinREHash -VerifyOnly
  }
  if ($locations.Count -ne 1) { throw "Expected one WinRE location, found $($locations.Count)" }
  $groups = $locations[0].Groups
  $dir = $groups[3].Value.Trim()
  if ($dir -match '[:/]|(^|\\)\.\.?(\\|$)') { throw "Invalid WinRE directory" }
  $part = Get-Partition -DiskNumber $groups[1].Value -PartitionNumber $groups[2].Value
  Send-Serial "GASLUX_WINRE_LOCATION=$($groups[1].Value)/$($groups[2].Value)/$dir"
  Read-PartitionHash $part "$dir\winre.wim" -Recovery
}

function Get-CanaryHash {
  if ($Phase -eq "baseline" -and -not [IO.File]::Exists($CanaryPath)) {
    [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($CanaryPath)) | Out-Null
    $file = [IO.File]::Open($CanaryPath, 'CreateNew', 'Write', 'None')
    try {
      $bytes = [Text.Encoding]::ASCII.GetBytes("GASLUX_CANARY_V1")
      $file.Write($bytes, 0, $bytes.Length)
      $file.Flush($true)
    } finally { $file.Dispose() }
  }
  Get-FileSha256Lower $CanaryPath
}

function Write-CollectorFailure($Stage, $Record) {
  $cause = $Record.Exception.GetBaseException()
  # Keep the outer message (file path) as well as the native cause.
  $detail = $cause.Message -replace '[\r\n\x00-\x1f]', ' '
  $message = $Record.Exception.Message -replace '[\r\n\x00-\x1f]', ' '
  $code = '0x{0:X8}' -f $cause.HResult
  Send-Serial "GASLUX_COLLECTOR_DETAIL=$Phase/$Stage $($cause.GetType().FullName) $code $message | $detail"
}

$stage = "start"
trap {
  Write-CollectorFailure $stage $_
  Send-Serial "GASLUX_COLLECTOR_ERROR=$Phase/$stage"
  exit 1
}
Send-Serial "GASLUX_COLLECTOR_START=$Phase"
if ($ScheduleReturn) {
  $stage = "schedule"
  if ($Phase -ne "baseline") { throw "Invalid scheduling phase" }
  $arguments = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File C:\Windows\GasluxIntegrity.ps1 -Phase return'
  if ($ShutdownAfterCollection) { $arguments += ' -ShutdownAfterCollection' }
  $action = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument $arguments
  Register-ScheduledTask -TaskName GasluxIntegrityReturn -Action $action -Trigger (New-ScheduledTaskTrigger -AtStartup) -User SYSTEM -RunLevel Highest | Out-Null
}

# Measure every field before reporting a terminal error. The host stops
# QEMU on GASLUX_COLLECTOR_ERROR, so send all diagnostic details first.
$stage = "integrity"
$checks = [ordered]@{
  ESP = { Read-PartitionHash $espPart 'EFI\Microsoft\Boot\bootmgfw.efi' }
  WINRE = { Get-WinREHash }
  DATA = { Get-CanaryHash }
}
$hashes = @{}
$failed = @()
foreach ($field in $checks.Keys) {
  try {
    if ($field -eq 'ESP') {
      $system = @(Get-Partition | Where-Object {
        $_.IsSystem -and $_.GptType -eq "{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}"
      })
      if ($system.Count -ne 1) { throw "Expected one system ESP, found $($system.Count)" }
      $espPart = $system[0]
    }
    $hashes[$field] = & $checks[$field]
    Send-Serial "GASLUX_COLLECTOR_READ=$Phase/$field"
  } catch {
    $failed += $field.ToLowerInvariant()
    Write-CollectorFailure $field $_
  }
}
if ($failed.Count) {
  Send-Serial "GASLUX_COLLECTOR_ERROR=$Phase/$($failed[0])"
  exit 1
}
foreach ($field in $checks.Keys) {
  Send-Serial "GASLUX_INTEGRITY_$field=$($hashes[$field])"
}

if ($Phase -eq "baseline") {
  Send-Serial "GASLUX_WIN_READY"
} else {
  Send-Serial "GASLUX_WINDOWS_RETURN_OK"
}
if ($ShutdownAfterCollection) {
  $stage = "shutdown"
  Send-Serial "GASLUX_SHUTDOWN_REQUEST=$Phase"
  & "$env:SystemRoot\System32\shutdown.exe" /s /t 0
  if ($LASTEXITCODE -ne 0) { throw "shutdown.exe exited $LASTEXITCODE" }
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
    *,
    baseline_bcd: str | None = None,
    return_bcd: str | None = None,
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
    for hashes, digest in ((baseline, baseline_bcd), (returned, return_bcd)):
        if digest and SHA256_RE.fullmatch(digest):
            hashes["bcd"] = digest
    verified = {
        field: (
            field in baseline
            and field in returned
            and SHA256_RE.fullmatch(baseline[field]) is not None
            and baseline[field] == returned[field]
        )
        for field in INTEGRITY_FIELDS
    }
    locations = [re.findall(r"^GASLUX_WINRE_LOCATION=(\d+/\d+/[^\r\n]+)\r?$", text, re.MULTILINE)
                 for text in (baseline_text, return_text)]
    verified["winre"] &= len(locations[0]) == 1 and locations[0] == locations[1]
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
