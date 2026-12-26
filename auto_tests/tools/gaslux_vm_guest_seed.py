#!/usr/bin/env python3
"""Generate real guest-instrumentation seed scripts and verify serial integrity receipts.

This module provides the missing guest-side instrumentation contract for
`auto_tests/tools/gaslux_vm_lifecycle_runner.py`:
- Windows PowerShell collector (`collect-windows-integrity.ps1`) that reads real
  ESP/WinRE/canary-data SHA-256 digests, disk identity, and protected partition
  geometry and writes structured markers to COM1. Supports `baseline`, `return`,
  and `post_uninstall` phases.
- Linux POSIX collector (`collect-linux-evidence.sh`) that reads real `/etc/os-release`,
  kernel/initrd digests, root mount/UUID state, boot ID, bootloader/account checks,
  and package update transitions and writes structured markers to the serial console.
- Fail-closed parsers and verifiers (`verify_windows_integrity_pair`,
  `verify_windows_geometry`, `parse_kv_markers`, `verify_linux_boot_evidence`,
  `verify_update_reboot_evidence`) that reject missing, ambiguous, echoed,
  duplicate, or replayed markers.

No simulated/default markers are ever emitted.
"""
from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
from typing import Any
import uuid

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
UUID_RE = re.compile(r"^[0-9a-fA-F-]{8,64}$")

INTEGRITY_FIELDS: tuple[str, ...] = ("esp", "bcd", "winre", "windows_data")

GUEST_FIELDS = ("esp", "winre", "windows_data")

LIVE_FSTYPES = frozenset({"overlay", "tmpfs", "squashfs", "ramfs", "aufs", ""})

DISTRO_OS_RELEASE_MAP: dict[str, str] = {
    "mint": "linuxmint",
    "zorin": "zorin",
    "nobara": "nobara",
    "popos": "pop",
    "q4os": "debian",
    "cachyos": "cachyos",
    "bazzite": "bazzite",
}

INTEGRITY_MARKER_RE = re.compile(
    r"^GASLUX_INTEGRITY_(ESP|WINRE|DATA)=([0-9a-fA-F]{64})\s*$",
    re.MULTILINE,
)

KV_MARKER_RE = re.compile(r"^(GASLUX_[A-Z0-9_]+)=(.+?)\s*$")
SHELL_ECHO_PREFIX_RE = re.compile(
    r"^(?:[\w.@:-]+[~/$#]*\s*[#$>]\s+|(?:echo|printf)\s+)"
)

FIELD_MAP = {
    "ESP": "esp",
    "WINRE": "winre",
    "DATA": "windows_data",
}

# Informational progress lines that legitimately repeat with different values
# in one serial log (for example one GASLUX_COLLECTOR_READ per integrity field).
PROGRESS_MARKER_KEYS = frozenset({
    "GASLUX_COLLECTOR_READ",
    "GASLUX_WINRE_STATE",
    "GASLUX_COLLECTOR_DETAIL",
})
GPT_PROTECTED_TYPES = frozenset({
    "c12a7328-f81f-11d2-ba4b-00a0c93ec93b",  # EFI system partition
    "e3c9e316-0b5c-4db8-817d-f92df00215ae",  # Microsoft reserved partition
    "de94bba4-06d1-4d40-a16a-bfd50179d6ac",  # Windows recovery partition
})

WINDOWS_PHASE_MARKERS = {
    "baseline": "GASLUX_WIN_READY",
    "return": "GASLUX_WINDOWS_RETURN_OK",
    "post_uninstall": "GASLUX_WINDOWS_UNINSTALL_OK",
}


def expected_os_release_id(distro: str, release_config_path: Path | None = None) -> str:
    """Resolve the expected /etc/os-release ID for a catalog distro ID."""
    key = distro.strip().lower()
    if release_config_path is None:
        release_config_path = Path(__file__).resolve().parents[2] / "release-config.json"
    if release_config_path.is_file():
        try:
            data = json.loads(release_config_path.read_text(encoding="utf-8"))
            for row in data.get("distributions", []):
                if str(row.get("id", "")).strip().lower() == key:
                    os_id = str(row.get("osReleaseId", "")).strip().lower()
                    if os_id:
                        return os_id
        except (OSError, ValueError, TypeError):
            pass
    return DISTRO_OS_RELEASE_MAP.get(key, key)


WINDOWS_COLLECTOR_PS1 = r"""# Gaslux disposable-VM guest integrity collector
param(
  [ValidateSet("baseline", "return", "post_uninstall")]
  [string]$Phase = "baseline",
  [switch]$ScheduleReturn,
  [switch]$SchedulePostUninstall,
  [switch]$ShutdownAfterCollection,
  [switch]$RequireHostPhaseRequest,
  [string]$SerialPort = "COM1",
  [string]$CanaryPath = "C:\ProgramData\Gaslux\canary.txt",
  [string]$RunId = "",
  [switch]$RunProduct,
  [string]$ProductExe = "",
  [string]$ProductLauncherScript = "",
  [string]$ProductLauncherConfig = "",
  [string]$ProductSha256 = ""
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

function Write-WindowsIdentityObservation {
  $os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
  $version = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop
  $build = [string]$os.BuildNumber
  $edition = [string]$version.EditionID
  if ([int]$os.ProductType -ne 1 -or $build -cnotmatch '^[1-9][0-9]{4,5}$' -or
      $build -cne [string]$version.CurrentBuildNumber -or
      $edition -cnotmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$') {
    throw "Invalid Windows client identity observation"
  }
  $observation = [ordered]@{
    phase = $Phase; runId = $RunId; build = $build; edition = $edition; productType = 1
  } | ConvertTo-Json -Compress
  $encoded = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($observation))
  Send-Serial "GASLUX_WINDOWS_IDENTITY_V1=$encoded"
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

function Write-DiskGeometry {
  if (-not (Get-Command Get-Disk -ErrorAction SilentlyContinue)) { return }
  try {
    $osDrive = $env:SystemDrive.TrimEnd(':')
    $osPart = Get-Partition -DriveLetter $osDrive -ErrorAction Stop
    $disk = Get-Disk -Number $osPart.DiskNumber -ErrorAction Stop
    $diskId = "$($disk.PartitionStyle):$($disk.Guid):$($disk.UniqueId):$($disk.Size)"
    Send-Serial "GASLUX_DISK_ID=$diskId"
    $parts = @(Get-Partition -DiskNumber $osPart.DiskNumber -ErrorAction Stop | Sort-Object PartitionNumber | ForEach-Object {
      "$($_.PartitionNumber):$($_.Offset):$($_.Size):$($_.GptType)"
    })
    if ($parts.Count -gt 0) {
      Send-Serial "GASLUX_PART_GEOMETRY=$($parts -join ';')"
    }
  } catch {
    Send-Serial "GASLUX_GEOMETRY_WARN=$($_.Exception.Message -replace '[\r\n\x00-\x1f]', ' ')"
  }
}

function Get-TransactionObservation {
  param(
    [string]$TransactionPath = (Join-Path ($env:SystemDrive + '\') 'LibertixTools\uefi-transaction.json'),
    [string]$RecoveryBase = (Join-Path $env:ProgramData 'Libertix\UefiRecovery')
  )
  if (-not (Test-Path -LiteralPath $TransactionPath -PathType Leaf)) { return $null }
  function Read-ObservedJson([string]$Path) {
    $item = Get-Item -LiteralPath $Path -ErrorAction Stop
    if ($item.Length -le 0 -or $item.Length -gt 2097152) { throw "Invalid observed artifact size" }
    $bytes = [IO.File]::ReadAllBytes($Path)
    if ($bytes.Length -ne $item.Length) { throw "Observed artifact changed while reading" }
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $digest = ([BitConverter]::ToString($sha.ComputeHash($bytes))).Replace('-', '').ToLowerInvariant() }
    finally { $sha.Dispose() }
    [pscustomobject]@{
      document = ([Text.Encoding]::UTF8.GetString($bytes) | ConvertFrom-Json -ErrorAction Stop)
      sha256 = $digest
    }
  }
  $transaction = Read-ObservedJson $TransactionPath
  $id = [string]$transaction.document.RecoveryRunId
  if ($id -cnotmatch '^[0-9a-f]{32}$') { throw "Invalid observed recovery ID" }
  $root = [IO.Path]::GetFullPath((Join-Path $RecoveryBase $id))
  if (-not $root.Equals([IO.Path]::GetFullPath([string]$transaction.document.RecoveryRoot),
      [StringComparison]::OrdinalIgnoreCase)) { throw "Observed recovery root mismatch" }
  $plan = Read-ObservedJson (Join-Path $root 'installation-plan.json')
  $ledger = Read-ObservedJson (Join-Path $root 'installation-state.json')
  $baseline = Read-ObservedJson (Join-Path $root 'storage-before-installation.json')
  if ([string]$plan.document.planId -cne $id -or
      [string]$plan.document.runtime.recoveryRunId -cne $id -or
      [string]$ledger.document.planId -cne $id -or
      [string]$baseline.document.planId -cne $id) { throw "Observed transaction ID mismatch" }
  return [ordered]@{
    recoveryRunId = $id
    transactionSha256 = $transaction.sha256
    planSha256 = $plan.sha256
    ledgerSha256 = $ledger.sha256
    baselineSha256 = $baseline.sha256
  }
}

function Write-StorageSnapshot {
  $osParts = @(Get-Partition -DriveLetter $env:SystemDrive.TrimEnd(':') -ErrorAction Stop)
  if ($osParts.Count -ne 1) { throw "Windows partition is missing or ambiguous" }
  $osPart = $osParts[0]
  $disks = @(Get-Disk -ErrorAction Stop | ForEach-Object {
    $disk = $_
    $parts = @(Get-Partition -DiskNumber $disk.Number -ErrorAction Stop | ForEach-Object {
      [ordered]@{
        number = [int]$_.PartitionNumber
        offsetBytes = [long]$_.Offset
        sizeBytes = [long]$_.Size
        guid = [string]$_.Guid
        gptType = [string]$_.GptType
        mbrType = [int]$_.MbrType
        isActive = [bool]$_.IsActive
        isHidden = [bool]$_.IsHidden
        isReadOnly = [bool]$_.IsReadOnly
        noDefaultDriveLetter = [bool]$_.NoDefaultDriveLetter
      }
    })
    [ordered]@{
      number = [int]$disk.Number
      uniqueId = ([string]$disk.UniqueId).Trim()
      guid = [string]$disk.Guid
      signature = [uint32]$disk.Signature
      sizeBytes = [long]$disk.Size
      partitionStyle = [string]$disk.PartitionStyle
      logicalSectorSizeBytes = [int]$disk.LogicalSectorSize
      physicalSectorSizeBytes = [int]$disk.PhysicalSectorSize
      partitions = $parts
    }
  })
  $snapshot = [ordered]@{
    schemaVersion = 1
    phase = $Phase
    runId = $RunId
    windowsDiskNumber = [int]$osPart.DiskNumber
    windowsPartitionGuid = [string]$osPart.Guid
    transactionObservation = Get-TransactionObservation
    disks = $disks
  }
  $bytes = [Text.Encoding]::UTF8.GetBytes(($snapshot | ConvertTo-Json -Depth 8 -Compress))
  if ($bytes.Length -gt 65536) { throw "Storage snapshot exceeds the size limit" }
  Send-Serial ("GASLUX_STORAGE_SNAPSHOT_V1=" + [Convert]::ToBase64String($bytes))
}

function Write-CollectorFailure($Stage, $Record) {
  $cause = $Record.Exception.GetBaseException()
  # Keep the outer message (file path) as well as the native cause.
  $detail = $cause.Message -replace '[\r\n\x00-\x1f]', ' '
  $message = $Record.Exception.Message -replace '[\r\n\x00-\x1f]', ' '
  $code = '0x{0:X8}' -f $cause.HResult
  Send-Serial "GASLUX_COLLECTOR_DETAIL=$Phase/$Stage $($cause.GetType().FullName) $code $message | $detail"
}

function Register-NextCollector([string]$NextPhase, [switch]$Replace) {
  $arguments = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File C:\Windows\GasluxIntegrity.ps1 -Phase $NextPhase"
  if ($NextPhase -eq "return") { $arguments += ' -SchedulePostUninstall' }
  if ($ShutdownAfterCollection) { $arguments += ' -ShutdownAfterCollection' }
  if ($RequireHostPhaseRequest) { $arguments += ' -RequireHostPhaseRequest' }
  if ($RunId) { $arguments += " -RunId $RunId" }
  $action = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument $arguments
  Register-ScheduledTask -TaskName GasluxIntegrityReturn -Action $action -Trigger (New-ScheduledTaskTrigger -AtStartup) -User SYSTEM -RunLevel Highest -Force:$Replace | Out-Null
}

function Wait-HostPhaseRequest([string]$RequestedPhase, [int]$TimeoutSeconds = 30) {
  if ($TimeoutSeconds -lt 1 -or $TimeoutSeconds -gt 30) {
    throw "Invalid host phase request timeout"
  }
  $port = New-Object System.IO.Ports.SerialPort $SerialPort, 115200, "None", 8, "One"
  $port.NewLine = "`n"
  $port.ReadTimeout = 1000
  $port.Open()
  try {
    $port.WriteLine("GASLUX_COLLECTOR_WAIT=${RequestedPhase}:${RunId}")
    $deadline = [DateTime]::UtcNow.AddSeconds($TimeoutSeconds)
    while ([DateTime]::UtcNow -lt $deadline) {
      try {
        $line = $port.ReadLine().TrimEnd([char]13)
        return $line -ceq "GASLUX_COLLECTOR_REQUEST=${RequestedPhase}:${RunId}"
      } catch {
        if ($_.Exception.GetBaseException() -isnot [TimeoutException]) { throw }
      }
    }
    return $false
  } finally {
    $port.Close()
  }
}

function Wait-ProductHostAck {
  $port = New-Object System.IO.Ports.SerialPort $SerialPort, 115200, "None", 8, "One"
  $port.NewLine = "`n"
  $port.ReadTimeout = 1000
  $port.Open()
  try {
    $deadline = [DateTime]::UtcNow.AddSeconds(240)
    while ([DateTime]::UtcNow -lt $deadline) {
      try {
        $line = $port.ReadLine().TrimEnd([char]13)
      } catch {
        if ($_.Exception.GetBaseException() -isnot [TimeoutException]) { throw }
        continue
      }
      if ($line.StartsWith('GASLUX_PRODUCT_ABORT=')) { throw "Host aborted product coordination" }
      if ($line.StartsWith('GASLUX_PRODUCT_ACK_V1=')) {
        $encoded = $line.Substring('GASLUX_PRODUCT_ACK_V1='.Length)
        return [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($encoded))
      }
    }
    throw "Timed out waiting for the host acknowledgement"
  } finally {
    $port.Close()
  }
}

function Send-ProductDocuments {
  $transactionPath = Join-Path ($env:SystemDrive + '\') 'LibertixTools\uefi-transaction.json'
  if (-not (Test-Path -LiteralPath $transactionPath -PathType Leaf)) {
    throw "The product transaction observation file is missing"
  }
  $transaction = [IO.File]::ReadAllText($transactionPath) | ConvertFrom-Json
  $root = [IO.Path]::GetFullPath([string]$transaction.RecoveryRoot)
  foreach ($entry in @(@('plan', 'installation-plan.json'), @('state', 'installation-state.json'))) {
    $path = Join-Path $root $entry[1]
    $bytes = [IO.File]::ReadAllBytes($path)
    if ($bytes.Length -le 0 -or $bytes.Length -gt 1048576) { throw "Invalid product document size" }
    Send-Serial ("GASLUX_PRODUCT_DOCUMENT_V1=" + $entry[0] + ":" +
      [Convert]::ToBase64String($bytes))
  }
}

function Invoke-ProductRun {
  if (-not (Test-Path -LiteralPath $ProductExe -PathType Leaf)) { throw "Product executable is missing" }
  if (-not (Test-Path -LiteralPath $ProductLauncherScript -PathType Leaf)) { throw "Product launcher is missing" }
  if (-not (Test-Path -LiteralPath $ProductLauncherConfig -PathType Leaf)) { throw "Product launcher config is missing" }
  if ($ProductSha256 -cnotmatch '^[0-9a-f]{64}$') { throw "Invalid expected product SHA-256" }
  $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $ProductExe).Hash.ToLowerInvariant()
  if ($actual -cne $ProductSha256) { throw "Product executable SHA-256 mismatch" }
  Send-Serial "GASLUX_PRODUCT_EXE_SHA256=$actual"
  $started = [DateTime]::UtcNow.AddSeconds(-1)
  $launcherOut = Join-Path $env:TEMP 'gaslux-product-launcher.out'
  $launcherErr = Join-Path $env:TEMP 'gaslux-product-launcher.err'
  $launcher = Start-Process -FilePath "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" `
    -ArgumentList @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass',
      '-File', $ProductLauncherScript, '-ConfigPath', $ProductLauncherConfig) `
    -RedirectStandardOutput $launcherOut -RedirectStandardError $launcherErr -PassThru -WindowStyle Hidden
  $deadline = [DateTime]::UtcNow.AddSeconds(900)
  $lastSequence = 0
  $transactionId = ""
  $automationRoot = Join-Path $env:ProgramData 'Libertix\Automation'
  while ([DateTime]::UtcNow -lt $deadline) {
    $status = $null
    $statusPath = ""
    if (Test-Path -LiteralPath $automationRoot -PathType Container) {
      foreach ($candidate in @(Get-ChildItem -LiteralPath $automationRoot -Filter 'unattended-*.status.json' `
          -File -ErrorAction SilentlyContinue |
          Where-Object { $_.LastWriteTimeUtc -ge $started } |
          Sort-Object LastWriteTimeUtc -Descending)) {
        try {
          $raw = [IO.File]::ReadAllText($candidate.FullName)
          $parsed = $raw | ConvertFrom-Json -ErrorAction Stop
        } catch { continue }
        if ([int]$parsed.sequence -gt $lastSequence) {
          $status = $parsed
          $statusPath = $candidate.FullName
          break
        }
      }
    }
    if ($null -eq $status) {
      if ($launcher.HasExited -and $launcher.ExitCode -ne 0) {
        throw ("Product launcher exited early with code " + $launcher.ExitCode)
      }
      Start-Sleep -Milliseconds 100
      continue
    }
    $sequence = [int]$status.sequence
    if ($sequence -ne $lastSequence + 1) { throw "Product status sequence is not contiguous" }
    if ([string]$status.schemaVersion -ne '1') { throw "Unsupported product status schema" }
    $currentTransaction = [string]$status.transactionId
    if ($currentTransaction -cnotmatch '^[0-9a-f]{32}$') { throw "Invalid product transaction id" }
    if ($transactionId -and $currentTransaction -cne $transactionId) {
      throw "Product transaction id changed during unattended run"
    }
    $transactionId = $currentTransaction
    $stage = [string]$status.stage
    if ($stage -ceq 'failed') { throw ("Product reported failure: " + [string]$status.errorCode) }
    $encoded = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($raw.Trim()))
    Send-Serial ("GASLUX_PRODUCT_STATUS_V1=" + $encoded)
    $ackText = Wait-ProductHostAck
    $ack = $ackText | ConvertFrom-Json -ErrorAction Stop
    if ([string]$ack.schemaVersion -ne '1' -or [int]$ack.sequence -ne $sequence -or
        [string]$ack.transactionId -cne $transactionId) {
      throw "Invalid structured host acknowledgement"
    }
    if ($stage -ceq 'checkpoint-required') {
      if ([string]$ack.checkpointId -cnotmatch '^[0-9a-f]{64}$') {
        throw "checkpoint-required acknowledgement lacks a verified checkpoint id"
      }
    }
    $ackPath = $statusPath -replace '\.status\.json$', '.ack'
    $temporary = "$ackPath.tmp-$PID"
    [IO.File]::WriteAllText($temporary, (($ack | ConvertTo-Json -Depth 4 -Compress) + "`n"),
      [Text.UTF8Encoding]::new($false))
    Move-Item -LiteralPath $temporary -Destination $ackPath -Force
    $lastSequence = $sequence
    if ($stage -ceq 'reboot-ready') {
      Send-ProductDocuments
      Send-Serial "GASLUX_PRODUCT_COMPLETE=$transactionId"
      return
    }
  }
  throw "Product unattended run timed out"
}

$stage = "start"
trap {
  Write-CollectorFailure $stage $_
  Send-Serial "GASLUX_COLLECTOR_ERROR=$Phase/$stage"
  exit 1
}
Send-Serial "GASLUX_COLLECTOR_START=$Phase"
if ($RunId) {
  Send-Serial "GASLUX_RUN_ID=$RunId"
}
if ($RequireHostPhaseRequest) {
  if ($RunId -cnotmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$') {
    throw "Host phase coordination requires a safe, nonempty run ID"
  }
  if ($Phase -eq "baseline" -and -not $ScheduleReturn) {
    throw "Host phase coordination requires a scheduled return collector"
  }
  $stage = "host_phase_request"
  if (-not (Wait-HostPhaseRequest $Phase)) {
    Send-Serial "GASLUX_COLLECTOR_DEFERRED=$Phase"
    exit 0
  }
}
$stage = "windows_identity"
Write-WindowsIdentityObservation
if ($SchedulePostUninstall -and ($Phase -ne "return" -or $ScheduleReturn)) {
  throw "Invalid post-uninstall scheduling phase"
}
if ($ScheduleReturn) {
  $stage = "schedule"
  if ($Phase -ne "baseline") { throw "Invalid scheduling phase" }
  Register-NextCollector "return"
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
Write-DiskGeometry
$stage = "storage"
Write-StorageSnapshot
foreach ($field in $checks.Keys) {
  Send-Serial "GASLUX_INTEGRITY_$field=$($hashes[$field])"
}

if ($SchedulePostUninstall) {
  $stage = "schedule"
  Register-NextCollector "post_uninstall" -Replace
}
if ($Phase -eq "baseline") {
  Send-Serial "GASLUX_WIN_READY"
  if ($RunProduct) {
    $stage = "product"
    Invoke-ProductRun
  }
} elseif ($Phase -eq "post_uninstall") {
  Send-Serial "GASLUX_WINDOWS_UNINSTALL_OK"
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
RUN_ID="${GASLUX_RUN_ID:-}"
SHUTDOWN_AFTER="${GASLUX_SHUTDOWN_AFTER:-0}"
REQUIRE_PKG_UPDATE="${GASLUX_REQUIRE_PKG_UPDATE:-0}"

if [ "${3:-}" = "--shutdown" ]; then
  SHUTDOWN_AFTER=1
fi

emit() {
  printf '%s\n' "$1" >> "$SERIAL_DEV"
}

if [ -n "$RUN_ID" ]; then
  emit "GASLUX_RUN_ID=${RUN_ID}"
fi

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
ROOT_UUID="${GASLUX_ROOT_UUID_OVERRIDE:-$(findmnt -n -o UUID / 2>/dev/null || true)}"
if [ -z "$ROOT_UUID" ] && [ -n "$ROOT_DEV" ] && command -v blkid >/dev/null 2>&1; then
  ROOT_UUID="$(blkid -s UUID -o value "$ROOT_DEV" 2>/dev/null || true)"
fi
KERNEL_RELEASE="${GASLUX_KERNEL_RELEASE_OVERRIDE:-$(uname -r 2>/dev/null || true)}"
KERNEL_PATH=""
if [ -n "$KERNEL_RELEASE" ]; then
  KERNEL_PATH="${BOOT_DIR}/vmlinuz-${KERNEL_RELEASE}"
fi
KERNEL_SHA=""
if [ -n "$KERNEL_PATH" ] && [ -r "$KERNEL_PATH" ]; then
  KERNEL_SHA="$(sha256sum "$KERNEL_PATH" | awk '{print $1}')"
  emit "GASLUX_KERNEL_SHA256=${KERNEL_SHA}"
fi
if [ -n "$KERNEL_RELEASE" ]; then
  emit "GASLUX_KERNEL_RELEASE=${KERNEL_RELEASE}"
fi
if [ -n "$ROOT_DEV" ]; then
  emit "GASLUX_ROOT_DEV=${ROOT_DEV}"
fi
if [ -n "$ROOT_FSTYPE" ]; then
  emit "GASLUX_ROOT_FSTYPE=${ROOT_FSTYPE}"
fi
if [ -n "$ROOT_UUID" ]; then
  emit "GASLUX_ROOT_UUID=${ROOT_UUID}"
fi

CUR_BOOT_ID=""
if [ -r "$BOOT_ID_PATH" ]; then
  CUR_BOOT_ID="$(tr -d ' \t\r\n' < "$BOOT_ID_PATH")"
fi
if [ -n "$CUR_BOOT_ID" ]; then
  emit "GASLUX_BOOT_ID=${CUR_BOOT_ID}"
fi

is_live_fs() {
  case "${ROOT_FSTYPE}" in
    overlay|tmpfs|squashfs|ramfs|aufs|"") return 0 ;;
    *) return 1 ;;
  esac
}

check_bootloader_state() {
  if [ -n "${GASLUX_BOOTLOADER_OK_OVERRIDE:-}" ]; then
    [ "$GASLUX_BOOTLOADER_OK_OVERRIDE" = "1" ]
    return $?
  fi
  [ -f /boot/efi/EFI/Libertix/grub.cfg ] || [ -f /boot/efi/EFI/Libertix/shimx64.efi ] || [ -f /boot/grub/grub.cfg ]
}

check_account_state() {
  if [ -n "${GASLUX_ACCOUNT_OK_OVERRIDE:-}" ]; then
    [ "$GASLUX_ACCOUNT_OK_OVERRIDE" = "1" ]
    return $?
  fi
  awk -F: '$3 >= 1000 && $3 < 65534 && $1 != "liveuser" { found=1 } END { exit !found }' /etc/passwd 2>/dev/null
}

request_clean_shutdown() {
  phase_name="$1"
  if [ "$SHUTDOWN_AFTER" != "1" ]; then
    return 0
  fi
  emit "GASLUX_SHUTDOWN_REQUEST=${phase_name}"
  if command -v systemctl >/dev/null 2>&1; then
    systemctl poweroff
  else
    poweroff
  fi
}

case "$PHASE" in
  install_handoff)
    if is_live_fs || [ -z "$ROOT_DEV" ] || [ ! -r "$FSTAB_PATH" ] || [ -z "$KERNEL_SHA" ]; then
      emit "GASLUX_UNVERIFIED_PHASE=install_handoff"
      exit 3
    fi
    emit "GASLUX_INSTALL_STATE_VERIFIED=1"
    emit "GASLUX_INSTALL_OK"
    request_clean_shutdown "install_handoff"
    ;;
  first_boot)
    if is_live_fs || [ -z "$ROOT_DEV" ] || [ -z "$KERNEL_SHA" ]; then
      emit "GASLUX_UNVERIFIED_PHASE=first_boot"
      exit 3
    fi
    if check_bootloader_state; then
      emit "GASLUX_BOOTLOADER_OK=1"
    else
      emit "GASLUX_BOOTLOADER_OK=0"
    fi
    if check_account_state; then
      emit "GASLUX_ACCOUNT_OK=1"
    else
      emit "GASLUX_ACCOUNT_OK=0"
    fi
    emit "GASLUX_LINUX_BOOT_OK"
    request_clean_shutdown "first_boot"
    ;;
  update_reboot)
    PREV_BOOT_ID="${GASLUX_PREV_BOOT_ID:-}"
    PKG_BEFORE="${GASLUX_PKG_BEFORE:-}"
    PKG_AFTER="${GASLUX_PKG_AFTER:-}"
    PKG_NAME="${GASLUX_PKG_NAME:-}"
    PKG_INSTALLED="${GASLUX_PKG_INSTALLED_OVERRIDE:-}"
    if is_live_fs || [ -z "$KERNEL_SHA" ] || [ -z "$PREV_BOOT_ID" ] || [ -z "$CUR_BOOT_ID" ] || [ "$CUR_BOOT_ID" = "$PREV_BOOT_ID" ]; then
      emit "GASLUX_UNVERIFIED_PHASE=update_reboot"
      exit 3
    fi
    if [ -z "$PKG_INSTALLED" ] && [ -n "$PKG_NAME" ]; then
      if command -v dpkg-query >/dev/null 2>&1; then
        PKG_INSTALLED="$(dpkg-query -W -f='${Version}' "$PKG_NAME" 2>/dev/null || true)"
      elif command -v rpm >/dev/null 2>&1; then
        PKG_INSTALLED="$(rpm -q --qf '%{VERSION}-%{RELEASE}' "$PKG_NAME" 2>/dev/null || true)"
      elif command -v pacman >/dev/null 2>&1; then
        PKG_INSTALLED="$(pacman -Q "$PKG_NAME" 2>/dev/null | awk '{print $2}' || true)"
      fi
    fi
    if [ "$REQUIRE_PKG_UPDATE" = "1" ] || [ -n "$PKG_BEFORE" ] || [ -n "$PKG_AFTER" ]; then
      if [ -z "$PKG_BEFORE" ] || [ -z "$PKG_AFTER" ] || [ "$PKG_BEFORE" = "$PKG_AFTER" ]; then
        emit "GASLUX_ERROR=update_no_version_change"
        emit "GASLUX_UNVERIFIED_PHASE=update_reboot"
        exit 3
      fi
      if [ -z "$PKG_INSTALLED" ]; then
        emit "GASLUX_ERROR=update_pkg_query_failed"
        emit "GASLUX_UNVERIFIED_PHASE=update_reboot"
        exit 3
      fi
      if [ "$PKG_INSTALLED" != "$PKG_AFTER" ] || [ "$PKG_INSTALLED" = "$PKG_BEFORE" ]; then
        emit "GASLUX_ERROR=update_pkg_version_mismatch"
        emit "GASLUX_UNVERIFIED_PHASE=update_reboot"
        exit 3
      fi
      emit "GASLUX_PKG_BEFORE=${PKG_BEFORE}"
      emit "GASLUX_PKG_AFTER=${PKG_AFTER}"
      if [ -n "$PKG_NAME" ]; then
        emit "GASLUX_PKG_NAME=${PKG_NAME}"
      fi
      emit "GASLUX_PKG_INSTALLED=${PKG_INSTALLED}"
    fi
    emit "GASLUX_UPDATE_REBOOT_OK"
    request_clean_shutdown "update_reboot"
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


def parse_kv_markers(
    serial_text: str,
    *,
    run_id: str | None = None,
) -> tuple[dict[str, str], list[str]]:
    """Parse exact line-anchored GASLUX_*=value markers, ignoring echoed commands.

    Returns (markers, errors). Conflicting duplicate keys and mismatched
    GASLUX_RUN_ID values are reported in errors and omitted from markers.
    """
    found: dict[str, str] = {}
    errors: list[str] = []
    conflicting: set[str] = set()
    for raw_line in serial_text.splitlines():
        line = raw_line.strip("\r")
        if SHELL_ECHO_PREFIX_RE.match(line):
            continue
        match = KV_MARKER_RE.match(line)
        if not match:
            continue
        key, val = match.group(1), match.group(2).strip()
        if key in PROGRESS_MARKER_KEYS:
            continue
        if key in found and found[key] != val:
            conflicting.add(key)
            errors.append(f"duplicate_conflicting_marker:{key}")
            continue
        found[key] = val
    for key in conflicting:
        found.pop(key, None)
    if run_id is not None:
        observed = found.get("GASLUX_RUN_ID")
        if observed is None:
            errors.append("missing_run_id")
        elif observed != run_id:
            errors.append(f"run_id_mismatch:{observed}!={run_id}")
    return found, errors


def parse_windows_identity_observation(
    serial_text: str, *, run_id: str, phase: str,
) -> dict[str, Any]:
    """Parse a phase-bound guest claim; this does not authenticate the guest."""
    ready = WINDOWS_PHASE_MARKERS.get(phase)
    if not ready or not run_id:
        raise ValueError("Invalid Windows identity context")
    lines = serial_text.splitlines()
    prefix = "GASLUX_WINDOWS_IDENTITY_V1="
    positions = [i for i, line in enumerate(lines) if line.startswith(prefix)]
    start = f"GASLUX_COLLECTOR_START={phase}"
    run = f"GASLUX_RUN_ID={run_id}"
    wait = f"GASLUX_COLLECTOR_WAIT={phase}:{run_id}"
    expected_lines = {
        "GASLUX_COLLECTOR_START=": start,
        "GASLUX_RUN_ID=": run,
        "GASLUX_COLLECTOR_WAIT=": wait,
    }
    if (len(positions) != 1
            or any([line for line in lines if line.startswith(prefix)] != [expected]
                   for prefix, expected in expected_lines.items())
            or any(lines.count(line) != (1 if line == ready else 0)
                   for line in WINDOWS_PHASE_MARKERS.values())
            or not (lines.index(start) < lines.index(run) < lines.index(wait)
                    < positions[0] < lines.index(ready))):
        raise ValueError("Ambiguous or out-of-phase Windows identity observation")
    encoded = lines[positions[0]][len(prefix):]
    if not encoded or len(encoded) > 4096:
        raise ValueError("Invalid Windows identity size")

    def unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("Duplicate Windows identity field")
            result[key] = value
        return result

    try:
        value = json.loads(base64.b64decode(encoded, validate=True).decode("utf-8"),
                           object_pairs_hook=unique_pairs)
    except (ValueError, UnicodeError, binascii.Error) as exc:
        raise ValueError("Malformed Windows identity observation") from exc
    if (not isinstance(value, dict)
            or set(value) != {"phase", "runId", "build", "edition", "productType"}
            or value["phase"] != phase or value["runId"] != run_id
            or type(value["productType"]) is not int or value["productType"] != 1
            or not isinstance(value["build"], str)
            or not re.fullmatch(r"[1-9][0-9]{4,5}", value["build"])
            or not isinstance(value["edition"], str)
            or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", value["edition"])):
        raise ValueError("Invalid Windows client identity observation")
    return value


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


def parse_windows_storage_snapshot(
    text: str, *, phase: str, run_id: str
) -> tuple[dict[str, Any] | None, list[str]]:
    """Parse untrusted observations, never installation authorization."""
    prefix = "GASLUX_STORAGE_SNAPSHOT_V1="
    lines = [line.rstrip("\r") for line in text.splitlines() if line.startswith(prefix)]
    if (len(lines) != 1 or len(lines[0]) > len(prefix) + 87384
            or phase not in WINDOWS_PHASE_MARKERS or not run_id):
        return None, ["storage_snapshot_missing_ambiguous_or_unbound"]

    def unique_object(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate key")
            result[key] = value
        return result

    def integer(value, *, minimum=0):
        return type(value) is int and minimum <= value <= (2**63 - 1)

    def guid(value):
        if (not isinstance(value, str) or not re.fullmatch(
                r"(?:[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
                r"|\{[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\})",
                value)):
            return None
        try:
            parsed = uuid.UUID(value.strip("{}"))
            return parsed if parsed.int else None
        except ValueError:
            return None

    def text_value(value):
        return (isinstance(value, str) and 0 < len(value) <= 2048
                and not any(ord(c) < 32 for c in value))

    try:
        raw = base64.b64decode(lines[0][len(prefix):], validate=True)
        if len(raw) > 65536:
            raise ValueError("snapshot too large")
        snapshot = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object)
        if not isinstance(snapshot, dict) or set(snapshot) != {
            "schemaVersion", "phase", "runId", "windowsDiskNumber",
            "windowsPartitionGuid", "transactionObservation", "disks",
        }:
            raise ValueError("snapshot fields")
        if (type(snapshot["schemaVersion"]) is not int or snapshot["schemaVersion"] != 1
                or snapshot["phase"] != phase or snapshot["runId"] != run_id
                or not integer(snapshot["windowsDiskNumber"])
                or guid(snapshot["windowsPartitionGuid"]) is None):
            raise ValueError("snapshot binding")
        observed = snapshot["transactionObservation"]
        if phase != "baseline" and observed is None:
            raise ValueError("transaction observation missing")
        if observed is not None:
            if (not isinstance(observed, dict) or set(observed) != {
                "recoveryRunId", "transactionSha256", "planSha256",
                "ledgerSha256", "baselineSha256",
            } or not isinstance(observed["recoveryRunId"], str)
                    or not re.fullmatch(r"[0-9a-f]{32}", observed["recoveryRunId"])
                    or any(not isinstance(observed[k], str) or not SHA256_RE.fullmatch(observed[k])
                           for k in ("transactionSha256", "planSha256", "ledgerSha256", "baselineSha256"))):
                raise ValueError("transaction observation")
        disks = snapshot["disks"]
        if not isinstance(disks, list) or not 1 <= len(disks) <= 128:
            raise ValueError("disk inventory")
        numbers, identities, disk_guids, partition_guids = set(), set(), set(), set()
        windows_matches = 0
        for disk in disks:
            if not isinstance(disk, dict) or set(disk) != {
                "number", "uniqueId", "guid", "signature", "sizeBytes", "partitionStyle",
                "logicalSectorSizeBytes", "physicalSectorSizeBytes", "partitions",
            }:
                raise ValueError("disk fields")
            number, identity, style = disk["number"], disk["uniqueId"], disk["partitionStyle"]
            disk_guid = guid(disk["guid"])
            if (not integer(number) or not text_value(identity) or identity != identity.strip()
                    or identity.casefold() in identities
                    or number in numbers or style not in ("GPT", "MBR")
                    or (number == snapshot["windowsDiskNumber"] and style != "GPT")
                    or not integer(disk["signature"]) or disk["signature"] > 0xffffffff
                    or not integer(disk["sizeBytes"], minimum=1)
                    or disk["logicalSectorSizeBytes"] not in (512, 4096)
                    or type(disk["logicalSectorSizeBytes"]) is not int
                    or not integer(disk["physicalSectorSizeBytes"], minimum=1)
                    or disk["physicalSectorSizeBytes"] % disk["logicalSectorSizeBytes"] != 0
                    or disk["sizeBytes"] % disk["logicalSectorSizeBytes"] != 0
                    or (style == "GPT" and (disk_guid is None or disk_guid in disk_guids))
                    or not isinstance(disk["guid"], str)):
                raise ValueError("disk identity")
            numbers.add(number)
            identities.add(identity.casefold())
            if disk_guid is not None:
                disk_guids.add(disk_guid)
            parts = disk["partitions"]
            if not isinstance(parts, list) or len(parts) > 128:
                raise ValueError("partition inventory")
            part_numbers, offsets, extents = set(), set(), []
            for part in parts:
                if not isinstance(part, dict) or set(part) != {
                    "number", "offsetBytes", "sizeBytes", "guid", "gptType", "mbrType",
                    "isActive", "isHidden", "isReadOnly", "noDefaultDriveLetter",
                }:
                    raise ValueError("partition fields")
                part_guid = guid(part["guid"])
                if (not integer(part["number"], minimum=1) or part["number"] in part_numbers
                        or not integer(part["offsetBytes"], minimum=1)
                        or part["offsetBytes"] in offsets
                        or not integer(part["sizeBytes"], minimum=1)
                        or part["offsetBytes"] + part["sizeBytes"] > disk["sizeBytes"]
                        or part["offsetBytes"] % disk["logicalSectorSizeBytes"] != 0
                        or part["sizeBytes"] % disk["logicalSectorSizeBytes"] != 0
                        or not integer(part["mbrType"]) or part["mbrType"] > 255
                        or not isinstance(part["guid"], str) or not isinstance(part["gptType"], str)
                        or any(type(part[k]) is not bool for k in (
                            "isActive", "isHidden", "isReadOnly", "noDefaultDriveLetter"))
                        or (style == "GPT" and (part_guid is None or guid(part["gptType"]) is None))
                        or (part_guid is not None and part_guid in partition_guids)):
                    raise ValueError("partition identity")
                part_numbers.add(part["number"])
                offsets.add(part["offsetBytes"])
                extents.append((part["offsetBytes"], part["offsetBytes"] + part["sizeBytes"]))
                if part_guid is not None:
                    partition_guids.add(part_guid)
                if (number == snapshot["windowsDiskNumber"] and
                        part_guid == guid(snapshot["windowsPartitionGuid"])):
                    windows_matches += 1
            extents.sort()
            if style == "GPT" and any(a[1] > b[0] for a, b in zip(extents, extents[1:])):
                raise ValueError("overlapping GPT partitions")
        if windows_matches != 1:
            raise ValueError("Windows selector")
        return snapshot, []
    except (ValueError, TypeError, UnicodeError, binascii.Error, RecursionError):
        return None, ["invalid_storage_snapshot"]


TRANSACTION_OBSERVATION_FIELDS: tuple[str, ...] = (
    "recoveryRunId", "transactionSha256", "planSha256", "ledgerSha256", "baselineSha256",
)
TRANSACTION_BINDING_SCHEMA = "gaslux-vm-transaction-binding-v1"


@dataclass(frozen=True)
class TransactionBinding:
    """Product transaction identity observed in two independent guest phases.

    This is a fail-closed guest claim bound to one run. It is not product
    authorization and it does not authenticate the guest.
    """

    run_id: str
    baseline_phase: str
    compared_phase: str
    recovery_run_id: str
    transaction_sha256: str
    plan_sha256: str
    ledger_sha256: str
    baseline_sha256: str

    @property
    def digest(self) -> str:
        canonical = "\n".join((
            self.run_id, self.baseline_phase, self.compared_phase, self.recovery_run_id,
            self.transaction_sha256, self.plan_sha256, self.ledger_sha256, self.baseline_sha256,
        ))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def receipt(self) -> dict[str, Any]:
        return {
            "schema": TRANSACTION_BINDING_SCHEMA,
            "run_id": self.run_id,
            "baseline_phase": self.baseline_phase,
            "compared_phase": self.compared_phase,
            "recovery_run_id": self.recovery_run_id,
            "transaction_sha256": self.transaction_sha256,
            "plan_sha256": self.plan_sha256,
            "ledger_sha256": self.ledger_sha256,
            "baseline_sha256": self.baseline_sha256,
            "binding_sha256": self.digest,
            "guest_authenticated": False,
        }


def require_transaction_binding(
    baseline_text: str, other_text: str, *, run_id: str, phase: str = "return"
) -> TransactionBinding:
    """Bind two guest snapshots to one product transaction, or raise."""
    if not run_id or phase not in WINDOWS_PHASE_MARKERS or phase == "baseline":
        raise ValueError("transaction binding requires a run id and a comparison phase")
    baseline, baseline_errors = parse_windows_storage_snapshot(
        baseline_text, phase="baseline", run_id=run_id
    )
    other, other_errors = parse_windows_storage_snapshot(other_text, phase=phase, run_id=run_id)
    if baseline is None or baseline_errors or other is None or other_errors:
        raise ValueError("transaction binding requires two valid storage snapshots")
    observed = baseline["transactionObservation"]
    other_observed = other["transactionObservation"]
    if observed is None or other_observed is None:
        raise ValueError("transaction observation missing")
    if observed != other_observed:
        raise ValueError("transaction observation changed between phases")
    if (baseline["windowsDiskNumber"] != other["windowsDiskNumber"]
            or baseline["windowsPartitionGuid"] != other["windowsPartitionGuid"]):
        raise ValueError("Windows selector changed between phases")
    return TransactionBinding(
        run_id=run_id,
        baseline_phase="baseline",
        compared_phase=phase,
        recovery_run_id=observed["recoveryRunId"],
        transaction_sha256=observed["transactionSha256"],
        plan_sha256=observed["planSha256"],
        ledger_sha256=observed["ledgerSha256"],
        baseline_sha256=observed["baselineSha256"],
    )


def _windows_disk(snapshot: dict[str, Any]) -> dict[str, Any]:
    return next(
        disk for disk in snapshot["disks"]
        if disk["number"] == snapshot["windowsDiskNumber"]
    )


def _partition_identity(part: dict[str, Any]) -> tuple[Any, ...]:
    return (
        part["number"], part["offsetBytes"], part["sizeBytes"],
        part["guid"].strip("{}").lower(), part["gptType"].strip("{}").lower(),
    )


def _protected_partitions(snapshot: dict[str, Any]) -> list[dict[str, Any]]:
    selector = snapshot["windowsPartitionGuid"].strip("{}").lower()
    return [
        part for part in _windows_disk(snapshot)["partitions"]
        if part["gptType"].strip("{}").lower() in GPT_PROTECTED_TYPES
        or part["guid"].strip("{}").lower() == selector
    ]


def _validate_planned_windows_geometry(
    plan: dict[str, Any] | None, baseline_snapshot: dict[str, Any], observed: dict[str, Any]
) -> tuple[bool, set[int], list[str]]:
    """Allow only the Windows shrink and extents authorized by the product plan."""
    if not isinstance(plan, dict) or not isinstance(plan.get("disk"), dict):
        return False, set(), ["trusted_planned_geometry_unavailable"]
    errors: list[str] = []
    disk = plan["disk"]
    baseline_disk = _windows_disk(baseline_snapshot)
    if str(disk.get("uniqueId", "")) != baseline_disk["uniqueId"]:
        errors.append("plan_disk_identity_mismatch")
    if str(disk.get("partitionTableId", "")).strip("{}").lower() != str(
        baseline_disk["guid"]
    ).strip("{}").lower():
        errors.append("plan_partition_table_mismatch")
    selector = str(baseline_snapshot["windowsPartitionGuid"]).strip("{}").lower()
    baseline_windows = next(
        (part for part in baseline_disk["partitions"]
         if part["guid"].strip("{}").lower() == selector), None)
    if baseline_windows is None:
        return False, set(), errors + ["plan_baseline_windows_missing"]
    windows = disk.get("windows") if isinstance(disk.get("windows"), dict) else {}
    for key, observed_key in (("number", "number"), ("offsetBytes", "offsetBytes"),
                              ("sizeBytes", "sizeBytes")):
        if windows.get(key) != baseline_windows[observed_key]:
            errors.append(f"plan_windows_{key}_mismatch")
    installer = disk.get("installer") if isinstance(disk.get("installer"), dict) else {}
    final_size = installer.get("finalSizeBytes")
    staging_size = installer.get("stagingSizeBytes")
    final_offset = installer.get("finalOffsetBytes")
    staging_offset = installer.get("offsetBytes")
    win_offset = baseline_windows["offsetBytes"]
    win_end = win_offset + baseline_windows["sizeBytes"]
    if (not isinstance(final_size, int) or final_size <= 0
            or not isinstance(staging_size, int) or staging_size <= 0
            or not isinstance(final_offset, int) or final_offset <= win_offset
            or final_offset + final_size > win_end):
        errors.append("plan_installer_extent_invalid")
    if not isinstance(staging_offset, int) or staging_offset < final_offset or staging_offset >= win_end:
        errors.append("plan_staging_offset_invalid")
    allowed_windows_sizes: set[int] = set()
    if isinstance(staging_offset, int):
        allowed_windows_sizes.add(staging_offset - win_offset)
    if isinstance(final_offset, int):
        allowed_windows_sizes.add(final_offset - win_offset)
    observed_disk = _windows_disk(observed)
    observed_windows = next(
        (part for part in observed_disk["partitions"]
         if part["guid"].strip("{}").lower() == selector), None)
    if observed_windows is None:
        errors.append("observed_windows_missing")
    else:
        if observed_windows["sizeBytes"] not in allowed_windows_sizes:
            errors.append("windows_resize_not_authorized_by_plan")
    return not errors, allowed_windows_sizes, errors


def verify_windows_geometry(
    baseline_text: str,
    other_text: str,
    *,
    run_id: str = "",
    phase: str = "return",
    binding: TransactionBinding | None = None,
    plan: dict[str, Any] | None = None,
) -> tuple[bool, list[str]]:
    """Compare Windows geometry against baseline and the product plan.

    The protected Windows partitions keep their identity. Only the Windows
    selector partition may shrink to a size explicitly authorized by the
    installation plan, and added Linux partitions must stay inside the original
    Windows extent. Post-uninstall must restore the complete baseline list.
    """
    b_kv, b_err = parse_kv_markers(baseline_text)
    o_kv, o_err = parse_kv_markers(other_text)
    errors = list(b_err) + list(o_err)
    b_disk = b_kv.get("GASLUX_DISK_ID")
    o_disk = o_kv.get("GASLUX_DISK_ID")
    b_geom = b_kv.get("GASLUX_PART_GEOMETRY")
    o_geom = o_kv.get("GASLUX_PART_GEOMETRY")
    if not b_disk or not o_disk:
        errors.append("missing_disk_id")
    elif b_disk != o_disk:
        errors.append(f"disk_id_mismatch:{b_disk}!={o_disk}")
    if not b_geom or not o_geom:
        errors.append("missing_part_geometry")
    baseline_snapshot, baseline_errors = parse_windows_storage_snapshot(
        baseline_text, phase="baseline", run_id=run_id
    )
    other_snapshot, other_errors = parse_windows_storage_snapshot(
        other_text, phase=phase, run_id=run_id
    )
    errors.extend(baseline_errors + other_errors)
    if (b_geom and o_geom and b_geom != o_geom
            and (baseline_snapshot is None or other_snapshot is None)):
        errors.append("part_geometry_mismatch")
    if baseline_snapshot is not None and other_snapshot is not None:
        b_disk_snap = _windows_disk(baseline_snapshot)
        o_disk_snap = _windows_disk(other_snapshot)
        for key in ("uniqueId", "guid", "sizeBytes", "partitionStyle"):
            if b_disk_snap[key] != o_disk_snap[key]:
                errors.append(f"disk_identity_changed:{key}")
        other_by_guid = {
            part["guid"].strip("{}").lower(): part
            for part in o_disk_snap["partitions"]
        }
        selector_guid = str(baseline_snapshot["windowsPartitionGuid"]).strip("{}").lower()
        baseline_protected = _protected_partitions(baseline_snapshot)
        baseline_guids = {
            part["guid"].strip("{}").lower() for part in b_disk_snap["partitions"]
        }
        geometry_changed = False
        for protected in baseline_protected:
            guid = protected["guid"].strip("{}").lower()
            observed = other_by_guid.get(guid)
            if observed is not None and _partition_identity(observed) != _partition_identity(protected):
                geometry_changed = True
                if (phase != "return" or guid != selector_guid
                        or observed["number"] != protected["number"]
                        or observed["offsetBytes"] != protected["offsetBytes"]
                        or observed["gptType"].strip("{}").lower()
                        != protected["gptType"].strip("{}").lower()
                        or observed["sizeBytes"] >= protected["sizeBytes"]):
                    errors.append(f"protected_partition_mismatch:{guid}")
                    errors.append("part_geometry_mismatch")
            elif observed is None:
                errors.append(f"protected_partition_mismatch:{guid}")
                errors.append("part_geometry_mismatch")
        added_partitions = [
            part for part in o_disk_snap["partitions"]
            if part["guid"].strip("{}").lower() not in baseline_guids
        ]
        if added_partitions:
            geometry_changed = True
            if phase != "return":
                errors.append("partitions_not_restored")
                errors.append("part_geometry_mismatch")
        if geometry_changed:
            planned_ok, _, planned_errors = _validate_planned_windows_geometry(
                plan, baseline_snapshot, other_snapshot
            )
            if not planned_ok:
                errors.extend(planned_errors)
                errors.append("unescaped_geometry_change")
            baseline_windows = next(
                (part for part in b_disk_snap["partitions"]
                 if part["guid"].strip("{}").lower() == selector_guid), None)
            if baseline_windows is not None:
                win_offset = baseline_windows["offsetBytes"]
                win_end = win_offset + baseline_windows["sizeBytes"]
                for part in added_partitions:
                    if (part["offsetBytes"] < win_offset
                            or part["offsetBytes"] + part["sizeBytes"] > win_end):
                        errors.append("added_partition_outside_planned_extent")
                observed_windows = other_by_guid.get(selector_guid)
                if observed_windows is not None and (
                        observed_windows["offsetBytes"] < win_offset
                        or observed_windows["offsetBytes"]
                        + observed_windows["sizeBytes"] > win_end):
                    errors.append("windows_extent_outside_baseline")
                if observed_windows is not None:
                    for part in added_partitions:
                        if (part["offsetBytes"] < observed_windows["offsetBytes"]
                                + observed_windows["sizeBytes"]
                                and part["offsetBytes"] + part["sizeBytes"]
                                > observed_windows["offsetBytes"]):
                            errors.append("added_partition_overlaps_windows")
            if errors:
                errors.append("part_geometry_mismatch")
        if phase == "post_uninstall":
            baseline_layout = sorted(
                _partition_identity(part) for part in b_disk_snap["partitions"]
            )
            other_layout = sorted(
                _partition_identity(part) for part in o_disk_snap["partitions"]
            )
            if baseline_layout != other_layout:
                errors.append("partitions_not_restored")
                errors.append("part_geometry_mismatch")
    if binding is None:
        errors.append("trusted_transaction_binding_unavailable")
    elif (not isinstance(binding, TransactionBinding) or binding.run_id != run_id
            or binding.baseline_phase != "baseline" or binding.compared_phase != phase):
        errors.append("trusted_transaction_binding_mismatch")
    else:
        try:
            expected = require_transaction_binding(
                baseline_text, other_text, run_id=run_id, phase=phase
            )
        except ValueError:
            errors.append("trusted_transaction_binding_mismatch")
        else:
            if expected != binding:
                errors.append("trusted_transaction_binding_mismatch")
    return not errors, errors


def verify_linux_boot_evidence(
    serial_text: str,
    *,
    expected_distro: str,
    expected_root_uuid: str | None = None,
    run_id: str | None = None,
    require_bootloader: bool = True,
    require_account: bool = True,
) -> tuple[bool, dict[str, str], list[str]]:
    """Fail-closed verifier for native installed Linux boot serial evidence (AC3)."""
    kv, errors = parse_kv_markers(serial_text, run_id=run_id)
    lines = {line.strip("\r") for line in serial_text.splitlines()}
    if "GASLUX_LINUX_BOOT_OK" not in lines:
        errors.append("missing_linux_boot_ok")
    if any(line.startswith("GASLUX_ERROR=") for line in lines):
        errors.append("linux_collector_error")
    if "GASLUX_UNVERIFIED_PHASE=first_boot" in lines:
        errors.append("unverified_first_boot")
    expected_os_id = expected_os_release_id(expected_distro)
    actual_os_id = kv.get("GASLUX_LINUX_ID", "").lower()
    if actual_os_id != expected_os_id:
        errors.append(f"distro_mismatch:{actual_os_id or 'missing'}!={expected_os_id}")
    fstype = kv.get("GASLUX_ROOT_FSTYPE", "").lower()
    if fstype in LIVE_FSTYPES:
        errors.append(f"live_or_invalid_root_fstype:{fstype or 'missing'}")
    if not kv.get("GASLUX_ROOT_DEV"):
        errors.append("missing_root_dev")
    root_uuid = kv.get("GASLUX_ROOT_UUID", "")
    if not root_uuid or not UUID_RE.fullmatch(root_uuid):
        errors.append("missing_or_invalid_root_uuid")
    elif expected_root_uuid and root_uuid.lower() != expected_root_uuid.lower():
        errors.append(f"root_uuid_mismatch:{root_uuid}!={expected_root_uuid}")
    if not SHA256_RE.fullmatch(kv.get("GASLUX_KERNEL_SHA256", "").lower()):
        errors.append("missing_or_invalid_kernel_sha256")
    if not kv.get("GASLUX_BOOT_ID"):
        errors.append("missing_boot_id")
    if require_bootloader and kv.get("GASLUX_BOOTLOADER_OK") != "1":
        errors.append("bootloader_not_verified")
    if require_account and kv.get("GASLUX_ACCOUNT_OK") != "1":
        errors.append("account_not_verified")
    return not errors, kv, errors


def verify_update_reboot_evidence(
    serial_text: str,
    *,
    expected_distro: str,
    expected_root_uuid: str,
    previous_boot_id: str,
    run_id: str | None = None,
) -> tuple[bool, dict[str, str], list[str]]:
    """Fail-closed verifier for real Linux update + native reboot evidence (AC5)."""
    kv, errors = parse_kv_markers(serial_text, run_id=run_id)
    lines = {line.strip("\r") for line in serial_text.splitlines()}
    if "GASLUX_UPDATE_REBOOT_OK" not in lines:
        errors.append("missing_update_reboot_ok")
    if any(line.startswith("GASLUX_ERROR=") for line in lines):
        errors.append("linux_collector_error")
    if "GASLUX_UNVERIFIED_PHASE=update_reboot" in lines:
        errors.append("unverified_update_reboot")
    expected_os_id = expected_os_release_id(expected_distro)
    actual_os_id = kv.get("GASLUX_LINUX_ID", "").lower()
    if actual_os_id != expected_os_id:
        errors.append(f"distro_mismatch:{actual_os_id or 'missing'}!={expected_os_id}")
    fstype = kv.get("GASLUX_ROOT_FSTYPE", "").lower()
    if fstype in LIVE_FSTYPES:
        errors.append(f"live_or_invalid_root_fstype:{fstype or 'missing'}")
    root_uuid = kv.get("GASLUX_ROOT_UUID", "")
    if not root_uuid or root_uuid.lower() != expected_root_uuid.lower():
        errors.append(f"root_uuid_mismatch:{root_uuid or 'missing'}!={expected_root_uuid}")
    new_boot_id = kv.get("GASLUX_BOOT_ID", "")
    if not new_boot_id:
        errors.append("missing_boot_id")
    elif not previous_boot_id or new_boot_id == previous_boot_id:
        errors.append("boot_id_unchanged")
    pkg_before = kv.get("GASLUX_PKG_BEFORE", "")
    pkg_after = kv.get("GASLUX_PKG_AFTER", "")
    pkg_installed = kv.get("GASLUX_PKG_INSTALLED", "")
    if not pkg_before or not pkg_after or pkg_before == pkg_after:
        errors.append("update_no_version_change")
    if not pkg_installed:
        errors.append("missing_installed_pkg_version")
    elif pkg_installed != pkg_after:
        errors.append("installed_pkg_version_mismatch")
    elif pkg_installed == pkg_before:
        errors.append("update_no_version_change")
    if not SHA256_RE.fullmatch(kv.get("GASLUX_KERNEL_SHA256", "").lower()):
        errors.append("missing_or_invalid_kernel_sha256")
    return not errors, kv, errors


def write_guest_seed_bundle(
    output_dir: Path,
    *,
    distro: str,
    firmware: str,
    candidate_head: str | None = None,
    run_id: str | None = None,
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
        "os_release_id": expected_os_release_id(distro),
        "firmware": firmware,
        "candidate_head": candidate_head,
        "run_id": run_id,
        "files": {
            ps1_path.name: hashlib.sha256(ps1_bytes).hexdigest(),
            sh_path.name: hashlib.sha256(sh_bytes).hexdigest(),
        },
        "simulated_markers": False,
    }
    manifest_path = output_dir / "seed-manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return manifest
