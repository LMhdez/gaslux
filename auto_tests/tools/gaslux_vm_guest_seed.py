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
PRODUCT_STAGE_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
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
  [switch]$SkipFirstBootSettle,
  [switch]$RunNvramProbe,
  [string]$Distribution = "",
  [int]$LinuxSizeGiB = 0,
  [string]$LinuxUsername = "",
  [string]$LinuxPassword = "",
  [string]$ComputerName = "",
  [string]$ExpectedProductSha256 = "",
  [int]$ProductDeadlineSeconds = 3600,
  [int]$ProductStageIdleSeconds = 600
)
$ErrorActionPreference = "Stop"

function Test-FirmwareVariableRoundTrip {
  # Isolate the firmware variable write path. A protected run failed the
  # product's BootNext write with Win32 error 87 (ERROR_INVALID_PARAMETER) and
  # a later run reset the guest right after the product reached
  # compatibility-running. This probe reports, one step per serial line, which
  # firmware variable operations the QEMU/OVMF guest accepts: the privilege,
  # reads of BootCurrent/BootNext/BootOrder with their stored attributes, a new
  # NV|BS|RT variable in the global namespace, an in-place rewrite of it, the
  # same write in a private vendor namespace, a volatile BS|RT variable, the
  # cleanup, and finally the product's own BootNext write with its read-back.
  # Only runtime-valid attribute sets are used: a variable without
  # EFI_VARIABLE_RUNTIME_ACCESS cannot be written after ExitBootServices, so its
  # rejection would prove nothing about OVMF. A begin marker precedes every
  # write, so the last line before a reset names the exact call. Each step is
  # best effort and never decides the phase.
  $previous = $ErrorActionPreference
  $ErrorActionPreference = 'Continue'
  $global = '{8BE4DF61-93CA-11D2-AA0D-00E098032B8C}'
  try {
    Send-Serial 'GASLUX_NVRAM_PROBE=start'
    if (-not ('GasluxFirmwareProbe' -as [type])) {
      Add-Type -ErrorAction Stop -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class GasluxFirmwareProbe {
  [StructLayout(LayoutKind.Sequential)]
  public struct Luid { public uint Low; public int High; }
  [StructLayout(LayoutKind.Sequential)]
  public struct TokenPrivileges { public uint Count; public Luid Luid; public uint Attributes; }
  [DllImport("advapi32.dll", SetLastError = true)]
  private static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
  [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
  private static extern bool LookupPrivilegeValue(string system, string name, out Luid luid);
  [DllImport("advapi32.dll", SetLastError = true)]
  private static extern bool AdjustTokenPrivileges(IntPtr token, bool disableAll,
    ref TokenPrivileges state, uint length, IntPtr previous, IntPtr returnLength);
  [DllImport("kernel32.dll")]
  private static extern IntPtr GetCurrentProcess();
  [DllImport("kernel32.dll", SetLastError = true)]
  private static extern bool CloseHandle(IntPtr handle);
  [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
  public static extern uint GetFirmwareEnvironmentVariableEx(
    string name, string guid, byte[] buffer, uint size, out uint attributes);
  [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
  private static extern bool SetFirmwareEnvironmentVariableEx(
    string name, string guid, byte[] value, uint size, uint attributes);
  // Every wrapper returns the Win32 error from inside the same managed frame,
  // so a later PowerShell command cannot overwrite the last-error value.
  public static int EnableSystemEnvironmentPrivilege() {
    IntPtr token;
    if (!OpenProcessToken(GetCurrentProcess(), 0x28, out token))
      return Marshal.GetLastWin32Error();
    try {
      Luid luid;
      if (!LookupPrivilegeValue(null, "SeSystemEnvironmentPrivilege", out luid))
        return Marshal.GetLastWin32Error();
      TokenPrivileges state = new TokenPrivileges();
      state.Count = 1; state.Luid = luid; state.Attributes = 2;
      if (!AdjustTokenPrivileges(token, false, ref state, 0, IntPtr.Zero, IntPtr.Zero))
        return Marshal.GetLastWin32Error();
      return Marshal.GetLastWin32Error();
    } finally { CloseHandle(token); }
  }
  public static int GetVariable(string name, string guid, byte[] buffer,
    out uint size, out uint attributes) {
    size = GetFirmwareEnvironmentVariableEx(name, guid, buffer,
      (uint)buffer.Length, out attributes);
    return size > 0 ? 0 : Marshal.GetLastWin32Error();
  }
  public static int SetVariable(string name, string guid, byte[] value,
    uint size, uint attributes) {
    return SetFirmwareEnvironmentVariableEx(name, guid, value, size, attributes)
      ? 0 : Marshal.GetLastWin32Error();
  }
}
'@
    }
    $report = {
      param([string]$Step, [string]$Result)
      Send-Serial ("GASLUX_NVRAM_PROBE=" + $Step + "=" + $Result)
    }
    function Format-Code([int]$code) {
      if ($code -eq 0) { return 'ok' }
      if ($code -eq 1300) { return 'not_assigned' }
      return "error=$code"
    }
    $privilegeCode = [GasluxFirmwareProbe]::EnableSystemEnvironmentPrivilege()
    & $report 'privilege' (Format-Code $privilegeCode)

    $known = @{}
    foreach ($variable in @('BootCurrent', 'BootNext', 'BootOrder')) {
      $buffer = New-Object byte[] 65536
      $size = [uint32]0
      $attributes = [uint32]0
      $code = [GasluxFirmwareProbe]::GetVariable(
        $variable, $global, $buffer, [ref]$size, [ref]$attributes)
      if ($code -eq 0) {
        $bytes = New-Object byte[] ([int]$size)
        [Array]::Copy($buffer, $bytes, [int]$size)
        $known[$variable] = $bytes
        & $report ("read_" + $variable) ("ok bytes=" + $bytes.Length + " attrs=0x" + $attributes.ToString('X'))
      } else {
        & $report ("read_" + $variable) (Format-Code $code)
      }
    }

    # A private vendor namespace separates a global-namespace rejection from a
    # store-wide write failure.
    $vendor = '{3E1F5C42-9B7A-4C5D-8E10-6A2B4D9F0C31}'
    $firstError = $null
    $probes = @(
      @{ Step = 'new_global_attr7'; Name = 'GasluxProbeNv'; Guid = $global; Value = [byte[]](0x47, 0x4C); Attributes = [uint32]7 },
      @{ Step = 'rewrite_global_attr7'; Name = 'GasluxProbeNv'; Guid = $global; Value = [byte[]](0x47, 0x4C, 0x32); Attributes = [uint32]7 },
      @{ Step = 'new_vendor_attr7'; Name = 'GasluxProbeNv'; Guid = $vendor; Value = [byte[]](0x47, 0x4C); Attributes = [uint32]7 },
      @{ Step = 'new_global_attr6'; Name = 'GasluxProbeVol'; Guid = $global; Value = [byte[]](0x47, 0x4C); Attributes = [uint32]6 }
    )
    foreach ($probe in $probes) {
      Send-Serial ("GASLUX_NVRAM_PROBE=begin_" + $probe.Step)
      $code = [GasluxFirmwareProbe]::SetVariable(
        $probe.Name, $probe.Guid, $probe.Value, [uint32]$probe.Value.Length, $probe.Attributes)
      & $report $probe.Step (Format-Code $code)
      if ($code -ne 0 -and $null -eq $firstError) {
        $firstError = "$($probe.Step) failed with Win32 error $code"
      }
    }
    foreach ($cleanup in @(
      @{ Step = 'delete_nv_global'; Name = 'GasluxProbeNv'; Guid = $global; Attributes = [uint32]7 },
      @{ Step = 'delete_nv_vendor'; Name = 'GasluxProbeNv'; Guid = $vendor; Attributes = [uint32]7 },
      @{ Step = 'delete_vol_global'; Name = 'GasluxProbeVol'; Guid = $global; Attributes = [uint32]6 })) {
      $code = [GasluxFirmwareProbe]::SetVariable($cleanup.Name, $cleanup.Guid, $null, 0, $cleanup.Attributes)
      & $report $cleanup.Step (Format-Code $code)
    }

    $bootCurrent = $known['BootCurrent']
    $bootNext = $known['BootNext']
    if ($null -ne $bootCurrent -and $bootCurrent.Length -eq 2) {
      # The product's own operation, last: a reset right after this begin marker
      # points at the BootNext write and not at any other probe step. The write
      # only selects the entry the guest is already running, so a consumed
      # BootNext cannot change the next boot.
      Send-Serial 'GASLUX_NVRAM_PROBE=begin_write_bootnext'
      $code = [GasluxFirmwareProbe]::SetVariable('BootNext', $global, $bootCurrent, 2, [uint32]7)
      & $report 'write_bootnext' (Format-Code $code)
      if ($code -eq 0) {
        $buffer = New-Object byte[] 65536
        $size = [uint32]0
        $attributes = [uint32]0
        $readCode = [GasluxFirmwareProbe]::GetVariable(
          'BootNext', $global, $buffer, [ref]$size, [ref]$attributes)
        & $report 'read_back_bootnext' ("code=$readCode bytes=$size")
        $restore = if ($null -eq $bootNext) {
          [GasluxFirmwareProbe]::SetVariable('BootNext', $global, $null, 0, [uint32]7)
        } elseif ($bootNext.Length -gt 0) {
          [GasluxFirmwareProbe]::SetVariable('BootNext', $global, $bootNext, [uint32]$bootNext.Length, [uint32]7)
        } else { 0 }
        & $report 'restore_bootnext' (Format-Code $restore)
      } elseif ($null -eq $firstError) {
        $firstError = "write_bootnext failed with Win32 error $code"
      }
    } else {
      & $report 'write_bootnext' 'skipped_no_bootcurrent'
    }

    if ($null -eq $firstError) { Send-Serial 'GASLUX_NVRAM_PROBE=ok' }
    else { Send-Serial ("GASLUX_NVRAM_PROBE=failed:" + $firstError) }
  } catch {
    try { Send-Serial ("GASLUX_NVRAM_PROBE=failed:" + $_.Exception.Message) } catch { }
  } finally {
    $ErrorActionPreference = $previous
  }
}

function Write-BootForensics {
  # A reset is only understood when the guest reports why the previous boot
  # ended. Windows writes event 1074 when a process requested the restart,
  # events 41/1001 when it bugchecked, and 41 with a zero bugcheck code or 6008
  # when the machine reset without a Windows shutdown. This runs on every boot,
  # before the host phase request, so a reset in the middle of a phase is still
  # explained on the next boot. It publishes codes and process names only.
  $previous = $ErrorActionPreference
  $ErrorActionPreference = 'Continue'
  try {
    $rows = @()
    try {
      $events = @(Get-WinEvent -FilterHashtable @{
          LogName = 'System'
          Id = 41, 1001, 1074, 6008, 6005, 6006, 6013
          StartTime = (Get-Date).ToUniversalTime().AddHours(-12)
        } -MaxEvents 12 -ErrorAction Stop)
    } catch { $events = @() }
    foreach ($event in $events) {
      $row = [ordered]@{
        id = [int]$event.Id
        time = $event.TimeCreated.ToUniversalTime().ToString('o')
        provider = [string]$event.ProviderName
      }
      $properties = @($event.Properties)
      for ($index = 0; $index -lt [Math]::Min($properties.Count, 3); $index++) {
        $value = [string]$properties[$index].Value
        if ($value.Length -le 120) { $row["p$index"] = $value }
      }
      $rows += $row
    }
    # Extra context: Task Scheduler (102/103/129/200/201) and Windows Update
    # (19/20/43/44) events around the reset help identify the initiator.
    try {
      $extraEvents = @(Get-WinEvent -FilterHashtable @{
          LogName = 'System'
          Id = 102, 103, 129, 200, 201, 19, 20, 43, 44
          StartTime = (Get-Date).ToUniversalTime().AddHours(-12)
        } -MaxEvents 20 -ErrorAction SilentlyContinue)
      foreach ($event in $extraEvents) {
        $row = [ordered]@{
          id = [int]$event.Id
          time = $event.TimeCreated.ToUniversalTime().ToString('o')
          provider = [string]$event.ProviderName
        }
        $properties = @($event.Properties)
        for ($index = 0; $index -lt [Math]::Min($properties.Count, 3); $index++) {
          $value = [string]$properties[$index].Value
          if ($value.Length -le 120) { $row["p$index"] = $value }
        }
        $rows += $row
      }
    } catch { }
    $payload = [ordered]@{
      schemaVersion = 1
      phase = $Phase
      uptimeSeconds = [int]([Environment]::TickCount64 / 1000)
      events = $rows
    } | ConvertTo-Json -Compress -Depth 4
    $bytes = [Text.Encoding]::UTF8.GetBytes($payload)
    if ($bytes.Length -le 3000) {
      Send-Serial ('GASLUX_BOOT_FORENSICS_V1=' + [Convert]::ToBase64String($bytes))
    }
  } catch {
  } finally {
    $ErrorActionPreference = $previous
  }
}

function Stop-LabGuestRestarts {
  # Keep the disposable lab guest genuine and unmodified: do not run DISM
  # revertpendingactions, delete pending.xml, kill TrustedInstaller/TiWorker,
  # disable core Windows services, or disable all scheduled tasks. Those
  # interventions did not stop winlogon.exe (MINWINPC) first-boot
  # finalization and caused regressions (WinRE sharing violation 0x80070020,
  # Task Scheduler failure 0x80131500, and the 3770s hang in run 52052876160).
  # Only record pending-reboot diagnostics and apply standard lab policies
  # that avoid surprise automatic restarts after first-boot settle completes.
  $previous = $ErrorActionPreference
  $ErrorActionPreference = 'Continue'
  try {
    try {
      $pending = @()
      foreach ($key in @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootInProgress',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
      )) {
        if (Test-Path -LiteralPath $key) { $pending += ($key -split '\\')[-1] }
      }
      $procs = @(Get-Process -Name TrustedInstaller,TiWorker -ErrorAction SilentlyContinue |
        Select-Object -ExpandProperty ProcessName)
      Send-Serial ("GASLUX_REBOOT_DIAG=pending=" + ($pending -join ',') +
        ";procs=" + ($procs -join ','))
    } catch { }
    try {
      $auPath = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'
      if (-not (Test-Path -LiteralPath $auPath)) {
        New-Item -Path $auPath -Force -ErrorAction Stop | Out-Null
      }
      Set-ItemProperty -Path $auPath -Name NoAutoRebootWithLoggedOnUsers -Value 1 -Type DWord -ErrorAction Stop
      Set-ItemProperty -Path $auPath -Name NoAutoUpdate -Value 1 -Type DWord -ErrorAction Stop
    } catch { }
    try {
      Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\CrashControl' `
        -Name AutoReboot -Value 0 -Type DWord -ErrorAction Stop
    } catch { }
  } finally {
    $ErrorActionPreference = $previous
  }
}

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

function Send-CollectorOpOnce([string]$Op) {
  if (-not $script:EmittedCollectorOps) { $script:EmittedCollectorOps = @{} }
  $key = "$Phase/$Op"
  if (-not $script:EmittedCollectorOps.ContainsKey($key)) {
    $script:EmittedCollectorOps[$key] = $true
    Send-Serial "GASLUX_COLLECTOR_OP=$key"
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
    if ($Recovery -or $RegisterRecovery) { Send-CollectorOpOnce "winre_mount" }
    Add-PartitionAccessPath -InputObject $Part -AccessPath "${letter}:\" | Out-Null
  }
  try {
    $path = "${letter}:\$RelativePath"
    if ($Recovery -or $RegisterRecovery) {
      Send-CollectorOpOnce "winre_dism"
      Assert-RecoveryImage $path
    }
    if ($RegisterRecovery) {
      reagentc /setreimage /path ([IO.Path]::GetDirectoryName($path)) | Out-Null
      if ($LASTEXITCODE -ne 0) { throw "reagentc /setreimage exited $LASTEXITCODE" }
      return
    }
    if ($Recovery) { Send-CollectorOpOnce "winre_hash" }
    Get-FileSha256Lower $path
  } finally {
    if ($temporary) {
      if ($Recovery -or $RegisterRecovery) { Send-CollectorOpOnce "winre_unmount" }
      Remove-PartitionAccessPath -InputObject $Part -AccessPath "${letter}:\" | Out-Null
    }
  }
}

function Invoke-BoundedProcess([string]$FileName, [string]$Arguments, [int]$TimeoutSeconds = 120) {
  if ($TimeoutSeconds -lt 1 -or $TimeoutSeconds -gt 300) {
    throw "Invalid bounded process timeout: $TimeoutSeconds"
  }
  $psi = New-Object System.Diagnostics.ProcessStartInfo
  $psi.FileName = $FileName
  $psi.Arguments = $Arguments
  $psi.UseShellExecute = $false
  $psi.RedirectStandardOutput = $true
  $psi.RedirectStandardError = $true
  $psi.CreateNoWindow = $true
  $proc = New-Object System.Diagnostics.Process
  $proc.StartInfo = $psi
  try {
    if (-not $proc.Start()) {
      throw "Failed to start bounded process: $FileName"
    }
    $stdoutTask = $proc.StandardOutput.ReadToEndAsync()
    $stderrTask = $proc.StandardError.ReadToEndAsync()
    if (-not $proc.WaitForExit($TimeoutSeconds * 1000)) {
      $terminated = $false
      try {
        if ($env:OS -eq 'Windows_NT' -and (Test-Path -LiteralPath "$env:SystemRoot\System32\taskkill.exe")) {
          & "$env:SystemRoot\System32\taskkill.exe" /T /F /PID $proc.Id *> $null
        } else {
          $proc.Kill()
        }
        $terminated = $proc.WaitForExit(5000)
      } catch {
        try { $proc.Kill(); $terminated = $proc.WaitForExit(5000) } catch { }
      }
      throw "GASLUX_DISM_TIMEOUT: $FileName timed out after ${TimeoutSeconds}s (terminated=$terminated)"
    }
    [void]$stdoutTask.Wait(5000)
    [void]$stderrTask.Wait(5000)
    $out = if ($stdoutTask.IsCompleted) { [string]$stdoutTask.Result } else { "" }
    $err = if ($stderrTask.IsCompleted) { [string]$stderrTask.Result } else { "" }
    return [pscustomobject]@{ ExitCode = [int]$proc.ExitCode; StdOut = $out; StdErr = $err }
  } finally {
    $proc.Dispose()
  }
}

function Assert-RecoveryImage([string]$Path, [int]$TimeoutSeconds = 120) {
  # DISM must be able to open the image and enumerate its recovery index.
  # Run the real cmdlet in a killable child process so a wedged DISM/CBS
  # provider can be tree-terminated cleanly within TimeoutSeconds.
  $cmd = Get-Command Get-WindowsImage -ErrorAction Stop
  if ($cmd.CommandType -eq 'Function') {
    $image = Get-WindowsImage -ImagePath $Path -Index 1 -ErrorAction Stop
  } else {
    $psExe = if ($env:OS -eq 'Windows_NT') {
      "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
    } else {
      "pwsh"
    }
    $escaped = $Path.Replace("'", "''")
    $script = "`$ErrorActionPreference='Stop'; `$img=Get-WindowsImage -ImagePath '$escaped' -Index 1 -ErrorAction Stop; [pscustomobject]@{ImageIndex=[int]`$img.ImageIndex;ImageName=[string]`$img.ImageName} | ConvertTo-Json -Compress"
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($script))
    $res = Invoke-BoundedProcess -FileName $psExe -Arguments "-NoProfile -NonInteractive -EncodedCommand $encoded" -TimeoutSeconds $TimeoutSeconds
    if ($res.ExitCode -ne 0) {
      $detail = if (-not [string]::IsNullOrWhiteSpace($res.StdErr)) { $res.StdErr.Trim() } else { $res.StdOut.Trim() }
      throw "DISM Get-WindowsImage failed (exit=$($res.ExitCode)): $detail"
    }
    $image = $res.StdOut | ConvertFrom-Json -ErrorAction Stop
  }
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
  # Only disks with a real partition table carry geometry the host can
  # compare. The harness seed disk is a raw FAT image without one, so it is
  # not part of the protected Windows inventory.
  $disks = @(Get-Disk -ErrorAction Stop | Where-Object {
    $_.PartitionStyle -in @('GPT', 'MBR')
  } | ForEach-Object {
    $disk = $_
    $parts = @()
    try {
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
    } catch {
      # A disk with a partition table may still hold no partitions yet.
      if ("$($_.Exception.Message)" -notmatch 'No MSFT_Partition objects found') {
        throw
      }
    }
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
  if ($NextPhase -eq "return") {
    $arguments += ' -SchedulePostUninstall'
    # Carry the pinned product SHA-256 through return WITHOUT -RunProduct so
    # return never reruns installation, and can forward both to post_uninstall.
    if ($ExpectedProductSha256) {
      $arguments += " -ExpectedProductSha256 $ExpectedProductSha256"
    }
  }
  if ($NextPhase -eq "post_uninstall" -and $ExpectedProductSha256) {
    $arguments += " -RunProduct -ExpectedProductSha256 $ExpectedProductSha256"
  }
  if ($ShutdownAfterCollection) { $arguments += ' -ShutdownAfterCollection' }
  if ($RequireHostPhaseRequest) { $arguments += ' -RequireHostPhaseRequest' }
  if ($RunId) { $arguments += " -RunId $RunId" }
  $action = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument $arguments
  Register-ScheduledTask -TaskName GasluxIntegrityReturn -Action $action -Trigger (New-ScheduledTaskTrigger -AtStartup) -User SYSTEM -RunLevel Highest -Force:$Replace | Out-Null
}

function Register-FirstBootSettle {
  # Re-arm this collector as baseline with -SkipFirstBootSettle before emitting
  # any phase-bound markers so a pre-finalized MINWINPC image finishes its
  # one-time specialize reboot cleanly and Boot 2 runs on a settled OS.
  $arguments = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File C:\Windows\GasluxIntegrity.ps1 -Phase baseline -SkipFirstBootSettle"
  if ($ScheduleReturn) { $arguments += ' -ScheduleReturn' }
  if ($ShutdownAfterCollection) { $arguments += ' -ShutdownAfterCollection' }
  if ($RequireHostPhaseRequest) { $arguments += ' -RequireHostPhaseRequest' }
  if ($RunId) { $arguments += " -RunId $RunId" }
  if ($RunNvramProbe) { $arguments += ' -RunNvramProbe' }
  if ($RunProduct) {
    $arguments += " -RunProduct -Distribution $Distribution -LinuxSizeGiB $LinuxSizeGiB"
    $arguments += " -LinuxUsername $LinuxUsername -LinuxPassword $LinuxPassword"
    $arguments += " -ComputerName $ComputerName -ExpectedProductSha256 $ExpectedProductSha256"
    $arguments += " -ProductDeadlineSeconds $ProductDeadlineSeconds"
    $arguments += " -ProductStageIdleSeconds $ProductStageIdleSeconds"
  }
  $action = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument $arguments
  Register-ScheduledTask -TaskName GasluxIntegrityReturn -Action $action -Trigger (New-ScheduledTaskTrigger -AtStartup) -User SYSTEM -RunLevel Highest -Force | Out-Null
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

function Get-SeedDriveRoot {
  foreach ($volume in Get-Volume -ErrorAction SilentlyContinue) {
    if ($volume.FileSystemLabel -eq 'GASLUXSEED' -and $volume.DriveLetter) {
      return "$($volume.DriveLetter):\"
    }
  }
  throw "GASLUX seed volume was not found"
}

function ConvertTo-GasluxDriveLetter([string]$SystemDrive) {
  # SystemDrive is normally 'C:' but trailing separators must not survive.
  if ([string]::IsNullOrWhiteSpace($SystemDrive)) { throw "Invalid system drive letter" }
  if ($SystemDrive.Trim() -cnotmatch '^(?<letter>[A-Za-z]):?\\?$') {
    throw "Invalid system drive letter"
  }
  return $Matches['letter'].ToUpperInvariant()
}

function Get-SystemDiskConsentKey {
  # The consent names the disk the product itself verified, read here in the
  # same guest through the same preflight source (Get-Disk.UniqueId). The
  # product independently rejects a consent that does not match its plan.
  $letter = ConvertTo-GasluxDriveLetter $env:SystemDrive
  $partition = Get-Partition -DriveLetter $letter -ErrorAction Stop
  $disk = Get-Disk -Number $partition.DiskNumber -ErrorAction Stop
  # ATA disks report the identity space-padded, and the plan stores the same
  # value trimmed; bind the trimmed form so both sides agree.
  $uniqueId = ([string]$disk.UniqueId).Trim()
  if ([string]::IsNullOrWhiteSpace($uniqueId)) { $uniqueId = ([string]$disk.SerialNumber).Trim() }
  if ($uniqueId -cnotmatch '^[A-Za-z0-9][A-Za-z0-9 ._:{}-]{1,254}$') {
    # Report the shape only, never the private image identity itself.
    $shape = $uniqueId -creplace '[^A-Za-z0-9._:{}-]', '_'
    if ($shape.Length -gt 32) { $shape = $shape.Substring(0, 32) }
    throw ("The verified system disk identity cannot be bound to a destructive consent" +
      " (length={0};shape={1})" -f $uniqueId.Length, $shape)
  }
  return ("{0}:{1}" -f [int]$disk.Number, $uniqueId)
}

function Write-AckFile([string]$Path, [int]$Sequence, [string]$TransactionId, [string]$ConsentDisk) {
  $ack = [ordered]@{
    schemaVersion = 1; sequence = $Sequence; transactionId = $TransactionId
  }
  if (-not [string]::IsNullOrWhiteSpace($ConsentDisk)) {
    # Only the warning stage carries an explicit destructive consent. The
    # reboot-ready ACK stays exactly the document the product accepted.
    $ack['consent'] = [ordered]@{
      transactionId = $TransactionId; disk = $ConsentDisk; operation = 'destructive-install'
    }
  }
  $temporary = "$Path.tmp"
  [IO.File]::WriteAllText(
    $temporary, ($ack | ConvertTo-Json -Compress), (New-Object Text.UTF8Encoding($false)))
  Move-Item -LiteralPath $temporary -Destination $Path -Force
}

function Format-SanitizedProductFailure {
  param(
    [AllowNull()][string]$ErrorCode,
    [AllowNull()][string]$ErrorMessage,
    [AllowNull()][string]$Secret = ""
  )
  $code = (([string]$ErrorCode) -replace '[\x00-\x1F\x7F]', '').Trim()
  if ($code -cnotmatch '^[A-Za-z0-9][A-Za-z0-9._:-]{0,79}$') {
    $code = 'unknown'
  }
  $msg = (([string]$ErrorMessage) -replace '[\x00-\x1F\x7F]', ' ').Trim()
  if (-not [string]::IsNullOrEmpty($Secret)) {
    $msg = $msg.Replace($Secret, '[REDACTED]')
  }
  $msg = [regex]::Replace($msg, '(?i)(https?://[^\s?]+)\?[^\s]*', '$1?[REDACTED]')
  $msg = [regex]::Replace($msg, '(?i)\b(bearer)\s+\S+', '$1 [REDACTED]')
  $msg = [regex]::Replace($msg, '(?i)\b(password|passwd|secret|token|apikey|api_key|key)\s*([=:])\s*("[^"]*"|''[^'']*''|\S+)', '$1$2[REDACTED]')
  $msg = [regex]::Replace($msg, '(?i)\b([A-Za-z]:\\Users\\)[^\\/\s]+', '$1[REDACTED]')
  $msg = [regex]::Replace($msg, '(/home/)[^/\s]+', '$1[REDACTED]')
  $msg = ($msg -replace '\s+', ' ').Trim()
  if ($msg.Length -gt 240) { $msg = $msg.Substring(0, 240) }
  [pscustomobject]@{ Code = $code; Message = $msg }
}

function Test-GuestDnsResolution {
  try {
    $answer = @(Resolve-DnsName -Name 'lmhdez.github.io' -Type A -DnsOnly -QuickTimeout -ErrorAction Stop)
    return "ok:$($answer[0].IPAddress)"
  } catch {
    $reason = $_.Exception.Message -replace '[\r\n\x00-\x1f]', ' '
    return "fail:$reason"
  }
}

function Initialize-GuestNetwork {
  # The guest NIC is QEMU user networking: 10.0.2.15 with gateway 10.0.2.2 and
  # the slirp resolver at 10.0.2.3. The product's compatibility check resolves
  # and fetches its signed catalog, so a stale or empty resolver inherited from
  # the Windows base image stops the product before it starts. Report the fast
  # state, repair the resolver only when resolution fails, and report again.
  # This changes no installation result and weakens no gate.
  try {
    $adapters = @(Get-NetAdapter -ErrorAction Stop | Where-Object { $_.Status -eq 'Up' })
    $ipv4 = @($adapters | ForEach-Object {
      @(Get-NetIPAddress -InterfaceIndex $_.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        ForEach-Object { $_.IPAddress })
    }) -join ','
    $dns = @($adapters | ForEach-Object {
      @((Get-DnsClientServerAddress -InterfaceIndex $_.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses)
    }) -join ','
    # Also report what the OS sees in the network device class, so a missing
    # driver (device present, no adapter) is distinguishable from no device.
    $pnp = @(Get-PnpDevice -Class Net -ErrorAction SilentlyContinue | ForEach-Object {
      ("{0}={1}" -f [string]$_.FriendlyName, [string]$_.Status) -replace '[\r\n\x00-\x1f]', ' '
    }) -join ';'
    Send-Serial "GASLUX_NET_STATE=adapters=$($adapters.Count);ipv4=$ipv4;dns=$dns;pnp=$pnp"
    $resolution = Test-GuestDnsResolution
    Send-Serial "GASLUX_NET_RESOLVE=$resolution"
    if ($resolution -like 'fail:*' -and $adapters.Count -gt 0) {
      foreach ($adapter in $adapters) {
        Set-DnsClientServerAddress -InterfaceIndex $adapter.ifIndex `
          -ServerAddresses 10.0.2.3 -ErrorAction SilentlyContinue
      }
      Clear-DnsClientCache -ErrorAction SilentlyContinue
      $dnsAfter = @($adapters | ForEach-Object {
        @((Get-DnsClientServerAddress -InterfaceIndex $_.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses)
      }) -join ','
      Send-Serial "GASLUX_NET_DNS_REPAIRED=dns=$dnsAfter"
      Send-Serial "GASLUX_NET_RESOLVE_AFTER=$(Test-GuestDnsResolution)"
    }
  } catch {
    $reason = $_.Exception.Message -replace '[\r\n\x00-\x1f]', ' '
    Send-Serial "GASLUX_NET_STATE=error:$reason"
  }
}

function Invoke-GasluxProductUninstall {
  # Execute the real packaged GASLUX.exe uninstall flow (Pages/UninstallLinux.xaml.cs)
  # by reusing launch_libertix_elevated.ps1 directly to obtain the verified graphical
  # runtime PID in the interactive Explorer session, then driving
  # drive_installed_linux_uninstall.ps1 (inspect -> request -> confirm -> complete).
  $seedRoot = Get-SeedDriveRoot
  $productPath = Join-Path $seedRoot 'GASLUX.exe'
  $launcherPath = Join-Path $seedRoot 'launch_libertix_elevated.ps1'
  $driverPath = Join-Path $seedRoot 'drive_installed_linux_uninstall.ps1'
  foreach ($required in @($productPath, $launcherPath, $driverPath)) {
    if (-not (Test-Path -LiteralPath $required -PathType Leaf)) {
      throw "Required uninstall asset missing from seed disk: $required"
    }
  }
  if ($ExpectedProductSha256 -cnotmatch '^[0-9a-f]{64}$') {
    throw "A pinned product SHA-256 is required before product uninstall can run"
  }
  $productSha = Get-FileSha256Lower $productPath
  if ($productSha -cne $ExpectedProductSha256) {
    throw "The compiled product digest does not match the pinned build before uninstall"
  }
  $automation = Join-Path $env:ProgramData 'Libertix\Automation'
  [IO.Directory]::CreateDirectory($automation) | Out-Null
  $launchOpId = [Guid]::NewGuid().ToString("N").Substring(0, 12)
  $launchCfgPath = Join-Path $automation ("gaslux-uninstall-launch-" + $launchOpId + ".json")
  $cfgPath = Join-Path $automation ("gaslux-uninstall-ui-" + $launchOpId + ".json")
  $launchCfg = [ordered]@{
    executable = $productPath
    task_name = "LibertixUninstallLaunch_$launchOpId"
    filepool_base_url = ""
  }
  [IO.File]::WriteAllText(
    $launchCfgPath, ($launchCfg | ConvertTo-Json -Compress), (New-Object Text.UTF8Encoding($false))
  )
  $runtimePid = 0
  $launcherPid = 0
  $finalProgress = -1
  try {
    $launchOut = @(& powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass `
      -File $launcherPath -ConfigPath $launchCfgPath 2>&1)
    if ($LASTEXITCODE -ne 0) {
      throw "launch_libertix_elevated.ps1 failed (rc=$LASTEXITCODE): $($launchOut -join ' | ')"
    }
    foreach ($line in $launchOut) {
      if ($line -match '^PID=(\d+)$') { $runtimePid = [int]$matches[1] }
      elseif ($line -match '^LAUNCHER_PID=(\d+)$') { $launcherPid = [int]$matches[1] }
    }
    if ($runtimePid -le 0) {
      throw "launch_libertix_elevated.ps1 did not return a verified runtime PID: $($launchOut -join ' | ')"
    }
    if ($launcherPid -le 0) {
      throw "launch_libertix_elevated.ps1 did not return a launcher PID: $($launchOut -join ' | ')"
    }
    Send-Serial "GASLUX_UNINSTALL_LAUNCHER=launch_libertix_elevated.ps1"
    Send-Serial "GASLUX_UNINSTALL_DRIVER=drive_installed_linux_uninstall.ps1"
    Send-Serial "GASLUX_UNINSTALL_MODE=windows_product_uninstall"
    Send-Serial "GASLUX_UNINSTALL_RUNTIME_PID=$runtimePid"
    foreach ($action in @('inspect', 'request', 'confirm', 'complete')) {
      $cfg = [ordered]@{
        process_id = $runtimePid
        action = $action
        timeout_seconds = 900
      }
      [IO.File]::WriteAllText(
        $cfgPath, ($cfg | ConvertTo-Json -Compress), (New-Object Text.UTF8Encoding($false))
      )
      $out = @(& powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass `
        -File $driverPath -ConfigPath $cfgPath 2>&1)
      $rc = $LASTEXITCODE
      if ($rc -ne 0 -or -not ($out -contains 'RESULT=OK')) {
        throw "drive_installed_linux_uninstall.ps1 action '$action' failed (rc=$rc): $($out -join ' | ')"
      }
      foreach ($line in $out) {
        if ($line -match '^PROGRESS=(\d+)$') {
          $finalProgress = [int]$matches[1]
        }
      }
      Send-Serial ("GASLUX_UNINSTALL_ACTION_" + $action.ToUpperInvariant() + "=OK")
    }
    if ($finalProgress -ne 100) {
      throw "Product uninstall completed with progress=$finalProgress instead of 100"
    }
    Send-Serial "GASLUX_UNINSTALL_PROGRESS=100"
    Send-Serial "GASLUX_UNINSTALL_RESULT=OK"
  } finally {
    Remove-Item -LiteralPath $launchCfgPath, $cfgPath -Force -ErrorAction SilentlyContinue
    foreach ($pidToStop in @($runtimePid, $launcherPid)) {
      if ($pidToStop -gt 0) {
        $p = Get-Process -Id $pidToStop -ErrorAction SilentlyContinue
        if ($null -ne $p -and -not $p.HasExited) {
          try { $null = $p.CloseMainWindow() } catch { }
          Start-Sleep -Seconds 1
          if (-not $p.HasExited) {
            Stop-Process -Id $pidToStop -Force -ErrorAction SilentlyContinue
          }
        }
      }
    }
  }
}

function Write-SanitizedInstallerTail([string]$Txn, [string]$Secret = "") {
  if ([string]::IsNullOrWhiteSpace($Txn) -or $Txn -cnotmatch '^[0-9a-f]{32}$') { return }
  $txnDir = Join-Path $env:ProgramData "Libertix\UefiRecovery\$Txn"
  if (-not (Test-Path -LiteralPath $txnDir -PathType Container)) { return }
  try {
    $logs = @(Get-ChildItem -LiteralPath $txnDir -Filter '*.log' -File -ErrorAction SilentlyContinue |
      Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 1)
    if ($logs.Count -eq 1) {
      $tail = @(Get-Content -LiteralPath $logs[0].FullName -Tail 3 -ErrorAction SilentlyContinue)
      foreach ($line in $tail) {
        if (-not [string]::IsNullOrWhiteSpace($line)) {
          $san = Format-SanitizedProductFailure -ErrorCode "installer-tail" -ErrorMessage $line -Secret $Secret
          Send-Serial "GASLUX_PRODUCT_DIAG=$($san.Message)"
        }
      }
    }
  } catch { }
}

function Update-GasluxProductProgress([string]$Txn, [hashtable]$Progress, [string]$Stage) {
  if ($Txn -cnotmatch '^[0-9a-f]{32}$') { return }
  $txnDir = Join-Path $env:ProgramData "Libertix\UefiRecovery\$Txn"
  try {
    $planPath = Join-Path $txnDir 'installation-plan.json'
    $plan = [IO.File]::ReadAllText($planPath) | ConvertFrom-Json -ErrorAction Stop
    if ($plan.schemaVersion -notin 4, 5 -or [string]$plan.planId -cne $Txn -or
        [string]$plan.runtime.recoveryRunId -cne $Txn) { return }
  } catch { return }

  try {
    $ledgerPath = Join-Path $txnDir 'installation-state.json'
    $ledger = [IO.File]::ReadAllText($ledgerPath) | ConvertFrom-Json -ErrorAction Stop
    if ([int]$ledger.schemaVersion -eq 1 -and [string]$ledger.planId -ceq $Txn -and
        $null -ne $ledger.revision -and [int]$ledger.revision -gt $Progress.Revision) {
      $rev = [int]$ledger.revision
      $lStage = if ($ledger.progress -and $ledger.progress.stage) { [string]$ledger.progress.stage } else { [string]$ledger.status }
      $lStage = ($lStage -creplace '[^A-Za-z0-9._-]', '_')
      if ($lStage.Length -gt 64) { $lStage = $lStage.Substring(0, 64) }
      if ([string]::IsNullOrWhiteSpace($lStage)) { $lStage = "unknown" }
      $lPct = if ($ledger.progress -and $null -ne $ledger.progress.overallPercent) { [int]$ledger.progress.overallPercent } else { 0 }
      Send-Serial "GASLUX_PRODUCT_LEDGER=rev=$rev;stage=$lStage;pct=$lPct"
      $Progress.Revision = $rev
      $Progress.LedgerStage = $lStage
    }
  } catch { }

  # The current pinned installer accepts the branded or legacy source URL
  # leaf, but always stages the download to the branded transaction
  # destination ($InstallerIsoName = 'gaslux-installer-uefi.iso'). A legacy
  # URL changes only the local-filepool source name, never the destination.
  try {
    [Uri]$liveIsoUri = $null
    if (-not [Uri]::TryCreate([string]$plan.distribution.liveIsoUrl, [UriKind]::Absolute, [ref]$liveIsoUri) -or
        $liveIsoUri.Scheme -notin @('http', 'https') -or
        -not [string]::IsNullOrEmpty($liveIsoUri.UserInfo) -or
        -not [string]::IsNullOrEmpty($liveIsoUri.Query) -or
        -not [string]::IsNullOrEmpty($liveIsoUri.Fragment)) { return }
    $liveIsoPath = $liveIsoUri.AbsolutePath
    $liveIsoSlash = $liveIsoPath.LastIndexOf('/')
    if ($liveIsoSlash -lt 0) { return }
    $liveIsoLeaf = $liveIsoPath.Substring($liveIsoSlash + 1)
    if ($liveIsoLeaf -cne 'gaslux-installer-uefi.iso' -and
        $liveIsoLeaf -cne 'libertix-installer-uefi.iso') { return }
  } catch { return }
  $isoPath = Join-Path $env:SystemDrive "ProgramData\Libertix\Downloads\$Txn\live-media\gaslux-installer-uefi.iso"
  try {
    $iso = Get-Item -LiteralPath $isoPath -ErrorAction Stop
    if ($iso -is [IO.FileInfo] -and -not ($iso.Attributes -band [IO.FileAttributes]::ReparsePoint) -and
        $iso.Length -le 2GB -and $iso.Length -gt $Progress.Bytes) {
      $total = [int64]$iso.Length
      $delta = $total - $Progress.Bytes
      $dlStage = if ($Progress.LedgerStage) { $Progress.LedgerStage } else { $Stage }
      Send-Serial "GASLUX_PRODUCT_BYTES=bytes=$total;delta=$delta;stage=$dlStage"
      $Progress.Bytes = $total
    }
  } catch { }
}

function Test-InstallationStartAcknowledged([string]$Path, [int]$Sequence, [string]$Txn) {
  try {
    $doc = [IO.File]::ReadAllText($Path) | ConvertFrom-Json -ErrorAction Stop
    return ($doc.schemaVersion -eq 1 -and $doc.sequence -eq $Sequence -and
      [string]$doc.transactionId -ceq $Txn)
  } catch { return $false }
}

function Start-GasluxProduct {
  # Run the real compiled product in unattended mode and act as its
  # structured stage controller. Every acknowledgement is derived from the
  # product's own status document; a skip, replay or echo fails closed.
  if ($Distribution -cnotmatch '^[a-z0-9][a-z0-9._-]{0,62}$') {
    throw "Invalid unattended distribution"
  }
  if ([string]::IsNullOrWhiteSpace($LinuxUsername) -or
      [string]::IsNullOrEmpty($LinuxPassword) -or
      [string]::IsNullOrWhiteSpace($ComputerName)) {
    throw "Unattended product credentials are incomplete"
  }
  if ($ProductDeadlineSeconds -lt 60 -or $ProductDeadlineSeconds -gt 7200) {
    throw "Invalid product deadline"
  }
  if ($ProductStageIdleSeconds -lt 30 -or $ProductStageIdleSeconds -gt $ProductDeadlineSeconds) {
    throw "Invalid product stage idle deadline"
  }
  if ($ExpectedProductSha256 -cnotmatch '^[0-9a-f]{64}$') {
    throw "A pinned product SHA-256 is required before the product can run"
  }
  $seedRoot = Get-SeedDriveRoot
  $productPath = Join-Path $seedRoot 'GASLUX.exe'
  if (-not (Test-Path -LiteralPath $productPath -PathType Leaf)) {
    throw "The compiled product is missing from the seed disk"
  }
  $productInfo = Get-Item -LiteralPath $productPath -ErrorAction Stop
  if ($productInfo.Length -lt 1048576 -or $productInfo.Length -gt 12000000) {
    throw "Invalid compiled product size"
  }
  $productSha = Get-FileSha256Lower $productPath
  if ($productSha -cne $ExpectedProductSha256) {
    throw "The compiled product digest does not match the pinned build"
  }
  Send-Serial "GASLUX_PRODUCT_EXE_SHA256=$productSha"

  # Clear stale HTTP cache so the product fetches fresh release metadata.
  # Use RunDll32 to invoke the standard IE cache-clear API, plus manual
  # directory deletion as a fallback.
  try { Start-Process -FilePath 'RunDll32.exe' -ArgumentList 'InetCpl.cpl,ClearMyTracksByProcess 8' -Wait -NoNewWindow -ErrorAction SilentlyContinue } catch { }
  try { Start-Process -FilePath 'RunDll32.exe' -ArgumentList 'InetCpl.cpl,ClearMyTracksByProcess 2' -Wait -NoNewWindow -ErrorAction SilentlyContinue } catch { }
  foreach ($cacheRoot in @(
    (Join-Path $env:LOCALAPPDATA 'Microsoft\Windows\INetCache'),
    (Join-Path $env:LOCALAPPDATA 'Microsoft\Windows\INetCookies'),
    (Join-Path $env:LOCALAPPDATA 'Microsoft\Windows\WebCache')
  )) {
    if (Test-Path -LiteralPath $cacheRoot) {
      Get-ChildItem -LiteralPath $cacheRoot -Recurse -Force -ErrorAction SilentlyContinue |
        Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
      Remove-Item -LiteralPath $cacheRoot -Recurse -Force -ErrorAction SilentlyContinue
      [IO.Directory]::CreateDirectory($cacheRoot) | Out-Null
    }
  }
  try { Remove-Item -Recurse -Force -Path "$env:TEMP\*" -ErrorAction SilentlyContinue } catch { }
  # Disable WinINet caching via registry.
  try {
    $regPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings\Cache'
    if (-not (Test-Path $regPath)) { New-Item -Path $regPath -Force | Out-Null }
    Set-ItemProperty -Path $regPath -Name 'Persistent' -Value 0 -Type DWord -ErrorAction SilentlyContinue
  } catch { }
  try { ipconfig /flushdns | Out-Null } catch { }
  # Delete any cached ISO files from previous product runs so the product
  # always downloads the published version instead of reusing a stale copy.
  $seedRoot = Get-SeedDriveRoot
  foreach ($cachedName in @('libertix-installer-bios.iso', 'libertix-installer-uefi.iso', 'gaslux-installer-bios.iso', 'gaslux-installer-uefi.iso', 'bios-live.iso')) {
    $cachedPath = Join-Path $seedRoot $cachedName
    if (Test-Path -LiteralPath $cachedPath) {
      Remove-Item -LiteralPath $cachedPath -Force -ErrorAction SilentlyContinue
    }
  }
  foreach ($tempName in @('bios-live.iso')) {
    $tempPath = Join-Path $env:TEMP $tempName
    if (Test-Path -LiteralPath $tempPath) {
      Remove-Item -LiteralPath $tempPath -Force -ErrorAction SilentlyContinue
    }
  }

  $automation = Join-Path $env:ProgramData 'Libertix\Automation'
  [IO.Directory]::CreateDirectory($automation) | Out-Null
  $configPath = Join-Path $automation 'gaslux-unattended.json'
  $statusPath = Join-Path $automation 'gaslux-unattended.status.json'
  $ackPath = Join-Path $automation 'gaslux-unattended.ack'
  $startAckPath = "$statusPath.installation-started-ack.json"
  $config = [ordered]@{
    schemaVersion = 1
    distribution = $Distribution
    linuxSizeGiB = $LinuxSizeGiB
    installationTarget = 'windows'
    linuxUsername = $LinuxUsername
    linuxPassword = $LinuxPassword
    computerName = $ComputerName
    shareWindowsFilesInLinux = $false
    shareLinuxFilesInWindows = $false
    migrateWindowsPreferences = $false
  }
  [IO.File]::WriteAllText(
    $configPath, ($config | ConvertTo-Json -Compress), (New-Object Text.UTF8Encoding($false)))
  Remove-Item -LiteralPath $statusPath -Force -ErrorAction SilentlyContinue
  Remove-Item -LiteralPath $ackPath -Force -ErrorAction SilentlyContinue
  Remove-Item -LiteralPath $startAckPath -Force -ErrorAction SilentlyContinue

  Send-Serial "GASLUX_PRODUCT_STARTING=1"
  # A planned servicing restart (event 1074, reason "Operating System: Upgrade
  # (Planned)") aborted run 52015807625 right after compatibility-running.
  # Abort any shutdown the OS initiates while the product runs; the guard is
  # an in-process job, so it dies with the collector if the collector exits.
  $restartGuard = Start-Job -ScriptBlock {
    while ($true) {
      & "$env:SystemRoot\System32\shutdown.exe" /a *> $null
      Start-Sleep -Milliseconds 250
    }
  } -ErrorAction SilentlyContinue
  Send-Serial "GASLUX_RESTART_GUARD=started"
  Initialize-GuestNetwork
  try {
  $product = Start-Process -FilePath $productPath -PassThru -WindowStyle Hidden `
    -ArgumentList @('--unattended', '--unattended-config', $configPath)
  if ($null -eq $product) { throw "The compiled product did not start" }

  $startTime = [DateTime]::UtcNow
  $deadline = $startTime.AddSeconds($ProductDeadlineSeconds)
  $lastProgressTime = $startTime
  $lastProductHeartbeat = $startTime
  $lastLedgerPoll = $startTime
  $telemetry = @{ Revision = -1; Bytes = [int64]0; LedgerStage = '' }
  $activeTxn = ""
  $startAckSequence = 0
  $startAckTxn = ""
  $startAckReported = $false
  $lastSequence = 0
  $lastStageName = "starting"
  $lastRebootTriggerCheck = $startTime
  $lastRebootEventTime = $null
  while ([DateTime]::UtcNow -lt $deadline) {
    if ($product.HasExited) {
      Write-SanitizedInstallerTail -Txn $activeTxn -Secret $LinuxPassword
      throw "The product exited before the verified reboot-ready stage (exitCode=$($product.ExitCode), lastStage=$lastStageName, seq=$lastSequence, rev=$($telemetry.Revision), bytes=$($telemetry.Bytes))"
    }
    $nowUtc = [DateTime]::UtcNow
    if ($startAckSequence -gt 0 -and -not $startAckReported -and
        (Test-InstallationStartAcknowledged $startAckPath $startAckSequence $startAckTxn)) {
      Send-Serial 'GASLUX_PRODUCT_STAGE_ACK_CONSUMED=installation-started'
      $startAckReported = $true
    }
    if ($activeTxn -and ($nowUtc - $lastLedgerPoll).TotalSeconds -ge 2) {
      $lastLedgerPoll = $nowUtc
      $priorRevision = $telemetry.Revision
      $priorBytes = $telemetry.Bytes
      Update-GasluxProductProgress $activeTxn $telemetry $lastStageName
      if ($telemetry.Revision -gt $priorRevision) { $lastProductHeartbeat = $nowUtc }
      if ($telemetry.Revision -gt $priorRevision -or $telemetry.Bytes -gt $priorBytes) {
        $lastProgressTime = $nowUtc
      }
    }
    $idleSeconds = [int][Math]::Floor(($nowUtc - $lastProgressTime).TotalSeconds)
    if ($idleSeconds -ge $ProductStageIdleSeconds) {
      Write-SanitizedInstallerTail -Txn $activeTxn -Secret $LinuxPassword
      $diag = Format-SanitizedProductFailure -ErrorCode "stage-idle-timeout" `
        -ErrorMessage "stage=$lastStageName seq=$lastSequence rev=$($telemetry.Revision) bytes=$($telemetry.Bytes) idle=${idleSeconds}s" -Secret $LinuxPassword
      Send-Serial "GASLUX_PRODUCT_FAILURE=code=$($diag.Code);message=$($diag.Message)"
      throw "The product stalled in stage $lastStageName (seq=$lastSequence, rev=$($telemetry.Revision), bytes=$($telemetry.Bytes)) for ${idleSeconds}s"
    }
    if (($nowUtc - $lastProductHeartbeat).TotalSeconds -ge 30) {
      $lastProductHeartbeat = $nowUtc
      $elapsedSeconds = [int][Math]::Floor(($nowUtc - $startTime).TotalSeconds)
      $alive = (-not $product.HasExited).ToString().ToLowerInvariant()
      Send-Serial "GASLUX_PRODUCT_HEARTBEAT=stage=$lastStageName;seq=$lastSequence;rev=$($telemetry.Revision);bytes=$($telemetry.Bytes);elapsed=$elapsedSeconds;idle=$idleSeconds;alive=$alive"
    }
    # Continuously watch for a planned servicing reboot (event 1074) while the
    # product runs, so the last serial line before a reset names the trigger.
    if (([DateTime]::UtcNow - $lastRebootTriggerCheck).TotalSeconds -ge 5) {
      $lastRebootTriggerCheck = [DateTime]::UtcNow
      try {
        $recentEvents = @(Get-WinEvent -FilterHashtable @{
            LogName = 'System'; Id = 1074
            StartTime = (Get-Date).ToUniversalTime().AddSeconds(-30)
          } -MaxEvents 5 -ErrorAction SilentlyContinue)
        foreach ($ev in $recentEvents) {
          if ($null -eq $lastRebootEventTime -or $ev.TimeCreated -gt $lastRebootEventTime) {
            $lastRebootEventTime = $ev.TimeCreated
            $proc = ''
            $reason = ''
            try { $proc = [string]$ev.Properties[0].Value } catch { }
            try { $reason = [string]$ev.Properties[2].Value } catch { }
            Send-Serial ("GASLUX_REBOOT_TRIGGER=" + $ev.TimeCreated.ToUniversalTime().ToString('o') +
              " proc=" + ($proc -replace '[\r\n]', ' ') +
              " reason=" + ($reason -replace '[\r\n]', ' '))
          }
        }
      } catch { }
    }
    if (Test-Path -LiteralPath $statusPath -PathType Leaf) {
      $status = $null
      try {
        $status = [IO.File]::ReadAllText($statusPath) | ConvertFrom-Json -ErrorAction Stop
      } catch {
        Start-Sleep -Milliseconds 200
        continue
      }
      $sequence = [int]$status.sequence
      $stageName = [string]$status.stage
      $transaction = [string]$status.transactionId
      if ($transaction -cnotmatch '^[0-9a-f]{32}$') { throw "Invalid product transaction id" }
      $activeTxn = $transaction
      if ($stageName -ceq 'failed') {
        $diag = Format-SanitizedProductFailure -ErrorCode ([string]$status.errorCode) `
          -ErrorMessage ([string]$status.errorMessage) -Secret $LinuxPassword
        Send-Serial "GASLUX_PRODUCT_FAILURE=code=$($diag.Code);message=$($diag.Message)"
        throw "The product published a terminal failure ($($diag.Code)): $($diag.Message)"
      }
      if ($stageName -cnotmatch '^[a-z0-9][a-z0-9-]{0,63}$') { throw "Invalid product stage" }
      if ($sequence -gt $lastSequence) {
        if ($sequence -ne $lastSequence + 1) { throw "Product stage sequence skipped" }
        $lastSequence = $sequence
        $lastStageName = $stageName
        $lastProgressTime = [DateTime]::UtcNow
        $lastProductHeartbeat = $lastProgressTime
        Send-Serial "GASLUX_PRODUCT_STAGE=$stageName"
        $consentDisk = if ($stageName -ceq 'warning-ready') { Get-SystemDiskConsentKey } else { $null }
        Write-AckFile $ackPath $sequence $transaction $consentDisk
        if ($stageName -ceq 'installation-started') {
          $startAckSequence = $sequence
          $startAckTxn = $transaction
        }
        if ($stageName -ceq 'reboot-ready') {
          $ackText = [IO.File]::ReadAllText($ackPath)
          Send-Serial "GASLUX_PRODUCT_TXN=$transaction"
          Send-Serial "GASLUX_PRODUCT_SEQUENCE=$sequence"
          Send-Serial ("GASLUX_PRODUCT_ACK_V1=" + [Convert]::ToBase64String(
            [Text.Encoding]::UTF8.GetBytes($ackText)))
          # A written ACK is not an accepted ACK. Acceptance has an observable
          # effect: the product enables the reboot and exits with code 0
          # without publishing a failure or a further stage.
          $remaining = [int][Math]::Floor(($deadline - [DateTime]::UtcNow).TotalSeconds)
          if ($remaining -lt 1) { throw "No time remains for the product to consume the reboot-ready ACK" }
          if (-not $product.WaitForExit([Math]::Min($remaining, 120) * 1000)) {
            throw "The product did not accept the reboot-ready ACK before the exit deadline"
          }
          if ($product.ExitCode -ne 0) {
            throw "The product exited with code $($product.ExitCode) after the reboot-ready ACK"
          }
          if (Test-Path -LiteralPath $statusPath -PathType Leaf) {
            $finalStatus = [IO.File]::ReadAllText($statusPath) | ConvertFrom-Json -ErrorAction Stop
            if ([string]$finalStatus.stage -ceq 'failed' -or [int]$finalStatus.sequence -ne $sequence) {
              throw "The product changed its stage after accepting the reboot-ready ACK"
            }
          }
          Send-Serial "GASLUX_PRODUCT_EXIT_CODE=0"
          Send-Serial "GASLUX_PRODUCT_ACK_CONSUMED=1"
          $observation = Get-TransactionObservation
          if ($null -eq $observation -or $observation.recoveryRunId -cne $transaction) {
            throw "The product transaction is not observable on disk"
          }
          $mediaLog = Join-Path (Join-Path $env:ProgramData "Libertix\UefiRecovery\$transaction") 'windows-install-media.json'
          $mediaLogInfo = Get-Item -LiteralPath $mediaLog -ErrorAction Stop
          if ($mediaLogInfo.Length -le 0 -or $mediaLogInfo.Length -gt 4096) {
            throw "Invalid Windows installation media log size"
          }
          $receipt = [ordered]@{
            schemaVersion = 1
            phase = $Phase
            runId = $RunId
            recoveryRunId = $observation.recoveryRunId
            transactionSha256 = $observation.transactionSha256
            planSha256 = $observation.planSha256
            ledgerSha256 = $observation.ledgerSha256
            baselineSha256 = $observation.baselineSha256
            mediaLogSha256 = (Get-FileHash -LiteralPath $mediaLog -Algorithm SHA256).Hash.ToLowerInvariant()
            exeSha256 = $productSha
            sequence = $sequence
            productExitCode = 0
            ackConsumed = $true
          }
          $bytes = [Text.Encoding]::UTF8.GetBytes(($receipt | ConvertTo-Json -Compress))
          if ($bytes.Length -gt 4096) { throw "Product observation is too large" }
          Send-Serial ("GASLUX_PRODUCT_OBSERVATION_V1=" + [Convert]::ToBase64String($bytes))
          Send-Serial "GASLUX_PRODUCT_READY=1"
          return
        }
      }
    }
    Start-Sleep -Milliseconds 250
  }
  throw "The product did not reach reboot-ready before the deadline"
  } finally {
    if ($restartGuard) {
      try { Stop-Job -Job $restartGuard -ErrorAction Stop } catch { }
      try { Remove-Job -Job $restartGuard -Force -ErrorAction Stop } catch { }
    }
    Send-Serial "GASLUX_RESTART_GUARD=stopped"
  }
}

function Get-WindowsInitializationState {
  # Return explicit reasons Windows setup/OOBE/servicing is not yet finalized.
  # Both Boot 1 (decide whether to settle) and Boot 2 (prove settle completed)
  # evaluate this exact contract so hostname alone is never treated as proof.
  $reasons = @()
  if ($env:COMPUTERNAME -ceq 'MINWINPC') {
    $reasons += 'computername_minwinpc'
  }
  $setupPath = 'HKLM:\SYSTEM\Setup'
  if (Test-Path -LiteralPath $setupPath) {
    try {
      $setup = Get-ItemProperty -LiteralPath $setupPath -ErrorAction Stop
      if ($null -ne $setup.SystemSetupInProgress -and [int]$setup.SystemSetupInProgress -ne 0) {
        $reasons += 'system_setup_in_progress'
      }
      if ($null -ne $setup.OOBEInProgress -and [int]$setup.OOBEInProgress -ne 0) {
        $reasons += 'oobe_in_progress'
      }
    } catch { }
  }
  $statePath = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Setup\State'
  if (Test-Path -LiteralPath $statePath) {
    try {
      $state = Get-ItemProperty -LiteralPath $statePath -ErrorAction Stop
      if (-not [string]::IsNullOrWhiteSpace([string]$state.ImageState) -and
          [string]$state.ImageState -cne 'IMAGE_STATE_COMPLETE') {
        $reasons += ('image_state_' + ([string]$state.ImageState).ToLowerInvariant())
      }
    } catch { }
  }
  foreach ($entry in @(
    @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'; Name = 'cbs_reboot_pending' },
    @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootInProgress'; Name = 'cbs_reboot_in_progress' },
    @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'; Name = 'wu_reboot_required' }
  )) {
    if (Test-Path -LiteralPath $entry.Path) {
      $reasons += $entry.Name
    }
  }
  return $reasons
}

$stage = "start"
trap {
  Write-CollectorFailure $stage $_
  Send-Serial "GASLUX_COLLECTOR_ERROR=$Phase/$stage"
  exit 1
}
if ($Phase -eq 'baseline') {
  $initPending = @(Get-WindowsInitializationState)
  if ($initPending.Count -gt 0) {
    $stage = "firstboot_settle"
    $reasonList = $initPending -join ','
    if ($SkipFirstBootSettle) {
      Send-Serial "GASLUX_FIRSTBOOT_SETTLE=incomplete reasons=$reasonList"
      throw "Windows initialization did not complete after settle reboot: $reasonList"
    }
    if ($RequireHostPhaseRequest -and $RunId -cnotmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$') {
      throw "Host phase coordination requires a safe, nonempty run ID"
    }
    Register-FirstBootSettle
    Send-Serial "GASLUX_FIRSTBOOT_SETTLE=rearmed reasons=$reasonList"
    # Let Windows finish its one-time specialize reboot naturally
    # (observed at 91-134s across runs 52015807625-52052876160). Fall back to
    # a clean reboot only if it has not restarted after 240s.
    Start-Sleep -Seconds 240
    Send-Serial "GASLUX_FIRSTBOOT_SETTLE=fallback_reboot"
    & "$env:SystemRoot\System32\shutdown.exe" /r /t 0
    exit 0
  }
  if ($SkipFirstBootSettle) {
    Send-Serial "GASLUX_FIRSTBOOT_SETTLE=settled"
    # Wait naturally for any post-firstboot TiWorker/TrustedInstaller servicing
    # pass BEFORE emitting GASLUX_COLLECTOR_START=baseline, so if Windows reboots
    # during servicing the single-shot host baseline request is never consumed.
    $servicingDeadline = [DateTime]::UtcNow.AddSeconds(300)
    $lastServicingLog = [DateTime]::UtcNow.AddSeconds(-60)
    while ([DateTime]::UtcNow -lt $servicingDeadline) {
      $svcProcs = @(Get-Process -Name TrustedInstaller,TiWorker -ErrorAction SilentlyContinue |
        Select-Object -ExpandProperty ProcessName | Sort-Object -Unique)
      if ($svcProcs.Count -eq 0) {
        Send-Serial "GASLUX_REBOOT_DIAG=wait_servicing=clear"
        break
      }
      if (([DateTime]::UtcNow - $lastServicingLog).TotalSeconds -ge 30) {
        $lastServicingLog = [DateTime]::UtcNow
        Send-Serial ("GASLUX_REBOOT_DIAG=wait_servicing=active procs=" + ($svcProcs -join ','))
      }
      Start-Sleep -Seconds 10
    }
  }
}
Send-Serial "GASLUX_COLLECTOR_START=$Phase"
if ($RunId) {
  Send-Serial "GASLUX_RUN_ID=$RunId"
}
Write-BootForensics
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
  Send-Serial "GASLUX_COLLECTOR_ACK=${Phase}:${RunId}"
}
if ($Phase -eq 'baseline') {
  if ($RunNvramProbe) {
    Test-FirmwareVariableRoundTrip
  }
  Stop-LabGuestRestarts
}
$stage = "windows_identity"
Send-Serial "GASLUX_COLLECTOR_OP=$Phase/$stage"
Write-WindowsIdentityObservation
if ($SchedulePostUninstall -and ($Phase -ne "return" -or $ScheduleReturn)) {
  throw "Invalid post-uninstall scheduling phase"
}

# Measure every field before reporting a terminal error. The host stops
# QEMU on GASLUX_COLLECTOR_ERROR, so send all diagnostic details first.
$stage = "integrity"
$checks = [ordered]@{
  ESP = { Read-PartitionHash $espPart 'EFI\Microsoft\Boot\bootmgfw.efi' }
  WINRE = { Get-WinREHash }
  DATA = { Get-CanaryHash }
}
# Execute product uninstall BEFORE reading post-uninstall integrity & geometry so
# every collected hash, disk geometry, and storage snapshot reflects the real
# post-uninstall OS state rather than pre-uninstall state.
if ($RunProduct -and $Phase -eq 'post_uninstall') {
  $stage = "product_uninstall"
  Send-Serial "GASLUX_COLLECTOR_OP=$Phase/$stage"
  Invoke-GasluxProductUninstall
}
$hashes = @{}
$failed = @()
foreach ($field in $checks.Keys) {
  Send-CollectorOpOnce "integrity_$field"
  try {
    if ($field -eq 'ESP') {
      $system = @(Get-Partition | Where-Object {
        $_.IsSystem -and $_.GptType -eq "{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}"
      })
      if ($system.Count -ne 1) { throw "Expected one system ESP, found $($system.Count)" }
      $espPart = $system[0]
    }
    $attempt = 0
    while ($true) {
      $attempt++
      try {
        $hashes[$field] = & $checks[$field]
        break
      } catch {
        # Never retry a confirmed DISM timeout — fail fast with its diagnostic.
        if ($_.Exception.Message -like 'GASLUX_DISM_TIMEOUT:*' -or $attempt -ge 3) { throw }
        Start-Sleep -Seconds 5
      }
    }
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
Send-Serial "GASLUX_COLLECTOR_OP=$Phase/disk_geometry"
Write-DiskGeometry
$stage = "storage"
Send-Serial "GASLUX_COLLECTOR_OP=$Phase/$stage"
Write-StorageSnapshot

if ($RunProduct -and $Phase -eq 'baseline') {
  $stage = "product"
  Send-Serial "GASLUX_COLLECTOR_OP=$Phase/$stage"
  Start-GasluxProduct
}
foreach ($field in $checks.Keys) {
  Send-Serial "GASLUX_INTEGRITY_$field=$($hashes[$field])"
}

if ($ScheduleReturn) {
  $stage = "schedule"
  if ($Phase -ne "baseline") { throw "Invalid scheduling phase" }
  Register-NextCollector "return" -Replace:$SkipFirstBootSettle
}
if ($SchedulePostUninstall) {
  $stage = "schedule"
  Register-NextCollector "post_uninstall" -Replace
}
if ($Phase -eq "baseline") {
  Send-Serial "GASLUX_WIN_READY"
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
      if [ "$PKG_NAME" = "bazzite-deployment" ] || [ "$DISTRO_ID" = "bazzite" ]; then
        if command -v bootc >/dev/null 2>&1; then
          PKG_INSTALLED="$(bootc status --json 2>/dev/null | python3 -c "import json,sys; d=json.load(sys.stdin); print((d.get('status',{}).get('booted') or {}).get('image',{}).get('imageDigest') or '')" 2>/dev/null || true)"
        elif command -v rpm-ostree >/dev/null 2>&1; then
          PKG_INSTALLED="$(rpm-ostree status --json 2>/dev/null | python3 -c "import json,sys; deps=json.load(sys.stdin).get('deployments',[]); print(next((x.get('checksum','') for x in deps if x.get('booted')), ''))" 2>/dev/null || true)"
        fi
        if [ -n "$PKG_INSTALLED" ]; then
          emit "GASLUX_BOOTED_DEPLOYMENT_ID=${PKG_INSTALLED}"
        fi
      elif command -v dpkg-query >/dev/null 2>&1; then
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


def parse_product_run(
    text: str, *, run_id: str
) -> tuple[dict[str, Any] | None, list[str]]:
    """Parse the in-guest evidence of one real unattended product run.

    This is still a guest claim. It binds the product executable digest, the
    stage sequence the in-guest controller acknowledged, the transaction id
    and the on-disk plan/ledger/baseline digests. Duplicate, echoed, replayed
    or out-of-order markers fail closed.
    """
    errors: list[str] = []
    if not run_id or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", run_id):
        return None, ["invalid_run_id"]

    observation_prefix = "GASLUX_PRODUCT_OBSERVATION_V1="
    ack_prefix = "GASLUX_PRODUCT_ACK_V1="
    observation_lines = [line.rstrip("\r") for line in text.splitlines()
                         if line.startswith(observation_prefix)]
    ack_lines = [line.rstrip("\r") for line in text.splitlines()
                 if line.startswith(ack_prefix)]
    if len(observation_lines) != 1:
        errors.append("product_observation_missing_or_ambiguous")
    if len(ack_lines) != 1:
        errors.append("product_ack_missing_or_ambiguous")
    if errors:
        return None, errors

    def unique_object(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate key")
            result[key] = value
        return result

    expected_fields = {
        "schemaVersion", "phase", "runId", "recoveryRunId", "transactionSha256",
        "planSha256", "ledgerSha256", "baselineSha256", "mediaLogSha256", "exeSha256", "sequence",
        "productExitCode", "ackConsumed",
    }
    try:
        raw = base64.b64decode(observation_lines[0][len(observation_prefix):], validate=True)
        if not 0 < len(raw) <= 4096:
            raise ValueError("observation size")
        observation = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object)
        if not isinstance(observation, dict) or set(observation) != expected_fields:
            raise ValueError("observation fields")
        if (type(observation["schemaVersion"]) is not int
                or observation["schemaVersion"] != 1
                or observation["phase"] != "baseline"
                or observation["runId"] != run_id
                or type(observation["sequence"]) is not int
                or observation["sequence"] < 1):
            raise ValueError("observation binding")
        # A written ACK is not an accepted ACK: the product must have closed
        # the stage with a normal exit and no failure stage.
        if (type(observation["productExitCode"]) is not int
                or observation["productExitCode"] != 0
                or observation["ackConsumed"] is not True):
            raise ValueError("observation acknowledgement acceptance")
        for key in ("transactionSha256", "planSha256", "ledgerSha256",
                    "baselineSha256", "mediaLogSha256", "exeSha256"):
            if not isinstance(observation[key], str) or not SHA256_RE.fullmatch(observation[key]):
                raise ValueError(f"observation digest {key}")
        if (not isinstance(observation["recoveryRunId"], str)
                or not re.fullmatch(r"[0-9a-f]{32}", observation["recoveryRunId"])):
            raise ValueError("observation transaction")
    except (ValueError, TypeError, UnicodeError, binascii.Error, RecursionError):
        return None, ["invalid_product_observation"]

    transaction_id = observation["recoveryRunId"]
    try:
        ack_raw = base64.b64decode(ack_lines[0][len(ack_prefix):], validate=True)
        if not 0 < len(ack_raw) <= 4096:
            raise ValueError("ack size")
        ack = json.loads(ack_raw.decode("utf-8"), object_pairs_hook=unique_object)
        if not isinstance(ack, dict):
            raise ValueError("ack object")
        if (ack.get("schemaVersion") != 1
                or ack.get("sequence") != observation["sequence"]
                or ack.get("transactionId") != transaction_id
                or set(ack) != {"schemaVersion", "sequence", "transactionId"}):
            raise ValueError("ack binding")
    except (ValueError, TypeError, UnicodeError, binascii.Error, RecursionError):
        return None, ["invalid_product_ack"]

    spaced = [line.strip() for line in text.splitlines()]
    def single(marker: str, value_pattern: str) -> str:
        values = [line[len(marker):] for line in spaced if line.startswith(marker)]
        if len(values) != 1 or not re.fullmatch(value_pattern, values[0]):
            raise ValueError(marker)
        return values[0]

    try:
        exe_sha = single("GASLUX_PRODUCT_EXE_SHA256=", r"[0-9a-f]{64}")
        transaction = single("GASLUX_PRODUCT_TXN=", r"[0-9a-f]{32}")
        sequence_text = single("GASLUX_PRODUCT_SEQUENCE=", r"[1-9][0-9]{0,5}")
        single("GASLUX_PRODUCT_EXIT_CODE=", r"0")
        single("GASLUX_PRODUCT_ACK_CONSUMED=", r"1")
        single("GASLUX_PRODUCT_READY=", r"1")
        single("GASLUX_PRODUCT_STARTING=", r"1")
    except ValueError as exc:
        return None, [f"product_marker_invalid:{exc}"]
    if (exe_sha != observation["exeSha256"] or transaction != transaction_id
            or int(sequence_text) != observation["sequence"]):
        return None, ["product_marker_disagrees_with_observation"]

    stages = [line[len("GASLUX_PRODUCT_STAGE="):] for line in spaced
              if line.startswith("GASLUX_PRODUCT_STAGE=")]
    if (not stages or any(not PRODUCT_STAGE_RE.fullmatch(stage) for stage in stages)
            or len(stages) != observation["sequence"]
            or len(set(stages)) != len(stages)
            or stages[-1] != "reboot-ready"
            or "failed" in stages):
        return None, ["product_stages_invalid"]

    return {
        "executed": True,
        "phase": "baseline",
        "run_id": run_id,
        "transaction_id": transaction_id,
        "transaction_sha256": observation["transactionSha256"],
        "plan_sha256": observation["planSha256"],
        "ledger_sha256": observation["ledgerSha256"],
        "baseline_sha256": observation["baselineSha256"],
        "media_log_sha256": observation["mediaLogSha256"],
        "exe_sha256": exe_sha,
        "sequence": observation["sequence"],
        "product_exit_code": observation["productExitCode"],
        "ack_consumed": True,
        "stages": stages,
        "ack": ack,
        "ack_sha256": hashlib.sha256(ack_raw).hexdigest(),
        "ack_raw_b64": base64.b64encode(ack_raw).decode("ascii"),
        "observation": {
            "recoveryRunId": transaction_id,
            "transactionSha256": observation["transactionSha256"],
            "planSha256": observation["planSha256"],
            "ledgerSha256": observation["ledgerSha256"],
            "baselineSha256": observation["baselineSha256"],
        },
    }, []


def require_transaction_binding(
    baseline_text: str,
    other_text: str,
    *,
    run_id: str,
    phase: str = "return",
    baseline_observation: dict[str, Any] | None = None,
) -> TransactionBinding:
    """Bind two guest snapshots to one product transaction, or raise.

    The baseline storage snapshot is taken before the product runs, so the
    caller may supply the product's own post-run observation instead. It must
    be a complete transaction observation and still match the later phase.
    """
    if not run_id or phase not in WINDOWS_PHASE_MARKERS or phase == "baseline":
        raise ValueError("transaction binding requires a run id and a comparison phase")
    baseline, baseline_errors = parse_windows_storage_snapshot(
        baseline_text, phase="baseline", run_id=run_id
    )
    other, other_errors = parse_windows_storage_snapshot(other_text, phase=phase, run_id=run_id)
    if baseline is None or baseline_errors or other is None or other_errors:
        raise ValueError("transaction binding requires two valid storage snapshots")
    observed = baseline["transactionObservation"]
    if observed is None:
        observed = baseline_observation
    elif baseline_observation is not None and observed != baseline_observation:
        raise ValueError("baseline transaction observations disagree")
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


def verify_windows_geometry(
    baseline_text: str,
    other_text: str,
    *,
    run_id: str = "",
    phase: str = "return",
    binding: TransactionBinding | None = None,
    baseline_observation: dict[str, Any] | None = None,
) -> tuple[bool, list[str]]:
    """Compare Windows geometry against baseline and require a trusted binding.

    A native dual-boot return may add Linux partitions, so the protected
    Windows partitions (ESP, MSR, recovery, and the Windows selector) must keep
    their number, offset, size, GUID and type, while added partitions are
    allowed. Post-uninstall must restore the complete baseline partition list.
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
    if b_geom and o_geom and b_geom != o_geom:
        b_parts = b_geom.split(";")
        o_parts = o_geom.split(";")
        if phase == "post_uninstall" or len(o_parts) <= len(b_parts):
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
        for protected in _protected_partitions(baseline_snapshot):
            guid = protected["guid"].strip("{}").lower()
            observed = other_by_guid.get(guid)
            if observed is None or _partition_identity(observed) != _partition_identity(protected):
                errors.append(f"protected_partition_mismatch:{guid}")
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
                baseline_text, other_text, run_id=run_id, phase=phase,
                baseline_observation=baseline_observation,
            )
        except ValueError:
            errors.append("trusted_transaction_binding_mismatch")
        else:
            if expected != binding:
                errors.append("trusted_transaction_binding_mismatch")
    return not errors, errors


def verify_plan_geometry(plan: dict[str, Any], *, disk_size_bytes: int) -> tuple[bool, list[str]]:
    """Check that the product plan fits the disk it was created on.

    The plan is authoritative for the shrink and the new partitions. This
    rejects a plan whose allocation, Windows extent, protected partitions or
    installer extent cannot exist on the observed disk, so the resize is
    authorized by geometry that actually exists.
    """
    errors: list[str] = []
    if not isinstance(plan, dict):
        return False, ["plan_not_object"]
    if not isinstance(disk_size_bytes, int) or disk_size_bytes <= 0:
        return False, ["disk_size_invalid"]
    disk = plan.get("disk")
    if not isinstance(disk, dict):
        return False, ["plan_disk_missing"]
    sectors = disk.get("logicalSectorSizeBytes")
    if disk.get("partitionStyle") != "GPT":
        errors.append("plan_partition_style")
    if sectors not in (512, 4096) or type(sectors) is not int:
        errors.append("plan_sector_size")
    if disk.get("sizeBytes") != disk_size_bytes:
        errors.append("plan_disk_size_mismatch")
    allocation = plan.get("allocation")
    if isinstance(allocation, dict) and allocation.get("sizeBytes") != disk_size_bytes:
        errors.append("plan_allocation_size_mismatch")

    def extent(value: Any, label: str) -> tuple[int, int] | None:
        if not isinstance(value, dict):
            errors.append(f"plan_{label}_missing")
            return None
        number, offset, size = value.get("number"), value.get("offsetBytes"), value.get("sizeBytes")
        if (type(number) is not int or number < 1
                or type(offset) is not int or offset <= 0
                or type(size) is not int or size <= 0
                or offset + size > disk_size_bytes
                or (isinstance(sectors, int) and sectors in (512, 4096)
                    and (offset % sectors or size % sectors))):
            errors.append(f"plan_{label}_extent_invalid")
            return None
        return offset, offset + size

    windows = extent(disk.get("windows"), "windows")
    boot = extent(disk.get("boot"), "boot")
    recovery = extent(disk.get("recovery"), "recovery")
    installer = disk.get("installer")
    if not isinstance(installer, dict):
        errors.append("plan_installer_missing")
        return False, errors
    final_offset = installer.get("finalOffsetBytes")
    final_size = installer.get("finalSizeBytes")
    staging_size = installer.get("stagingSizeBytes")
    if (type(final_offset) is not int or final_offset <= 0
            or type(final_size) is not int or final_size <= 0
            or type(staging_size) is not int or staging_size <= 0):
        errors.append("plan_installer_extent_invalid")
    else:
        if final_offset + final_size > disk_size_bytes:
            errors.append("plan_installer_overflows_disk")
        if installer.get("resizeMode") not in ("windows-online", "live-offline"):
            errors.append("plan_resize_mode_invalid")
        if windows is not None:
            # The installer is intentionally placed inside the Windows partition
            # (shrink space) by the product; allow that or placement after it.
            inside_windows = (
                windows[0] <= final_offset
                and final_offset + final_size <= windows[1]
            )
            after_windows = final_offset >= windows[1]
            if not (inside_windows or after_windows):
                errors.append("plan_installer_overlaps_windows")
        for label, item in (("boot", boot), ("recovery", recovery)):
            if item is not None and not (final_offset >= item[1] or final_offset + final_size <= item[0]):
                errors.append(f"plan_installer_overlaps_{label}")
    known = [value for value in (windows, boot, recovery) if value is not None]
    if len({start for start, _ in known}) != len(known):
        errors.append("plan_protected_overlap")
    final_size_gib = (final_size or 0) / (1024 ** 3)
    if final_size_gib < 8:
        errors.append("plan_linux_size_too_small")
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
    if expected_os_id == "bazzite":
        booted_dep = kv.get("GASLUX_BOOTED_DEPLOYMENT_ID", "")
        if not booted_dep:
            errors.append("missing_booted_deployment_id")
        elif booted_dep != pkg_after:
            errors.append("booted_deployment_mismatch")
        elif booted_dep == pkg_before:
            errors.append("deployment_did_not_advance")
    if not SHA256_RE.fullmatch(kv.get("GASLUX_KERNEL_SHA256", "").lower()):
        errors.append("missing_or_invalid_kernel_sha256")
    return not errors, kv, errors


def verify_product_uninstall_markers(
    serial_text: str,
    *,
    run_id: str | None = None,
) -> tuple[bool, dict[str, str], list[str]]:
    """Verify real Windows-side product uninstall executed via drive_installed_linux_uninstall.ps1."""
    kv, errors = parse_kv_markers(serial_text, run_id=run_id)
    lines = {line.strip("\r") for line in serial_text.splitlines()}
    if "GASLUX_WINDOWS_UNINSTALL_OK" not in lines:
        errors.append("missing_windows_uninstall_ok")
    if kv.get("GASLUX_UNINSTALL_MODE") != "windows_product_uninstall":
        errors.append("missing_windows_product_uninstall_mode")
    if kv.get("GASLUX_UNINSTALL_DRIVER") != "drive_installed_linux_uninstall.ps1":
        errors.append("missing_uninstall_driver")
    if kv.get("GASLUX_UNINSTALL_PROGRESS") != "100":
        errors.append("uninstall_progress_not_100")
    if kv.get("GASLUX_UNINSTALL_RESULT") != "OK":
        errors.append("missing_uninstall_result_ok")
    for act in ("INSPECT", "REQUEST", "CONFIRM", "COMPLETE"):
        if kv.get(f"GASLUX_UNINSTALL_ACTION_{act}") != "OK":
            errors.append(f"missing_uninstall_action_{act.lower()}")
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
    files = {
        ps1_path.name: hashlib.sha256(ps1_bytes).hexdigest(),
        sh_path.name: hashlib.sha256(sh_bytes).hexdigest(),
    }
    for script_name in ("drive_installed_linux_uninstall.ps1", "launch_libertix_elevated.ps1"):
        script_src = (
            Path(__file__).resolve().parents[1] / "app" / "scripts" / script_name
        )
        if script_src.is_file():
            script_bytes = script_src.read_bytes()
            script_dst = output_dir / script_name
            script_dst.write_bytes(script_bytes)
            files[script_dst.name] = hashlib.sha256(script_bytes).hexdigest()
    manifest = {
        "schema": "gaslux-vm-guest-seed-v1",
        "distro": distro,
        "os_release_id": expected_os_release_id(distro),
        "firmware": firmware,
        "candidate_head": candidate_head,
        "run_id": run_id,
        "files": files,
        "simulated_markers": False,
    }
    manifest_path = output_dir / "seed-manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return manifest
