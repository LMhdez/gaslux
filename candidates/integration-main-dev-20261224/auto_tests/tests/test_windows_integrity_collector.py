"""Offline PowerShell checks. No Windows receipts are published by these tests."""
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from auto_tests.tools import gaslux_vm_guest_seed as seed


# Stub the device boundary only. Exercise the generated PS, actual FileStream
# reads, canary creation, and the same marker parser used by the VM runner.
DEVICES = r"""
function Send-Serial($Line) { Write-Host $Line }
function Get-Partition($DiskNumber, $PartitionNumber) {
  if ($PSBoundParameters.Count) {
    if ($DiskNumber -ne 3 -or $PartitionNumber -ne 4) { throw 'Wrong WinRE partition' }
    return @{DriveLetter='R'}
  }
  $gpt = '{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}'
  @{IsSystem=$false; GptType=$gpt; DriveLetter='D'}
  @{IsSystem=$true; GptType=$gpt; DriveLetter=[char]0}
}
function Add-PartitionAccessPath($InputObject, $AccessPath) { Write-Host "mount $AccessPath" }
function Remove-PartitionAccessPath($InputObject, $AccessPath) { Write-Host "unmount $AccessPath" }
function Get-WindowsImage { @{ ImageIndex=1; ImageName='Microsoft Windows Recovery Environment' } }
function reagentc {
  $global:LASTEXITCODE = 0
  'Localização: \\?\GLOBALROOT\device\harddisk3\partition4\Recovery\WindowsRE'
}
"""


@unittest.skipUnless(shutil.which("pwsh") and os.name == "posix",
                     "Requires pwsh on a POSIX host with literal backslashes in filenames")
class CollectorTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.files = {
            "bcd": self.root / r"S:\EFI\Microsoft\Boot\BCD",
            "esp": self.root / r"S:\EFI\Microsoft\Boot\bootmgfw.efi",
            "winre": self.root / r"R:\Recovery\WindowsRE\winre.wim",
            "windows_data": self.root / "data" / "canary.txt",
        }
        for key in ("bcd", "esp", "winre"):
            self.files[key].write_bytes(key.encode() * 8192)

    def collect(self, phase, extra="", expected=0):
        source = seed.WINDOWS_COLLECTOR_PS1
        script = self.root / "collector.ps1"
        script.write_text(source[:source.index("function Send-Serial")] + DEVICES + extra +
                          "\n" + source[source.index("function Get-FileSha256Lower"):])
        result = subprocess.run(["pwsh", "-NoProfile", "-File", str(script), "-Phase", phase,
                                 "-CanaryPath", str(self.files["windows_data"])],
                                cwd=self.root, capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
        self.assertEqual(result.stdout.splitlines().count("mount S:\\"),
                         result.stdout.splitlines().count("unmount S:\\"))
        return result.stdout

    def test_locked_bcd_does_not_block_guest_evidence(self):
        baseline = self.collect("baseline", r"""
$lock = [IO.File]::Open('S:\EFI\Microsoft\Boot\BCD','Open','ReadWrite','None')
""")
        self.assertNotIn("GASLUX_INTEGRITY_BCD=", baseline)
        self.assertIn("GASLUX_WIN_READY", baseline)
        expected = {key: hashlib.sha256(path.read_bytes()).hexdigest()
                    for key, path in self.files.items() if key != "bcd"}
        self.assertEqual(seed.parse_windows_integrity_markers(baseline), expected)
        returned = self.collect("return")
        self.assertIn("GASLUX_WINDOWS_RETURN_OK", returned)
        self.assertEqual(seed.parse_windows_integrity_markers(returned), expected)

    def test_shutdown_only_after_success_and_without_force(self):
        system = self.root / "System32"
        system.mkdir()
        command = system / "shutdown.exe"
        command.write_text('#!/bin/sh\necho "shutdown args $*"\n')
        command.chmod(0o700)
        options = '$env:SystemRoot = $PWD.Path; $ShutdownAfterCollection = $true'
        failed = self.collect("return", options, expected=1)
        self.assertNotIn("shutdown args", failed)
        for phase, marker in (("baseline", "GASLUX_WIN_READY"), ("return", "GASLUX_WINDOWS_RETURN_OK")):
            log = self.collect(phase, options)
            self.assertIn(f"{marker}\nGASLUX_SHUTDOWN_REQUEST={phase}\nshutdown args /s /t 0", log)
        command.write_text("#!/bin/sh\nexit 5\n")
        error = self.collect("return", options, expected=1)
        self.assertIn("GASLUX_COLLECTOR_ERROR=return/shutdown", error)

    def test_missing_canary_on_return(self):
        log = self.collect("return", expected=1)
        self.assertIn("return/DATA System.IO.DirectoryNotFoundException", log)
        self.assertIn("return/ESP", log)
        self.assertIn("return/WINRE", log)
        self.assertFalse(self.files["windows_data"].exists())
        self.assertNotIn("GASLUX_WINDOWS_RETURN_OK", log)
        self.assertFalse(seed.parse_windows_integrity_markers(log))

    @unittest.skipIf(getattr(os, "geteuid", lambda: 0)() == 0, "root can read mode 000")
    def test_permission_denied_is_identifiable(self):
        self.files["esp"].chmod(0)
        log = self.collect("baseline", expected=1)
        self.assertRegex(log, r"baseline/ESP System\.(IO\.IOException|UnauthorizedAccessException) 0x")
        self.assertIn("Permission denied", log)
        self.assertIn("GASLUX_COLLECTOR_ERROR=baseline/esp", log)
        self.assertFalse(seed.parse_windows_integrity_markers(log))

    def test_ambiguous_locations_are_rejected(self):
        log = self.collect("baseline", r"""
function Get-Partition { }
function reagentc {
  $global:LASTEXITCODE = 0
  1..2 | ForEach-Object { '\\?\GLOBALROOT\device\harddisk3\partition4\Recovery\WindowsRE' }
}
""", expected=1)
        self.assertIn("Expected one system ESP, found 0", log)
        self.assertIn("Expected one WinRE location, found 2", log)
        self.assertFalse(seed.parse_windows_integrity_markers(log))

    def test_missing_esp_and_empty_winre_fail_closed(self):
        self.files["esp"].unlink()
        self.files["winre"].write_bytes(b"")
        log = self.collect("baseline", expected=1)
        self.assertIn("baseline/ESP System.IO.FileNotFoundException", log)
        self.assertIn("Empty integrity file", log)
        self.assertIn("GASLUX_COLLECTOR_ERROR=baseline/esp", log)
        self.assertNotIn("GASLUX_WIN_READY", log)
        self.assertFalse(seed.parse_windows_integrity_markers(log))

    def test_disabled_staged_image_rechecked_and_never_repaired_on_return(self):
        devices = r"""
function Test-Path { $true }
function reagentc {
  $global:LASTEXITCODE = 0
  if ($args[0] -eq '/enable') { Write-Host 'activated'; $global:enabled=$true }
  elseif ($global:enabled) { '\\?\GLOBALROOT\device\harddisk3\partition4\Recovery\WindowsRE' }
  else { 'Windows RE status: Disabled' }
}
"""
        # Exercise only preparation, without creating an actual startup task.
        log = self.collect("baseline", devices + """
$ScheduleReturn = $true
function New-ScheduledTaskAction {}
function New-ScheduledTaskTrigger {}
function Register-ScheduledTask {}
""")
        self.assertEqual(log.splitlines().count("activated"), 1)
        self.assertIn("GASLUX_WIN_READY", log)
        log = self.collect("return", devices, expected=1)
        self.assertNotIn("activated", log)
        self.assertIn("WinRE registration missing", log)

    def test_missing_recovery_source_and_unknown_status_fail_closed(self):
        for status, error in (("Disabled", "No staged WinRE"), ("Enabled", "status unknown")):
            log = self.collect("baseline", """
$ScheduleReturn = $true
$env:SystemDrive = 'C:'
function New-ScheduledTaskAction {}
function New-ScheduledTaskTrigger {}
function Register-ScheduledTask {}
function Test-Path { $false }
function Get-Partition { @{DiskNumber=0} }
function reagentc {
  $global:LASTEXITCODE = 0
  if ($args[0] -ne '/info') { throw 'unexpected write' }
  'Windows RE status: """ + status + """'
}
""", expected=1)
            self.assertIn(error, log)
            self.assertNotIn("GASLUX_WIN_READY", log)

    def test_unrelated_wim_rejected(self):
        log = self.collect("baseline", "function Get-WindowsImage { @{ImageIndex=1; ImageName='Setup'} }", expected=1)
        self.assertIn("Not a Windows recovery image", log)
        self.assertNotIn("GASLUX_WIN_READY", log)
