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

    def test_shared_writer_and_all_four_digests(self):
        baseline = self.collect("baseline", r"""
$writer = [IO.File]::Open('S:\EFI\Microsoft\Boot\BCD','Open','Write','ReadWrite')
""")
        self.assertIn("GASLUX_WIN_READY", baseline)
        expected = {key: hashlib.sha256(path.read_bytes()).hexdigest()
                    for key, path in self.files.items()}
        self.assertEqual(seed.parse_windows_integrity_markers(baseline), expected)
        returned = self.collect("return")
        self.assertIn("GASLUX_WINDOWS_RETURN_OK", returned)
        self.assertEqual(seed.parse_windows_integrity_markers(returned), expected)

    def test_locked_bcd_and_missing_canary_report_both(self):
        log = self.collect("return", r"""
$lock = [IO.File]::Open('S:\EFI\Microsoft\Boot\BCD','Open','ReadWrite','None')
""", expected=1)
        self.assertIn("return/BCD System.IO.IOException 0x", log)
        self.assertIn("return/DATA System.IO.DirectoryNotFoundException", log)
        self.assertIn("return/ESP", log)
        self.assertIn("return/WINRE", log)
        self.assertFalse(self.files["windows_data"].exists())
        self.assertNotIn("GASLUX_WINDOWS_RETURN_OK", log)
        self.assertFalse(seed.parse_windows_integrity_markers(log))

    @unittest.skipIf(getattr(os, "geteuid", lambda: 0)() == 0, "root can read mode 000")
    def test_permission_denied_is_identifiable(self):
        self.files["bcd"].chmod(0)
        log = self.collect("baseline", expected=1)
        self.assertRegex(log, r"baseline/BCD System\.(IO\.IOException|UnauthorizedAccessException) 0x")
        self.assertIn("Permission denied", log)
        self.assertIn("GASLUX_COLLECTOR_ERROR=baseline/bcd", log)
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
