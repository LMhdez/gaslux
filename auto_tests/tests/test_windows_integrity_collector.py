"""Offline PowerShell checks. No Windows receipts are published by these tests."""
import hashlib
import base64
import copy
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from auto_tests.tools import gaslux_vm_guest_seed as seed

POWERSHELL = shutil.which("powershell.exe") or shutil.which("pwsh")


@unittest.skipUnless(POWERSHELL, "Requires PowerShell")
class CollectorSchedulingTests(unittest.TestCase):
    def test_host_phase_request_is_exact_bounded_and_closes_port(self):
        source = seed.WINDOWS_COLLECTOR_PS1
        start = source.index("function Wait-HostPhaseRequest(")
        end = source.index('$stage = "start"', start)
        mocks = r"""
$RunId = 'run-123'
$SerialPort = 'COM1'
function New-Object {
  $p = [pscustomobject]@{ NewLine = ''; ReadTimeout = 0 }
  $p | Add-Member ScriptMethod Open { Write-Host 'PORT_OPENED' }
  $p | Add-Member ScriptMethod Close { Write-Host 'PORT_CLOSED' }
  $p | Add-Member ScriptMethod WriteLine { param($line) Write-Host $line }
  $p | Add-Member ScriptMethod ReadLine {
    if ($env:GASLUX_TEST_LINE -eq 'TIMEOUT') {
      Start-Sleep -Milliseconds 100
      throw [TimeoutException]::new()
    }
    return $env:GASLUX_TEST_LINE
  }
  return $p
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp) / "phase-request.ps1"
            script.write_text(
                mocks + source[start:end]
                + "\n$result = Wait-HostPhaseRequest 'return' 1\nWrite-Host \"RESULT=$result\"\n",
                encoding="utf-8",
            )
            for request, accepted in (
                ("GASLUX_COLLECTOR_REQUEST=return:run-123", True),
                ("GASLUX_COLLECTOR_REQUEST=return:old-run", False),
                ("GASLUX_COLLECTOR_REQUEST=post_uninstall:run-123", False),
                ("gaslux_collector_request=return:run-123", False),
                ("TIMEOUT", False),
            ):
                with self.subTest(request=request):
                    env = os.environ.copy()
                    env["GASLUX_TEST_LINE"] = request
                    result = subprocess.run(
                        [POWERSHELL, "-NoProfile", "-NonInteractive", "-File", str(script)],
                        capture_output=True, text=True, timeout=10, env=env,
                    )
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn("GASLUX_COLLECTOR_WAIT=return:run-123", result.stdout)
                    self.assertIn(f"RESULT={accepted}", result.stdout)
                    self.assertIn("PORT_CLOSED", result.stdout)

    def test_scheduled_startup_advances_return_to_post_uninstall(self):
        mocks = r"""
function Send-Serial([string]$Line) {
  Write-Host $Line
  if ($Line -like 'GASLUX_SHUTDOWN_REQUEST=*') { throw 'test stopped before shutdown' }
}
function Get-Partition { @{IsSystem=$true; GptType='{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}'} }
function Read-PartitionHash {
  if ($env:GASLUX_TEST_HASH_FAIL -eq '1') { throw 'integrity read failed' }
  'a' * 64
}
function Get-WinREHash { 'b' * 64 }
function Get-CanaryHash { 'c' * 64 }
function Write-WindowsIdentityObservation {}
function Write-DiskGeometry {}
function Write-StorageSnapshot {
  if ($env:GASLUX_TEST_STORAGE_FAIL -eq '1') { throw 'storage read failed' }
}
function Wait-HostPhaseRequest([string]$RequestedPhase) {
  Write-Host "WAIT_PHASE=$RequestedPhase"
  if ($env:GASLUX_TEST_HOST_REQUEST -eq 'FAULT') { throw 'serial failure' }
  return ($env:GASLUX_TEST_HOST_REQUEST -ceq "$($RequestedPhase):$RunId")
}
function New-ScheduledTaskAction { param($Execute, $Argument) @{Argument=$Argument} }
function New-ScheduledTaskTrigger { param([switch]$AtStartup) 'startup' }
function Register-ScheduledTask {
  param($TaskName, $Action, $Trigger, $User, $RunLevel, [switch]$Force)
  if ($env:GASLUX_TEST_REGISTER_FAIL -eq '1') { throw 'registration failed' }
  Write-Host "TASK_NAME=$TaskName"
  Write-Host "TASK_TRIGGER=$Trigger USER=$User LEVEL=$RunLevel FORCE=$Force"
  Write-Host "TASK_ARGUMENT=$($Action.Argument)"
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp) / "collector.ps1"
            source = seed.WINDOWS_COLLECTOR_PS1
            anchor = '$stage = "start"'
            shutdown = '& "$env:SystemRoot\\System32\\shutdown.exe" /s /t 0'
            self.assertEqual(source.count(anchor), 1)
            self.assertEqual(source.count(shutdown), 1)
            source = source.replace(shutdown, "throw 'test blocked shutdown'", 1)
            script.write_text(source.replace(anchor, mocks + "\n" + anchor, 1), encoding="utf-8")

            def invoke(arguments, *, fail_registration=False, fail_hash=False, fail_storage=False,
                       host_request=""):
                env = os.environ.copy()
                env["GASLUX_TEST_REGISTER_FAIL"] = "1" if fail_registration else "0"
                env["GASLUX_TEST_HASH_FAIL"] = "1" if fail_hash else "0"
                env["GASLUX_TEST_STORAGE_FAIL"] = "1" if fail_storage else "0"
                env["GASLUX_TEST_HOST_REQUEST"] = host_request
                return subprocess.run(
                    [POWERSHELL, "-NoProfile", "-NonInteractive", "-File", str(script), *arguments],
                    capture_output=True, text=True, timeout=30, env=env,
                )

            def scheduled_args(result):
                actions = [line.partition("=")[2] for line in result.stdout.splitlines()
                           if line.startswith("TASK_ARGUMENT=")]
                self.assertEqual(len(actions), 1, result.stdout + result.stderr)
                return actions[0].split(" -File ", 1)[1].split()[1:]

            baseline = invoke(["-Phase", "baseline", "-ScheduleReturn", "-RequireHostPhaseRequest",
                               "-ShutdownAfterCollection", "-RunId", "run-123"],
                              host_request="baseline:run-123")
            return_args = scheduled_args(baseline)
            self.assertIn("TASK_TRIGGER=startup USER=SYSTEM LEVEL=Highest FORCE=False", baseline.stdout)
            self.assertIn("-SchedulePostUninstall", return_args)
            self.assertIn("-RequireHostPhaseRequest", return_args)
            self.assertIn("GASLUX_SHUTDOWN_REQUEST=baseline", baseline.stdout)
            deferred_baseline = invoke(
                ["-Phase", "baseline", "-ScheduleReturn", "-RequireHostPhaseRequest",
                 "-ShutdownAfterCollection", "-RunId", "run-123"]
            )
            self.assertIn("GASLUX_COLLECTOR_DEFERRED=baseline", deferred_baseline.stdout)
            self.assertNotIn("TASK_ARGUMENT=", deferred_baseline.stdout)
            self.assertNotIn("GASLUX_SHUTDOWN_REQUEST=", deferred_baseline.stdout)
            for run_id in ("", "not a run", "bad;argument"):
                invalid = invoke(["-Phase", "baseline", "-ScheduleReturn",
                                  "-RequireHostPhaseRequest", "-ShutdownAfterCollection",
                                  "-RunId", run_id])
                self.assertIn("GASLUX_COLLECTOR_ERROR=baseline/start", invalid.stdout)
                self.assertNotIn("TASK_ARGUMENT=", invalid.stdout)
                self.assertNotIn("GASLUX_SHUTDOWN_REQUEST=", invalid.stdout)
            for request in ("", "return:old-run", "post_uninstall:run-123"):
                deferred = invoke(return_args, host_request=request)
                self.assertIn("GASLUX_COLLECTOR_DEFERRED=return", deferred.stdout)
                self.assertNotIn("TASK_ARGUMENT=", deferred.stdout)
                self.assertNotIn("GASLUX_WINDOWS_RETURN_OK", deferred.stdout)
                self.assertNotIn("GASLUX_SHUTDOWN_REQUEST=", deferred.stdout)
            failed = invoke(return_args, host_request="FAULT")
            self.assertIn("GASLUX_COLLECTOR_ERROR=return/host_phase_request", failed.stdout)
            self.assertNotIn("GASLUX_SHUTDOWN_REQUEST=", failed.stdout)

            returned = invoke(return_args, host_request="return:run-123")
            post_args = scheduled_args(returned)
            self.assertIn("TASK_TRIGGER=startup USER=SYSTEM LEVEL=Highest FORCE=True", returned.stdout)
            self.assertEqual(post_args[post_args.index("-Phase") + 1], "post_uninstall")
            self.assertIn("-ShutdownAfterCollection", post_args)
            self.assertIn("-RequireHostPhaseRequest", post_args)
            self.assertEqual(post_args[post_args.index("-RunId") + 1], "run-123")
            self.assertIn("GASLUX_WINDOWS_RETURN_OK", returned.stdout)
            self.assertIn("GASLUX_SHUTDOWN_REQUEST=return", returned.stdout)
            deferred = invoke(post_args, host_request="return:run-123")
            self.assertIn("GASLUX_COLLECTOR_DEFERRED=post_uninstall", deferred.stdout)
            self.assertNotIn("GASLUX_SHUTDOWN_REQUEST=", deferred.stdout)
            post = invoke(post_args, host_request="post_uninstall:run-123")
            self.assertNotIn("TASK_ARGUMENT=", post.stdout)
            self.assertIn("GASLUX_WINDOWS_UNINSTALL_OK", post.stdout)
            self.assertIn("GASLUX_SHUTDOWN_REQUEST=post_uninstall", post.stdout)
            failed = invoke(return_args, fail_registration=True, host_request="return:run-123")
            self.assertIn("GASLUX_COLLECTOR_ERROR=return/schedule", failed.stdout)
            self.assertNotIn("GASLUX_WINDOWS_RETURN_OK", failed.stdout)
            failed = invoke(return_args, fail_hash=True, host_request="return:run-123")
            self.assertIn("GASLUX_COLLECTOR_ERROR=return/esp", failed.stdout)
            self.assertNotIn("TASK_ARGUMENT=", failed.stdout)
            self.assertNotIn("GASLUX_WINDOWS_RETURN_OK", failed.stdout)
            failed = invoke(return_args, fail_storage=True, host_request="return:run-123")
            self.assertIn("GASLUX_COLLECTOR_ERROR=return/storage", failed.stdout)
            self.assertNotIn("GASLUX_WINDOWS_RETURN_OK", failed.stdout)

    def test_windows_identity_collector_rejects_nonclient_and_inconsistent_build(self):
        source = seed.WINDOWS_COLLECTOR_PS1
        start = source.index("function Write-WindowsIdentityObservation {")
        end = source.index("function Get-FileSha256Lower", start)
        mocks = r"""
$ErrorActionPreference = 'Stop'
$Phase = 'baseline'
$RunId = 'run-123'
function Send-Serial([string]$Line) { Write-Host $Line }
function Get-CimInstance {
  [pscustomobject]@{ ProductType=[int]$env:TEST_PRODUCT; BuildNumber=$env:TEST_BUILD }
}
function Get-ItemProperty {
  [pscustomobject]@{ EditionID='Enterprise'; CurrentBuildNumber=$env:TEST_REG_BUILD }
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp) / "identity.ps1"
            script.write_text(
                mocks + source[start:end] + "\nWrite-WindowsIdentityObservation\n", encoding="utf-8"
            )
            for product, build, reg_build, accepted in (
                ("1", "26100", "26100", True),
                ("3", "26100", "26100", False),
                ("1", "26100", "19045", False),
                ("1", "invalid", "invalid", False),
            ):
                with self.subTest(product=product, build=build, reg_build=reg_build):
                    env = os.environ.copy()
                    env.update(TEST_PRODUCT=product, TEST_BUILD=build, TEST_REG_BUILD=reg_build)
                    result = subprocess.run(
                        [POWERSHELL, "-NoProfile", "-NonInteractive", "-File", str(script)],
                        capture_output=True, text=True, timeout=30, env=env,
                    )
                    self.assertEqual(
                        result.returncode == 0, accepted, result.stdout + result.stderr
                    )
                    if accepted:
                        encoded = result.stdout.strip().split("=", 1)[1]
                        value = json.loads(base64.b64decode(encoded))
                        self.assertEqual(value, {
                            "phase": "baseline", "runId": "run-123", "build": "26100",
                            "edition": "Enterprise", "productType": 1,
                        })

    def test_storage_snapshot_collects_both_disks_and_binds_windows_selector(self):
        source = seed.WINDOWS_COLLECTOR_PS1
        start = source.index("function Write-StorageSnapshot {")
        end = source.index("function Write-CollectorFailure", start)
        mocks = r"""
$Phase = 'return'
$RunId = 'run-123'
$env:SystemDrive = 'C:'
function Send-Serial([string]$Line) { Write-Host $Line }
function Get-TransactionObservation {
  [ordered]@{
    recoveryRunId=('a' * 32); transactionSha256=('1' * 64); planSha256=('2' * 64)
    ledgerSha256=('3' * 64); baselineSha256=('4' * 64)
  }
}
function Get-Disk {
  0..2 | ForEach-Object {
    $style = if ($_ -eq 2) { 'RAW' } else { 'GPT' }
    [pscustomobject]@{
      Number=$_; UniqueId="disk-$_"; Guid="12345678-1234-1234-1234-12345678900$_"
      Signature=0; Size=1048576; PartitionStyle=$style
      LogicalSectorSize=512; PhysicalSectorSize=4096
    }
  }
}
function Get-Partition {
  param($DriveLetter, $DiskNumber)
  if ($null -eq $DriveLetter -and [int]$DiskNumber -eq 2) {
    throw "No MSFT_Partition objects found with property 'DiskNumber' equal to '2'."
  }
  $n = if ($null -ne $DriveLetter) { 0 } else { [int]$DiskNumber }
  [pscustomobject]@{
    DiskNumber=$n; PartitionNumber=1; Offset=4096; Size=102400
    Guid="abcdef00-1234-1234-1234-12345678900$n"
    GptType='{ebd0a0a2-b9e5-4433-87c0-68b6b72699c7}'; MbrType=0
    IsActive=$false; IsHidden=$false; IsReadOnly=$false; NoDefaultDriveLetter=$false
  }
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp) / "snapshot.ps1"
            script.write_text(mocks + source[start:end] + "\nWrite-StorageSnapshot\n", encoding="utf-8")
            result = subprocess.run(
                [POWERSHELL, "-NoProfile", "-NonInteractive", "-File", str(script)],
                capture_output=True, text=True, timeout=30,
            )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        snapshot, errors = seed.parse_windows_storage_snapshot(result.stdout, phase="return", run_id="run-123")
        self.assertEqual(errors, [])
        # Disk 2 is the raw harness seed image: no partition table, so it is
        # not part of the protected Windows geometry inventory.
        self.assertEqual([d["uniqueId"] for d in snapshot["disks"]], ["disk-0", "disk-1"])
        self.assertEqual(snapshot["windowsDiskNumber"], 0)
        self.assertEqual(snapshot["windowsPartitionGuid"], snapshot["disks"][0]["partitions"][0]["guid"])
        self.assertFalse(seed.verify_windows_geometry(result.stdout, result.stdout, run_id="run-123")[0])
        snapshot["transactionObservation"] = {
            "recoveryRunId": "a" * 32, "transactionSha256": "1" * 64,
            "planSha256": "2" * 64, "ledgerSha256": "3" * 64, "baselineSha256": "4" * 64,
        }
        def serial_for(phase, data=snapshot):
            payload = dict(data, phase=phase)
            encoded = base64.b64encode(json.dumps(payload).encode()).decode()
            return ("GASLUX_DISK_ID=legacy\nGASLUX_PART_GEOMETRY=legacy\n"
                    "GASLUX_STORAGE_SNAPSHOT_V1=" + encoded + "\n")
        for phase in ("return", "post_uninstall"):
            ok, errors = seed.verify_windows_geometry(
                serial_for("baseline"), serial_for(phase), run_id="run-123", phase=phase)
            self.assertFalse(ok)
            self.assertEqual(errors, ["trusted_transaction_binding_unavailable"])
        changed = copy.deepcopy(snapshot)
        changed["disks"][0]["partitions"][0]["sizeBytes"] -= 512
        self.assertFalse(seed.verify_windows_geometry(
            serial_for("baseline"), serial_for("return", changed), run_id="run-123")[0])
        changed["disks"][1]["partitions"][0]["isHidden"] = True
        self.assertFalse(seed.verify_windows_geometry(
            serial_for("baseline"), serial_for("post_uninstall", changed),
            run_id="run-123", phase="post_uninstall")[0])
        self.assertIsNone(seed.parse_windows_storage_snapshot(result.stdout, phase="return", run_id="other")[0])
        self.assertIsNone(seed.parse_windows_storage_snapshot(result.stdout * 2, phase="return", run_id="run-123")[0])
        for mutation in ("missing_transaction", "missing_disk_id", "missing_partition_guid", "duplicate_disk", "duplicate_guid",
                         "bad_selector", "bad_geometry", "invalid_attributes", "windows_mbr"):
            bad = copy.deepcopy(snapshot)
            if mutation == "missing_transaction":
                bad["transactionObservation"] = None
            elif mutation == "missing_disk_id":
                bad["disks"][1]["uniqueId"] = ""
            elif mutation == "missing_partition_guid":
                bad["disks"][0]["partitions"][0]["guid"] = ""
            elif mutation == "duplicate_disk":
                bad["disks"][1]["number"] = 0
            elif mutation == "duplicate_guid":
                bad["disks"][1]["partitions"][0]["guid"] = bad["disks"][0]["partitions"][0]["guid"]
            elif mutation == "bad_selector":
                bad["windowsPartitionGuid"] = bad["disks"][1]["partitions"][0]["guid"]
            elif mutation == "bad_geometry":
                bad["disks"][1]["partitions"][0]["sizeBytes"] = 1048576
            elif mutation == "windows_mbr":
                bad["disks"][0]["partitionStyle"] = "MBR"
            else:
                bad["disks"][0]["partitions"][0]["isHidden"] = "false"
            encoded = base64.b64encode(json.dumps(bad).encode()).decode()
            with self.subTest(mutation=mutation):
                self.assertIsNone(seed.parse_windows_storage_snapshot(
                    "GASLUX_STORAGE_SNAPSHOT_V1=" + encoded, phase="return", run_id="run-123")[0])
        self.assertIsNone(seed.parse_windows_storage_snapshot(
            "GASLUX_STORAGE_SNAPSHOT_V1=garbage", phase="return", run_id="run-123")[0])

    def test_artifact_observation_uses_product_transaction_binding(self):
        source = seed.WINDOWS_COLLECTOR_PS1
        start = source.index("function Get-TransactionObservation {")
        end = source.index("function Write-StorageSnapshot", start)
        run_id = "a" * 32
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            recovery_base = root / "recovery"
            recovery = recovery_base / run_id
            recovery.mkdir(parents=True)
            transaction = root / "transaction.json"
            transaction.write_text(json.dumps({
                "RecoveryRunId": run_id, "RecoveryRoot": str(recovery)}), encoding="utf-8")
            plan = recovery / "installation-plan.json"
            plan.write_text(json.dumps({
                "planId": run_id, "runtime": {"recoveryRunId": run_id}}), encoding="utf-8")
            ledger = recovery / "installation-state.json"
            ledger.write_text(json.dumps({"planId": run_id}), encoding="utf-8")
            baseline = recovery / "storage-before-installation.json"
            baseline.write_text(json.dumps({"planId": run_id}), encoding="utf-8")
            script = root / "artifacts.ps1"
            quote = lambda value: str(value).replace("'", "''")
            script.write_text(
                "$ErrorActionPreference='Stop'\n" + source[start:end] +
                "\nGet-TransactionObservation -TransactionPath '" + quote(transaction) +
                "' -RecoveryBase '" + quote(recovery_base) + "' | ConvertTo-Json -Compress\n",
                encoding="utf-8")

            def invoke():
                return subprocess.run(
                    [POWERSHELL, "-NoProfile", "-NonInteractive", "-File", str(script)],
                    capture_output=True, text=True, timeout=30)

            result = invoke()
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            observed = json.loads(result.stdout)
            self.assertEqual(observed["recoveryRunId"], run_id)
            self.assertEqual(observed["planSha256"], hashlib.sha256(plan.read_bytes()).hexdigest())
            self.assertEqual(observed["baselineSha256"], hashlib.sha256(baseline.read_bytes()).hexdigest())
            ledger.write_text(json.dumps({"planId": "b" * 32}), encoding="utf-8")
            self.assertNotEqual(invoke().returncode, 0)
            ledger.write_text(json.dumps({"planId": run_id}), encoding="utf-8")
            transaction.write_text(json.dumps({
                "RecoveryRunId": run_id, "RecoveryRoot": str(root)}), encoding="utf-8")
            self.assertNotEqual(invoke().returncode, 0)


# Stub the device boundary only. Exercise the generated PS, actual FileStream
# reads, canary creation, and the same marker parser used by the VM runner.
DEVICES = r"""
function Send-Serial($Line) { Write-Host $Line }
# The identity probe reads WMI and the registry, so this test stubs it like
# every other device boundary. Its contract has dedicated tests above.
function Write-WindowsIdentityObservation {}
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
        source = seed.WINDOWS_COLLECTOR_PS1.replace(
            "\nWrite-StorageSnapshot\n", "\n# Exercised separately with storage mocks.\n", 1)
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
function Test-Path([string]$LiteralPath) { return ($LiteralPath -like '*Winre.wim') }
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

    def test_firmware_variable_probe_reports_every_read_write_and_privilege_step(self):
        source = seed.WINDOWS_COLLECTOR_PS1
        start = source.index("function Test-FirmwareVariableRoundTrip {")
        end = source.index("function Stop-LabGuestRestarts {", start)
        probe = source[start:end]
        for step in (
            "$variable in @('BootCurrent', 'BootNext', 'BootOrder')",
            '"read_" + $variable',
            "new_global_attr7", "rewrite_global_attr7", "new_vendor_attr7",
            "new_global_attr6", "delete_nv_global", "delete_nv_vendor",
            "delete_vol_global", "begin_write_bootnext", "write_bootnext",
            "read_back_bootnext", "restore_bootnext",
            "EnableSystemEnvironmentPrivilege",
        ):
            self.assertIn(step, probe)
        # Only runtime-valid attribute sets are probed: RT is required after
        # ExitBootServices, so a BS-only or NV-only rejection proves nothing.
        self.assertNotIn("Attributes = [uint32]3", probe)
        self.assertNotIn("Attributes = [uint32]1", probe)
        self.assertIn("Attributes = [uint32]7", probe)
        self.assertIn("Attributes = [uint32]6", probe)
        # A begin marker precedes every probe write.
        self.assertIn('Send-Serial ("GASLUX_NVRAM_PROBE=begin_" + $probe.Step)', probe)
        # Each wrapper reports the Win32 error from its own managed frame, so a
        # later PowerShell command cannot overwrite the last-error value.
        self.assertEqual(probe.count("Marshal.GetLastWin32Error()"), 6)
        self.assertNotIn("[GasluxFirmwareProbe]::GetLastError()", probe)
        self.assertIn("'GASLUX_NVRAM_PROBE=ok'", probe)
        self.assertIn('"GASLUX_NVRAM_PROBE=failed:"', probe)

    def test_boot_forensics_reports_why_the_previous_boot_ended(self):
        source = seed.WINDOWS_COLLECTOR_PS1
        start = source.index("function Write-BootForensics {")
        end = source.index("function Stop-LabGuestRestarts {", start)
        forensic = source[start:end]
        for marker in ("Id = 41, 1001, 1074, 6008, 6005, 6006, 6013",
                       "GASLUX_BOOT_FORENSICS_V1=", "TickCount64"):
            self.assertIn(marker, forensic)
        # It runs on every boot before the host phase request, so a reset in a
        # phase is still explained by the next boot.
        main = source[source.index('$stage = "start"'):]
        self.assertLess(main.index("Write-BootForensics"), main.index("Wait-HostPhaseRequest"))

    def test_restart_guard_is_nondestructive_and_settles_minwinpc_first_boot(self):
        source = seed.WINDOWS_COLLECTOR_PS1
        start = source.index("function Stop-LabGuestRestarts {")
        end = source.index("function Send-Serial(", start)
        guard_lines = [
            line for line in source[start:end].splitlines()
            if not line.lstrip().startswith("#")
        ]
        guard_code = "\n".join(guard_lines)
        # Keep read-only diagnostics and non-destructive lab auto-reboot policies.
        for expected in (
            "GASLUX_REBOOT_DIAG=pending=",
            "NoAutoRebootWithLoggedOnUsers",
            "NoAutoUpdate",
            "AutoReboot -Value 0",
        ):
            self.assertIn(expected, guard_code)
        # Ensure destructive servicing/OS mutations from PRs #690-#698 stay removed
        # in executable code (comments explaining why are excluded above).
        for forbidden in (
            "revertpendingactions",
            "pending.xml",
            "Stop-Service",
            "Stop-Process",
            "Disable-ScheduledTask",
            "cryptsvc",
            "DoSvc",
            "'DPS'",
            "AutoRestartShell",
            "SoftwareDistribution",
        ):
            self.assertNotIn(forbidden, guard_code)
        # First-boot settle runs BEFORE phase-bound markers so Boot 2 emits every
        # marker exactly once and parse_windows_identity_observation stays strict.
        main = source[source.index('$stage = "start"'):]
        settle_pos = main.index("GASLUX_FIRSTBOOT_SETTLE=rearmed")
        start_pos = main.index('Send-Serial "GASLUX_COLLECTOR_START=$Phase"')
        self.assertLess(settle_pos, start_pos)
        self.assertIn("Get-WindowsInitializationState", source)
        self.assertIn("Register-FirstBootSettle", main)
        self.assertIn("-SkipFirstBootSettle", source)
        self.assertIn('Register-NextCollector "return" -Replace:$SkipFirstBootSettle', main)
        # NVRAM probe stays opt-in rather than mutating EFI variables on every boot.
        self.assertIn("if ($RunNvramProbe)", main)
        # Baseline shutdown /a busy-loop is removed.
        self.assertNotIn("GASLUX_BASELINE_RESTART_GUARD", source)

    def test_first_boot_settle_enforces_initialization_completion_in_pwsh(self):
        mocks = r"""
function Send-Serial([string]$Line) {
  Write-Host $Line
  if ($Line -like 'GASLUX_SHUTDOWN_REQUEST=*') { throw 'test stopped before shutdown' }
}
function Get-WindowsInitializationState {
  if ([string]::IsNullOrEmpty($env:GASLUX_TEST_INIT_PENDING)) { return @() }
  return @($env:GASLUX_TEST_INIT_PENDING -split ',')
}
function Start-Sleep { param([int]$Seconds) Write-Host "SLEEP=$Seconds" }
function Get-Partition { @{IsSystem=$true; GptType='{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}'} }
function Read-PartitionHash { 'a' * 64 }
function Get-WinREHash { 'b' * 64 }
function Get-CanaryHash { 'c' * 64 }
function Write-WindowsIdentityObservation {}
function Write-DiskGeometry {}
function Write-StorageSnapshot {}
function Stop-LabGuestRestarts {}
function Write-BootForensics {}
function Wait-HostPhaseRequest([string]$RequestedPhase) {
  return ($RequestedPhase -ceq 'baseline')
}
function New-ScheduledTaskAction { param($Execute, $Argument) @{Argument=$Argument} }
function New-ScheduledTaskTrigger { param([switch]$AtStartup) 'startup' }
function Register-ScheduledTask {
  param($TaskName, $Action, $Trigger, $User, $RunLevel, [switch]$Force)
  Write-Host "TASK_NAME=$TaskName FORCE=$Force"
  Write-Host "TASK_ARGUMENT=$($Action.Argument)"
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp) / "collector.ps1"
            source = seed.WINDOWS_COLLECTOR_PS1
            anchor = '$stage = "start"'
            reboot = '& "$env:SystemRoot\\System32\\shutdown.exe" /r /t 0'
            shutdown = '& "$env:SystemRoot\\System32\\shutdown.exe" /s /t 0'
            self.assertEqual(source.count(anchor), 1)
            self.assertEqual(source.count(reboot), 1)
            self.assertEqual(source.count(shutdown), 1)
            patched = (
                source
                .replace(reboot, "Write-Host 'MOCK_REBOOT'", 1)
                .replace(shutdown, "throw 'test blocked shutdown'", 1)
                .replace(anchor, mocks + "\n" + anchor, 1)
            )
            script.write_text(patched, encoding="utf-8")

            def invoke(extra_args, pending=""):
                env = os.environ.copy()
                env["GASLUX_TEST_INIT_PENDING"] = pending
                return subprocess.run(
                    [
                        POWERSHELL, "-NoProfile", "-NonInteractive", "-File", str(script),
                        "-Phase", "baseline", "-ScheduleReturn", "-RequireHostPhaseRequest",
                        "-ShutdownAfterCollection", "-RunId", "run-123", *extra_args,
                    ],
                    capture_output=True, text=True, timeout=30, env=env,
                )

            # 1. Boot 1 with pending init flags: re-arms baseline with -SkipFirstBootSettle
            #    and emits NO phase-bound markers.
            unsettled_boot1 = invoke([], pending="computername_minwinpc,system_setup_in_progress")
            self.assertEqual(unsettled_boot1.returncode, 0, unsettled_boot1.stdout + unsettled_boot1.stderr)
            self.assertIn(
                "GASLUX_FIRSTBOOT_SETTLE=rearmed reasons=computername_minwinpc,system_setup_in_progress",
                unsettled_boot1.stdout,
            )
            self.assertIn("-Phase baseline -SkipFirstBootSettle", unsettled_boot1.stdout)
            self.assertIn("FORCE=True", unsettled_boot1.stdout)
            self.assertIn("MOCK_REBOOT", unsettled_boot1.stdout)
            self.assertNotIn("GASLUX_COLLECTOR_START=", unsettled_boot1.stdout)
            self.assertNotIn("GASLUX_RUN_ID=", unsettled_boot1.stdout)

            # 2. Boot 2 STILL reporting pending init flags: fails closed (no loop!).
            incomplete_boot2 = invoke(["-SkipFirstBootSettle"], pending="image_state_image_state_specialize_reseal_to_oobe")
            self.assertNotEqual(incomplete_boot2.returncode, 0, incomplete_boot2.stdout)
            self.assertIn(
                "GASLUX_FIRSTBOOT_SETTLE=incomplete reasons=image_state_image_state_specialize_reseal_to_oobe",
                incomplete_boot2.stdout,
            )
            self.assertIn("GASLUX_COLLECTOR_ERROR=baseline/firstboot_settle", incomplete_boot2.stdout)
            self.assertNotIn("GASLUX_COLLECTOR_START=", incomplete_boot2.stdout)
            self.assertNotIn("TASK_ARGUMENT=", incomplete_boot2.stdout)

            # 3. Boot 2 settled: emits settled marker, replaces task with FORCE=True, completes.
            settled_boot2 = invoke(["-SkipFirstBootSettle"], pending="")
            self.assertIn("GASLUX_FIRSTBOOT_SETTLE=settled", settled_boot2.stdout)
            self.assertIn("GASLUX_COLLECTOR_START=baseline", settled_boot2.stdout)
            self.assertIn("FORCE=True", settled_boot2.stdout)
            self.assertIn("-Phase return -SchedulePostUninstall", settled_boot2.stdout)
            self.assertIn("GASLUX_WIN_READY", settled_boot2.stdout)
            self.assertIn("GASLUX_SHUTDOWN_REQUEST=baseline", settled_boot2.stdout)

            # 4. Already-settled image on Boot 1: no settle reboot, FORCE=False.
            settled_boot1 = invoke([], pending="")
            self.assertNotIn("GASLUX_FIRSTBOOT_SETTLE=", settled_boot1.stdout)
            self.assertIn("GASLUX_COLLECTOR_START=baseline", settled_boot1.stdout)
            self.assertIn("FORCE=False", settled_boot1.stdout)
            self.assertIn("GASLUX_WIN_READY", settled_boot1.stdout)

    def test_product_failure_surfaces_sanitized_code_and_message(self):
        source = seed.WINDOWS_COLLECTOR_PS1
        start = source.index("function Format-SanitizedProductFailure {")
        end = source.index("function Start-GasluxProduct {", start)
        helper = source[start:end]
        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp) / "sanitize.ps1"
            script.write_text(
                helper
                + "\n$r = Format-SanitizedProductFailure -ErrorCode $env:T_CODE"
                + " -ErrorMessage $env:T_MSG -Secret $env:T_SECRET"
                + "\n[ordered]@{ code = $r.Code; message = $r.Message } | ConvertTo-Json -Compress\n",
                encoding="utf-8",
            )

            def run_case(code, msg, secret="Gaslux-SuperSecret123!"):
                env = os.environ.copy()
                env.update(T_CODE=code, T_MSG=msg, T_SECRET=secret)
                res = subprocess.run(
                    [POWERSHELL, "-NoProfile", "-NonInteractive", "-File", str(script)],
                    capture_output=True, text=True, timeout=15, env=env,
                )
                self.assertEqual(res.returncode, 0, res.stderr)
                return json.loads(res.stdout.strip())

            # Positive: preserves valid compatibility errorCode and clean message.
            ok = run_case(
                "COMPAT_E_NVRAM_TEST_FAILED",
                "BootNext write check failed with Win32 error 87.",
            )
            self.assertEqual(ok["code"], "COMPAT_E_NVRAM_TEST_FAILED")
            self.assertEqual(ok["message"], "BootNext write check failed with Win32 error 87.")

            # Negative: redacts unattended password, query tokens, bearer tokens,
            # key=value secrets, Windows/Linux user paths, and strips CR/LF injection.
            redacted = run_case(
                "bad code;evil\nGASLUX_WIN_READY",
                "pw=Gaslux-SuperSecret123! https://example.test/iso?sig=abc123 "
                "Authorization: Bearer tok_live_xyz token=secret999 "
                "C:\\Users\\alice\\Desktop\\x /home/bob/key\r\nGASLUX_WIN_READY",
            )
            self.assertEqual(redacted["code"], "unknown")
            for leaked in (
                "Gaslux-SuperSecret123!",
                "sig=abc123",
                "tok_live_xyz",
                "secret999",
                "\\alice\\",
                "/home/bob/",
                "\r",
                "\n",
            ):
                self.assertNotIn(leaked, redacted["message"])
            self.assertIn("[REDACTED]", redacted["message"])

            # Negative: truncates oversized messages to 240 chars.
            long_msg = run_case("COMPAT_E_SHRINK_SPACE", "A" * 500)
            self.assertEqual(long_msg["code"], "COMPAT_E_SHRINK_SPACE")
            self.assertEqual(len(long_msg["message"]), 240)

    def test_guest_network_probe_repairs_dns_only_after_failure(self):
        source = seed.WINDOWS_COLLECTOR_PS1
        start = source.index("function Test-GuestDnsResolution {")
        end = source.index("function Start-GasluxProduct {", start)
        helper = source[start:end]
        mocks = r"""
function Send-Serial { param($Line) Write-Host "SERIAL=$Line" }
function Get-NetAdapter { [pscustomobject]@{ ifIndex = 7; Status = 'Up' } }
function Get-NetIPAddress {
  param($InterfaceIndex, $AddressFamily, $ErrorAction)
  [pscustomobject]@{ IPAddress = '10.0.2.15' }
}
$script:mockDns = @($env:T_DNS)
$script:mockRepaired = $false
function Get-DnsClientServerAddress {
  param($InterfaceIndex, $AddressFamily, $ErrorAction)
  [pscustomobject]@{ ServerAddresses = $script:mockDns }
}
function Set-DnsClientServerAddress {
  param($InterfaceIndex, $ServerAddresses, $ErrorAction)
  $script:mockDns = @($ServerAddresses)
  $script:mockRepaired = $true
  Write-Host "REPAIRED=$($ServerAddresses -join ',')"
}
function Clear-DnsClientCache { param($ErrorAction) }
function Get-PnpDevice {
  param($Class, $ErrorAction)
  [pscustomobject]@{ FriendlyName = 'Intel(R) PRO/1000 MT Desktop Adapter'; Status = 'OK' }
}
function Resolve-DnsName {
  param($Name, $Type, [switch]$DnsOnly, [switch]$QuickTimeout)
  if ($env:T_RESOLVE -eq 'fail' -and -not $script:mockRepaired) {
    throw 'The remote name could not be resolved'
  }
  [pscustomobject]@{ IPAddress = '185.199.108.153' }
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp) / "guest-network.ps1"
            script.write_text(
                mocks + helper + "\nInitialize-GuestNetwork\n",
                encoding="utf-8",
            )

            def run_case(resolve, dns):
                env = os.environ.copy()
                env.update(T_RESOLVE=resolve, T_DNS=dns)
                res = subprocess.run(
                    [POWERSHELL, "-NoProfile", "-NonInteractive", "-File", str(script)],
                    capture_output=True, text=True, timeout=30, env=env,
                )
                self.assertEqual(res.returncode, 0, res.stderr)
                return res.stdout

            # Positive: a working resolver is reported and left unchanged.
            healthy = run_case("ok", "10.0.2.3")
            self.assertIn("SERIAL=GASLUX_NET_RESOLVE=ok:185.199.108.153", healthy)
            self.assertNotIn("REPAIRED=10.0.2.3", healthy)
            self.assertNotIn("GASLUX_NET_DNS_REPAIRED", healthy)

            # Negative: a failing resolver is pointed at the lab slirp resolver
            # and re-tested before the product starts.
            repaired = run_case("fail", "")
            self.assertIn("SERIAL=GASLUX_NET_RESOLVE=fail:", repaired)
            self.assertIn("REPAIRED=10.0.2.3", repaired)
            self.assertIn("SERIAL=GASLUX_NET_DNS_REPAIRED=dns=10.0.2.3", repaired)
            self.assertIn("SERIAL=GASLUX_NET_RESOLVE_AFTER=ok:185.199.108.153", repaired)
