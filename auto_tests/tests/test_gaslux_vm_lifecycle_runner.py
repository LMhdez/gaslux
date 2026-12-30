#!/usr/bin/env python3
"""Offline unit tests for auto_tests/tools/gaslux_vm_lifecycle_runner.py."""
from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
import unittest
from unittest import mock

from auto_tests.tools import gaslux_vm_lifecycle_runner as runner


class VmLifecycleRunnerTests(unittest.TestCase):
    @unittest.skipUnless(
        shutil.which("qemu-system-x86_64") and shutil.which("qemu-img"),
        "QEMU device realization requires qemu-system-x86_64 and qemu-img",
    )
    def test_seed_disk_realizes_with_disposable_snapshot_on_q35_and_pc(self):
        boot = runner.boot_harness
        code = boot.find_ovmf_file(None, boot.DEFAULT_OVMF_CODE_CANDIDATES, "OVMF_CODE")
        vars_template = boot.find_ovmf_file(None, boot.DEFAULT_OVMF_VARS_CANDIDATES, "OVMF_VARS")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            os_disk = root / "os.qcow2"
            subprocess.run(
                ["qemu-img", "create", "-q", "-f", "qcow2", str(os_disk), "16M"], check=True,
            )
            seed = root / "seed.img"
            seed.write_bytes(b"gaslux seed fixture".ljust(512, b"\0"))
            seed.chmod(0o444)
            seed_digest = boot.sha256_file(seed)

            for firmware in ("uefi-gpt", "bios-mbr"):
                with self.subTest(firmware=firmware):
                    vars_copy = root / "vars.fd"
                    shutil.copyfile(vars_template, vars_copy)
                    sock = root / f"{firmware}.sock"
                    cmd = runner.build_phase_qemu_command(
                        overlay=os_disk, firmware=firmware, kvm_available=False,
                        memory_mb=128, cpus=1, serial_log=root / "serial.log",
                        ovmf_code=code, ovmf_vars_copy=vars_copy,
                        qmp_socket=sock, seed_disk=seed,
                    )
                    with subprocess.Popen(
                        [*cmd, "-S", "-nic", "none"], stdout=subprocess.DEVNULL,
                        stderr=subprocess.PIPE, text=True,
                    ) as proc:
                        try:
                            deadline = time.monotonic() + 10
                            while (
                                not sock.is_socket()
                                and proc.poll() is None
                                and time.monotonic() < deadline
                            ):
                                time.sleep(0.05)
                            if proc.poll() is not None:
                                self.fail(proc.communicate()[1])
                            self.assertTrue(sock.is_socket(), "QEMU did not open its QMP socket")
                            _, devices = boot.qmp_send(sock, [{"execute": "query-block"}])
                            disks = [row["inserted"] for row in devices["return"] if "inserted" in row]
                            seed_layers = [disk for disk in disks if disk.get("backing_file") == str(seed)]
                            self.assertEqual(len(seed_layers), 1, disks)
                            self.assertEqual(seed_layers[0]["drv"], "qcow2")
                            self.assertFalse(seed_layers[0]["ro"])
                        finally:
                            if proc.poll() is None:
                                proc.kill()
                            proc.communicate(timeout=10)
                    self.assertEqual(boot.sha256_file(seed), seed_digest)

    def test_rejects_bazzite_bios_mbr(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            rc = runner.main(
                [
                    "--overlay",
                    str(tmp_path / "overlay.qcow2"),
                    "--firmware",
                    "bios-mbr",
                    "--distro",
                    "bazzite",
                    "--evidence-dir",
                    str(tmp_path / "ev"),
                    "--receipt",
                    str(tmp_path / "receipt.json"),
                    "--dry-run",
                ]
            )
            self.assertEqual(rc, 2)

    def test_rejects_block_devices_for_overlay_iso_and_seed(self):
        with self.assertRaises(runner.HarnessError):
            runner.validate_regular_file_path(Path("/dev/nvme0n1"), "overlay", must_exist=False)
        with self.assertRaises(runner.HarnessError):
            runner.validate_regular_file_path(Path("/dev/sr0"), "iso", must_exist=False)
        with self.assertRaises(runner.HarnessError):
            runner.validate_regular_file_path(Path("/dev/vda"), "seed_disk", must_exist=False)

    def test_dry_run_builds_all_six_phases_and_stays_unverified(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            receipt_path = tmp_path / "receipt.json"
            rc = runner.main(
                [
                    "--overlay",
                    str(tmp_path / "overlay.qcow2"),
                    "--firmware",
                    "uefi-gpt",
                    "--distro",
                    "q4os",
                    "--iso",
                    str(tmp_path / "q4os.iso"),
                    "--seed-disk",
                    str(tmp_path / "seed.img"),
                    "--evidence-dir",
                    str(tmp_path / "ev"),
                    "--receipt",
                    str(receipt_path),
                    "--persist-overlay",
                    "--force-tcg",
                    "--dry-run",
                ]
            )
            self.assertEqual(rc, 0)
            receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
            self.assertEqual(receipt["schema"], "gaslux-vm-lifecycle-receipt-v1")
            self.assertEqual(receipt["status"], "dry_run_validated")
            self.assertFalse(receipt["full_lifecycle_verified"])
            self.assertFalse(receipt["physical_disk_touched"])
            self.assertFalse(receipt["release_eligible"])
            phases = {row["phase"]: row for row in receipt["phases"]}
            self.assertEqual(
                list(phases),
                [
                    "base_windows_boot",
                    "linux_install_handoff",
                    "installed_linux_boot",
                    "windows_return_boot",
                    "update_and_reboot",
                    "uninstall_and_rollback",
                ],
            )
            self.assertTrue(all(not row["verified"] for row in receipt["phases"]))
            handoff_cmd = phases["linux_install_handoff"]["qemu_command"]
            self.assertNotIn("-snapshot", handoff_cmd)
            self.assertNotIn("-no-reboot", handoff_cmd)
            self.assertIn("max", handoff_cmd)
            self.assertEqual(receipt["qemu_cpu_model"], "max")
            self.assertEqual(
                receipt["windows_integrity_verified"],
                {"esp": False, "bcd": False, "winre": False, "windows_data": False},
            )
            self.assertTrue(any("media=cdrom,readonly=on" in part for part in handoff_cmd))
            self.assertTrue(any("bootindex=1" in part for part in handoff_cmd))
            self.assertTrue(any("ide-hd,drive=seeddisk,bus=ide.2" in part for part in handoff_cmd))
            self.assertTrue(any("id=seeddisk" in part and "snapshot=on" in part for part in handoff_cmd))
            self.assertFalse(any("if=virtio" in part for part in handoff_cmd))

    def test_candidate_head_and_base_sha_binding(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            receipt_path = tmp_path / "receipt.json"
            head = "a" * 40
            base = "b" * 40
            rc = runner.main(
                [
                    "--overlay",
                    str(tmp_path / "overlay.qcow2"),
                    "--firmware",
                    "uefi-gpt",
                    "--distro",
                    "mint",
                    "--candidate-head",
                    head,
                    "--base-sha",
                    base,
                    "--evidence-dir",
                    str(tmp_path / "ev"),
                    "--receipt",
                    str(receipt_path),
                    "--dry-run",
                ]
            )
            self.assertEqual(rc, 0)
            receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
            self.assertEqual(receipt["candidate_head"], head)
            self.assertEqual(receipt["base_sha"], base)

            bad_rc = runner.main(
                [
                    "--overlay",
                    str(tmp_path / "overlay.qcow2"),
                    "--firmware",
                    "uefi-gpt",
                    "--distro",
                    "mint",
                    "--candidate-head",
                    "not-a-sha",
                    "--evidence-dir",
                    str(tmp_path / "ev"),
                    "--receipt",
                    str(receipt_path),
                    "--dry-run",
                ]
            )
            self.assertEqual(bad_rc, 2)

    def test_verify_iso_sha256_accepts_exact_and_rejects_mismatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            iso = Path(tmp) / "test.iso"
            iso.write_bytes(b"gaslux-iso-fixture")
            digest = hashlib.sha256(b"gaslux-iso-fixture").hexdigest()
            self.assertEqual(runner.verify_iso_sha256(iso, digest), digest)
            with self.assertRaises(runner.HarnessError):
                runner.verify_iso_sha256(iso, "0" * 64)

    def test_wait_for_serial_markers_requires_all_markers(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "serial.log"
            log.write_text("booting...\nGASLUX_WIN_READY\n", encoding="utf-8")
            ok, matched, missing = runner.wait_for_serial_markers(
                log, ("GASLUX_WIN_READY",), timeout_seconds=0.05
            )
            self.assertTrue(ok)
            self.assertEqual(matched, ["GASLUX_WIN_READY"])
            self.assertEqual(missing, [])

            ok2, matched2, missing2 = runner.wait_for_serial_markers(
                log, ("GASLUX_WIN_READY", "GASLUX_INSTALL_OK"), timeout_seconds=0.05
            )
            self.assertFalse(ok2)
            self.assertEqual(matched2, ["GASLUX_WIN_READY"])
            self.assertEqual(missing2, ["GASLUX_INSTALL_OK"])

    def test_windows_readiness_requires_exact_marker_and_unambiguous_guest_hashes(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "serial.log"
            hashes = "".join(
                f"GASLUX_INTEGRITY_{name}={'a' * 64}\n"
                for name in ("ESP", "WINRE", "DATA")
            )
            for contents, expected in (
                ("echo GASLUX_WIN_READY\n" + hashes, False),
                ("GASLUX_WIN_READY\n", False),
                ("GASLUX_WIN_READY\n" + hashes + f"GASLUX_INTEGRITY_ESP={'b' * 64}\n", False),
                ("GASLUX_WIN_READY\n" + hashes, True),
            ):
                with self.subTest(expected=expected, contents=contents):
                    log.write_text(contents, encoding="utf-8")
                    ready, _, _ = runner.wait_for_serial_markers(
                        log, ("GASLUX_WIN_READY",), timeout_seconds=0, require_windows_integrity=True
                    )
                    self.assertIs(ready, expected)

    def test_format_vm_marker_requires_full_verification(self):
        with self.assertRaises(runner.HarnessError):
            runner.format_vm_marker(
                distro="q4os",
                platform="windows10-uefi-gpt",
                head="a" * 40,
                base="b" * 40,
                run_id=123,
                artifact_id=456,
                sha256_digest="c" * 64,
                full_lifecycle_verified=False,
            )
        marker = runner.format_vm_marker(
            distro="q4os",
            platform="windows10-uefi-gpt",
            head="a" * 40,
            base="b" * 40,
            run_id=123,
            artifact_id=456,
            sha256_digest="c" * 64,
            full_lifecycle_verified=True,
        )
        self.assertTrue(marker.startswith("GASLUX-VM-V1 distro=q4os platform=windows10-uefi-gpt "))

    def test_collector_error_is_terminal_even_with_complete_markers(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "serial"
            log.write_text("GASLUX_COLLECTOR_ERROR=baseline/bcd\nGASLUX_WIN_READY\n" +
                           "".join(f"GASLUX_INTEGRITY_{key}={'a'*64}\n"
                                   for key in ("ESP", "BCD", "WINRE", "DATA")))
            ok, _, missing = runner.wait_for_serial_markers(
                log, ("GASLUX_WIN_READY",), timeout_seconds=0, require_windows_integrity=True)
            self.assertFalse(ok)
            self.assertEqual(missing, ["windows_collector_failed"])

    def test_offline_audit_requires_guest_shutdown_event_and_blocks_handoff_on_failure(self):
        for shutdown_confirmed, requested in ((False, True), (True, False), (True, True)):
            with self.subTest(shutdown_confirmed=shutdown_confirmed, requested=requested), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                disk = root / "overlay.qcow2"
                disk.touch()
                args = runner.parse_args([
                    "--overlay", str(disk), "--persist-overlay", "--force-tcg",
                    "--firmware", "uefi-gpt", "--distro", "mint",
                    "--ovmf-code", str(disk), "--ovmf-vars", str(disk),
                    "--evidence-dir", tmp, "--receipt", str(root / "receipt.json"),
                ])
                events = []

                def start(*args, **kwargs):
                    log = root / "base_windows_boot-serial.log"
                    request = "GASLUX_SHUTDOWN_REQUEST=baseline\n" if requested else ""
                    log.write_text(
                        "GASLUX_WIN_READY\n" + request + "".join(
                            f"GASLUX_INTEGRITY_{key}={'a'*64}\n"
                            for key in ("ESP", "WINRE", "DATA")
                        )
                    )
                    proc = mock.Mock()
                    proc.poll.side_effect = [None, 0]
                    proc.returncode = 0
                    return proc

                def shutdown(*args):
                    events.append("shutdown")
                    if not shutdown_confirmed:
                        raise runner.HarnessError("timeout")
                    return {"event": "SHUTDOWN", "data": {"guest": True, "reason": "guest-shutdown"}}

                def inspect(*args):
                    events.append("offline")
                    raise runner.HarnessError("missing BCD")

                with mock.patch.object(runner.subprocess, "Popen", start), \
                     mock.patch.object(runner, "qmp_monitor"), \
                     mock.patch.object(runner, "confirm_guest_shutdown", shutdown), \
                     mock.patch.object(runner, "offline_bcd", inspect):
                    receipt = runner.run_lifecycle(args)
                self.assertEqual(events, ["shutdown", "offline"] if shutdown_confirmed and requested else ["shutdown"])
                first = receipt["phases"][0]
                self.assertTrue(first["guest_boot_verified"])
                self.assertEqual(first["guest_shutdown_event_verified"], shutdown_confirmed and requested)
                self.assertFalse(first["verified"])
                self.assertFalse(receipt["full_lifecycle_verified"])
                self.assertFalse(any(row["executed"] for row in receipt["phases"][1:]))

    def test_linux_phase_requires_guest_shutdown_event_before_verification(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            overlay = root / "overlay.qcow2"
            overlay.touch()
            args = runner.parse_args([
                "--overlay", str(overlay), "--persist-overlay", "--force-tcg",
                "--firmware", "bios-mbr", "--distro", "mint",
                "--evidence-dir", str(root / "evidence"),
                "--receipt", str(root / "receipt.json"),
            ])
            phase = runner.LifecyclePhase("installed_linux_boot", ("GASLUX_LINUX_BOOT_OK",))
            event = {"event": "SHUTDOWN", "data": {"guest": True, "reason": "guest-shutdown"}}

            scenarios = (
                ("guest shutdown event", False, event, True),
                ("shutdown timeout", False, TimeoutError("no shutdown"), False),
                ("QMP rejection after interleaved shutdown event", True, None, False),
            )
            for label, command_rejected, shutdown_result, verified in scenarios:
                with self.subTest(scenario=label):
                    proc = mock.Mock()
                    proc.poll.return_value = None
                    proc.returncode = 0
                    monitor = mock.Mock()
                    if command_rejected:
                        interleaved_shutdown = json.dumps(event).encode() + b"\n"
                        rejected_response = json.dumps({
                            "error": {"class": "GenericError", "desc": "rejected"},
                            "id": "gaslux-system-powerdown",
                        }).encode() + b"\n"
                        monitor = runner.QmpMonitor(
                            mock.Mock(), io.BytesIO(interleaved_shutdown + rejected_response)
                        )
                    execute = mock.Mock(wraps=monitor.execute)
                    monitor.execute = execute

                    def confirm(*_args):
                        if isinstance(shutdown_result, Exception):
                            raise shutdown_result
                        proc.poll.return_value = 0
                        return shutdown_result

                    with mock.patch.object(runner, "LIFECYCLE_PHASES", (phase,)), \
                         mock.patch.object(runner, "build_phase_qemu_command", return_value=["qemu"]), \
                         mock.patch.object(runner.subprocess, "Popen", return_value=proc), \
                         mock.patch.object(
                             runner, "wait_for_serial_markers",
                             return_value=(True, ["GASLUX_LINUX_BOOT_OK"], []),
                         ), \
                         mock.patch.object(runner, "qmp_monitor") as qmp_monitor, \
                         mock.patch.object(runner, "confirm_guest_shutdown", side_effect=confirm) as confirm_shutdown:
                        qmp_monitor.return_value.__enter__.return_value = monitor
                        receipt = runner.run_lifecycle(args)

                    result = receipt["phases"][0]
                    self.assertEqual(result["verified"], verified)
                    self.assertEqual(result["guest_shutdown_event_verified"], verified)
                    if command_rejected:
                        self.assertIn("guest_shutdown_event", result["missing_markers"])
                        self.assertEqual(monitor.pending_events, [event])
                    execute.assert_called_once_with(
                        "system_powerdown", "gaslux-system-powerdown", timeout=15.0
                    )
                    if verified:
                        proc.terminate.assert_not_called()
                    else:
                        proc.terminate.assert_called_once()
                    self.assertEqual(confirm_shutdown.called, not command_rejected)

    def test_qmp_command_buffers_interleaved_guest_events_and_matches_response_id(self):
        shutdown = json.dumps({
            "event": "SHUTDOWN",
            "data": {"guest": True, "reason": "guest-shutdown"},
        }).encode() + b"\n"
        response = json.dumps({"return": {}, "id": "gaslux-powerdown"}).encode() + b"\n"
        sock = mock.Mock()
        monitor = runner.QmpMonitor(sock, io.BytesIO(shutdown + response))

        self.assertEqual(
            monitor.execute("system_powerdown", "gaslux-powerdown", timeout=15), {}
        )
        self.assertEqual(monitor.read_event(15), json.loads(shutdown))
        sock.sendall.assert_called_once()

    def test_qmp_error_does_not_consume_interleaved_shutdown_event(self):
        shutdown = json.dumps({
            "event": "SHUTDOWN",
            "data": {"guest": True, "reason": "guest-shutdown"},
        }).encode() + b"\n"
        error = json.dumps({
            "error": {"class": "GenericError", "desc": "rejected"},
            "id": "gaslux-powerdown",
        }).encode() + b"\n"
        monitor = runner.QmpMonitor(mock.Mock(), io.BytesIO(shutdown + error))

        with self.assertRaisesRegex(runner.HarnessError, "command.*failed"):
            monitor.execute("system_powerdown", "gaslux-powerdown", timeout=15)
        self.assertEqual(monitor.read_event(15), json.loads(shutdown))

    def test_offline_bcd_uses_only_original_readonly_esp(self):
        module = mock.Mock()
        guest = module.GuestFS.return_value
        guest.list_devices.return_value = ["/dev/sda"]
        guest.list_partitions.return_value = ["/dev/sda1"]
        guest.part_get_gpt_type.return_value = "C12A7328-F81F-11D2-BA4B-00A0C93EC93B"
        guest.case_sensitive_path.side_effect = lambda path: path
        guest.filesize.return_value = 8192
        guest.pread.return_value = b"regf"
        guest.checksum.side_effect = ["a"*64, "b"*64, "c"*64]
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict("sys.modules", guestfs=module):
            disk = Path(tmp) / "overlay.qcow2"
            disk.touch()
            self.assertEqual(runner.offline_bcd(disk, "a"*64), "b"*64)
            guest.add_drive_opts.assert_called_once_with(str(disk), format="qcow2", readonly=True)
            guest.mount_ro.assert_called_once_with("/dev/sda1", "/")
            guest.checksum.assert_called_with("sha256", "/EFI/Microsoft/Boot/BCD")
            with self.assertRaisesRegex(runner.HarnessError, "differs"):
                runner.offline_bcd(disk, "a"*64)
            guest.list_partitions.return_value = ["/dev/sda1", "/dev/sda2"]
            with self.assertRaisesRegex(runner.HarnessError, "one offline ESP"):
                runner.offline_bcd(disk, "a"*64)
            self.assertEqual(guest.close.call_count, 3)

    def test_qmp_requires_guest_shutdown_and_normal_exit(self):
        def event(name, **data):
            return (json.dumps({"event": name, "data": data}) + "\n").encode()

        clean = event("SHUTDOWN", guest=True, reason="guest-shutdown")
        proc = mock.Mock()
        proc.wait.return_value = 0

        def confirm(stream):
            monitor = runner.QmpMonitor(mock.Mock(), io.BytesIO(stream))
            return runner.confirm_guest_shutdown(proc, monitor)

        for stream in (
            b"", event("RESET") + clean, event("POWERDOWN"),
            event("SUSPEND") + clean, event("SUSPEND_DISK") + clean, event("WAKEUP") + clean,
            event("SHUTDOWN", guest=False, reason="host-signal"),
            event("SHUTDOWN", guest=False, reason="host-qmp-quit"),
            event("SHUTDOWN", guest=True, reason="guest-reset"),
            event("SHUTDOWN", guest=False, reason="guest-shutdown"),
            event("SHUTDOWN", guest=True),
        ):
            with self.subTest(stream=stream), self.assertRaises(runner.HarnessError):
                confirm(stream)
        proc.wait.assert_not_called()
        self.assertEqual(confirm(event("STOP") + clean), json.loads(clean))
        self.assertEqual(confirm(event("POWERDOWN") + clean), json.loads(clean))
        proc.wait.return_value = 0
        queued_monitor = runner.QmpMonitor(mock.Mock(), io.BytesIO(b""))
        queued_monitor.pending_events.append(json.loads(clean))
        self.assertEqual(runner.confirm_guest_shutdown(proc, queued_monitor), json.loads(clean))
        self.assertLessEqual(proc.wait.call_args.kwargs["timeout"], 90)
        proc.wait.return_value = -15
        with self.assertRaises(runner.HarnessError):
            confirm(clean)
        proc.wait.side_effect = subprocess.TimeoutExpired("qemu", 90)
        with self.assertRaises(subprocess.TimeoutExpired):
            confirm(clean)

    def test_lifecycle_workflow_p0_contracts(self):
        import re

        wf_path = Path(__file__).resolve().parents[2] / ".github" / "workflows" / "gaslux-agent-lifecycle-research.yml"
        text = wf_path.read_text(encoding="utf-8")
        lines = [line.strip() for line in text.splitlines()]
        self.assertFalse(
            any(re.match(r"^if:\s.*secrets\.", line) for line in lines),
            "secrets context is invalid in GitHub Actions if: conditions",
        )
        lifecycle_section = text.split("\n  full-installed-lifecycle:\n", 1)[1]
        self.assertIn("ref: main", lifecycle_section)
        self.assertNotIn("github.event.pull_request.head.sha", lifecycle_section)
        self.assertIn("steps.probe.outputs.use_tailscale == 'true'", lifecycle_section)
        self.assertIn("--iso ", lifecycle_section)
        self.assertIn("--iso-sha256 ", lifecycle_section)
        self.assertIn("release-config.json", lifecycle_section)
        # Ensure the runner invocation step itself does not receive media or R2 secrets.
        runner_step = lifecycle_section.split(
            "      - name: Download pinned Linux ISO and run disposable QEMU 6-phase lifecycle harness (no media secrets)\n",
            1,
        )[1].split("      - name: Clean up disposable VM workspace\n", 1)[0]
        self.assertNotIn("secrets.", runner_step)
        self.assertIn('virt-customize --no-network --format qcow2 -a "$OVERLAY_IMG"', runner_step)
        self.assertIn("--firstboot-command", runner_step)
        self.assertIn("-Phase baseline -ScheduleReturn -ShutdownAfterCollection", runner_step)
        collector = runner.guest_seed.WINDOWS_COLLECTOR_PS1
        self.assertIn("New-ScheduledTaskTrigger -AtStartup", collector)
        self.assertIn("-Phase return", collector)
        self.assertLess(collector.index("Register-ScheduledTask"), collector.index("GASLUX_WIN_READY"))


if __name__ == "__main__":
    unittest.main()
