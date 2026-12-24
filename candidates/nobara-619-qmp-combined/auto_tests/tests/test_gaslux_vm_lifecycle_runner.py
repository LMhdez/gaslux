#!/usr/bin/env python3
"""Offline unit tests for auto_tests/tools/gaslux_vm_lifecycle_runner.py."""
from __future__ import annotations

import hashlib
import io
import json
from contextlib import ExitStack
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

    def test_offline_audit_requires_clean_exit_and_blocks_handoff_on_failure(self):
        for clean, requested in ((False, True), (True, False), (True, True)):
            with self.subTest(clean=clean, requested=requested), tempfile.TemporaryDirectory() as tmp:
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
                    log.write_text("GASLUX_WIN_READY\n" + request + "".join(
                        f"GASLUX_INTEGRITY_{key}={'a'*64}\n" for key in ("ESP", "WINRE", "DATA")))
                    proc = mock.Mock()
                    proc.poll.side_effect = [None, 0]
                    proc.returncode = 0
                    return proc

                def shutdown(*args):
                    events.append("shutdown")
                    if not clean:
                        raise runner.HarnessError("timeout")
                    return {"event": "SHUTDOWN", "data": {"guest": True, "reason": "guest-shutdown"}}

                def inspect(*args):
                    events.append("offline")
                    raise runner.HarnessError("missing BCD")

                with mock.patch.object(runner.subprocess, "Popen", start), \
                     mock.patch.object(runner, "windows_monitor"), \
                     mock.patch.object(runner, "confirm_windows_shutdown", shutdown), \
                     mock.patch.object(runner, "offline_bcd", inspect):
                    receipt = runner.run_lifecycle(args)
                self.assertEqual(events, ["shutdown", "offline"] if clean and requested else ["shutdown"])
                first = receipt["phases"][0]
                self.assertTrue(first["guest_boot_verified"])
                self.assertEqual(first["guest_shutdown_event_verified"], clean and requested)
                self.assertFalse(first["verified"])
                self.assertFalse(receipt["full_lifecycle_verified"])
                self.assertFalse(any(row["executed"] for row in receipt["phases"][1:]))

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
            return runner.confirm_windows_shutdown(proc, monitor)

        for stream in (
            b"", event("RESET") + clean, event("POWERDOWN"),
            event("SUSPEND"), event("SUSPEND_DISK"), event("WAKEUP"),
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
        self.assertLessEqual(proc.wait.call_args.kwargs["timeout"], 90)
        proc.wait.return_value = -15
        with self.assertRaises(runner.HarnessError):
            confirm(clean)
        proc.wait.side_effect = subprocess.TimeoutExpired("qemu", 90)
        with self.assertRaises(subprocess.TimeoutExpired):
            confirm(clean)

    def test_noninteractive_linux_requests_qmp_shutdown_before_confirmation(self):
        proc = mock.Mock()
        monitor = mock.Mock()
        calls = []
        monitor.execute.side_effect = lambda *args, **kwargs: calls.append("powerdown")

        def confirm(actual_proc, actual_monitor):
            self.assertIs(actual_proc, proc)
            self.assertIs(actual_monitor, monitor)
            calls.append("confirm")
            return {"event": "SHUTDOWN"}

        with mock.patch.object(runner, "confirm_guest_shutdown", side_effect=confirm):
            result = runner.request_and_confirm_linux_shutdown(proc, monitor)

        self.assertEqual(result, {"event": "SHUTDOWN"})
        self.assertEqual(calls, ["powerdown", "confirm"])
        self.assertEqual(
            monitor.execute.call_args.args,
            ("system_powerdown", "gaslux-system-powerdown"),
        )

        monitor.execute.side_effect = runner.HarnessError("QMP rejected powerdown")
        with mock.patch.object(runner, "confirm_guest_shutdown") as confirm_mock:
            with self.assertRaises(runner.HarnessError):
                runner.request_and_confirm_linux_shutdown(proc, monitor)
        confirm_mock.assert_not_called()

    def test_qmp_command_correlates_response_and_preserves_interleaved_events(self):
        event = {"event": "STOP", "data": {}}
        response = {"return": {}, "id": "gaslux-system-powerdown"}
        reader = io.BytesIO(
            (json.dumps(event) + "\n" + json.dumps(response) + "\n").encode()
        )
        sock = mock.Mock()
        monitor = runner.QmpMonitor(sock, reader)

        self.assertEqual(
            monitor.execute("system_powerdown", "gaslux-system-powerdown", timeout=1.0),
            {},
        )
        self.assertEqual(monitor.read_event(1.0), event)
        sent = json.loads(sock.sendall.call_args.args[0])
        self.assertEqual(sent["execute"], "system_powerdown")
        self.assertEqual(sent["id"], "gaslux-system-powerdown")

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

    def test_live_efi_disk_guardrail_and_no_bootindex_mixing(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            overlay = root / "overlay.qcow2"
            iso = root / "mint.iso"
            live_efi = root / "live.img"
            with self.assertRaisesRegex(runner.HarnessError, "native installed boot"):
                runner.build_phase_qemu_command(
                    overlay=overlay,
                    firmware="uefi-gpt",
                    kvm_available=False,
                    memory_mb=1024,
                    cpus=1,
                    serial_log=root / "s.log",
                    ovmf_code=root / "CODE.fd",
                    ovmf_vars_copy=root / "VARS.fd",
                    iso_path=iso,
                    live_efi_disk=live_efi,
                    boot_from_cdrom=False,
                )
            cmd = runner.build_phase_qemu_command(
                overlay=overlay,
                firmware="uefi-gpt",
                kvm_available=False,
                memory_mb=1024,
                cpus=1,
                serial_log=root / "s.log",
                ovmf_code=root / "CODE.fd",
                ovmf_vars_copy=root / "VARS.fd",
                iso_path=iso,
                live_efi_disk=live_efi,
                boot_from_cdrom=True,
                serial_stdio=True,
            )
            self.assertNotIn("-boot", cmd)
            self.assertIn("stdio", cmd)
            self.assertTrue(any("id=liveefi" in c for c in cmd))
            self.assertTrue(any("bootindex=1" in c and "liveefi" in c for c in cmd))
            self.assertTrue(any("bootindex=2" in c and "installiso" in c for c in cmd))
            self.assertTrue(any("bootindex=3" in c and "osdisk" in c for c in cmd))

        cfg = runner.build_live_boot_grub_cfg(
            "mint",
            kernel="casper/vmlinuz",
            initrd="casper/initrd.lz",
            boot_args="boot=casper live-media-path=/casper",
        )
        self.assertIn("set timeout=0", cfg)
        self.assertIn("console=ttyS0,115200n8", cfg)
        self.assertIn("search --no-floppy --file --set=source /casper/vmlinuz", cfg)

    def test_select_boot_entry_number_deterministic_and_fail_closed(self):
        efi = (
            "BootCurrent: 0002\n"
            "BootOrder: 0002,0001,0000\n"
            "Boot0000* UEFI Misc Device\n"
            "Boot0001* Windows Boot Manager\tHD(1,GPT,aaa)/File(\\EFI\\Microsoft\\Boot\\bootmgfw.efi)\n"
            "Boot0002* Libertix\tHD(1,GPT,aaa)/File(\\EFI\\Libertix\\shimx64.efi)\n"
        )
        self.assertEqual(runner.select_boot_entry_number(efi, "Windows Boot Manager"), "0001")
        self.assertEqual(runner.select_boot_entry_number(efi, "Libertix"), "0002")
        with self.assertRaises(runner.HarnessError):
            runner.select_boot_entry_number(efi, "Missing Entry")
        with self.assertRaises(runner.HarnessError):
            runner.select_boot_entry_number(efi, "")
        dup_efi = efi + "Boot0003* Windows Boot Manager\tHD(2,GPT,bbb)\n"
        with self.assertRaisesRegex(runner.HarnessError, "found 2"):
            runner.select_boot_entry_number(dup_efi, "Windows Boot Manager")

    def test_parse_transaction_ledger_positive_and_negative(self):
        recovery_id = "b" * 32
        valid = json.dumps({
            "schemaVersion": 1,
            "planId": "a" * 32,
            "status": "completed",
            "phase": "completed",
            "completedSteps": ["windows.preflight-verified", "linux.completed"],
            "failure": None,
            "recoveryRunId": recovery_id,
        })
        parsed = runner.parse_transaction_ledger(
            valid, expected_recovery_run_id=recovery_id
        )
        self.assertEqual(parsed["status"], "completed")

        for label, bad in (
            ("invalid_json", "{not-json"),
            ("not_object", "[]"),
            ("incomplete_status", json.dumps({"planId": "a" * 32, "status": "running", "phase": "completed", "completedSteps": ["a"], "recoveryRunId": recovery_id})),
            ("incomplete_phase", json.dumps({"planId": "a" * 32, "status": "completed", "phase": "live", "completedSteps": ["a"], "recoveryRunId": recovery_id})),
            ("has_failure", json.dumps({"planId": "a" * 32, "status": "completed", "phase": "completed", "completedSteps": ["a"], "failure": {"msg": "boom"}, "recoveryRunId": recovery_id})),
            ("empty_steps", json.dumps({"planId": "a" * 32, "status": "completed", "phase": "completed", "completedSteps": [], "recoveryRunId": recovery_id})),
            ("wrong_run_id", valid),
            ("missing_run_id", json.dumps({
                "planId": "a" * 32,
                "status": "completed",
                "phase": "completed",
                "completedSteps": ["windows.preflight-verified"],
            })),
        ):
            with self.subTest(label=label):
                with self.assertRaises(runner.HarnessError):
                    runner.parse_transaction_ledger(
                        bad,
                        expected_recovery_run_id=(
                            "c" * 32 if label == "wrong_run_id" else recovery_id
                        ),
                    )

    def test_interactive_install_requires_a_valid_reported_transaction_ledger(self):
        recovery_id = "b" * 32
        with self.assertRaisesRegex(runner.HarnessError, "without reporting a transaction ledger"):
            runner.parse_interactive_install_report(
                "GASLUX_INSTALLER_RC=0\n",
                expected_recovery_run_id=recovery_id,
            )

        incomplete = json.dumps(
            {
                "planId": "a" * 32,
                "status": "running",
                "phase": "completed",
                "completedSteps": ["windows.preflight-verified"],
                "failure": None,
                "recoveryRunId": recovery_id,
            }
        )
        with self.assertRaisesRegex(runner.HarnessError, "Incomplete installation ledger"):
            runner.parse_interactive_install_report(
                f"GASLUX_INSTALLER_RC=0\nGASLUX_LEDGER_JSON={incomplete}\n",
                expected_recovery_run_id=recovery_id,
            )

        complete = json.dumps(
            {
                "planId": "a" * 32,
                "status": "completed",
                "phase": "completed",
                "completedSteps": ["windows.preflight-verified", "linux.completed"],
                "failure": None,
                "recoveryRunId": recovery_id,
            }
        )
        report = runner.parse_interactive_install_report(
            f"GASLUX_INSTALLER_RC=0\nGASLUX_LEDGER_JSON={complete}\n",
            expected_recovery_run_id=recovery_id,
        )
        self.assertEqual(report["installer_exit_code"], "0")
        self.assertEqual(report["ledger_status"], "completed")
        self.assertEqual(report["ledger_recovery_run_id_binding"], "verified")

        unbound = json.loads(complete)
        unbound.pop("recoveryRunId")
        with self.assertRaisesRegex(runner.HarnessError, "no recoveryRunId"):
            runner.parse_interactive_install_report(
                f"GASLUX_INSTALLER_RC=0\nGASLUX_LEDGER_JSON={json.dumps(unbound)}\n",
                expected_recovery_run_id=recovery_id,
            )

        with self.assertRaisesRegex(runner.HarnessError, "expected recoveryRunId"):
            runner.parse_interactive_install_report(
                "GASLUX_INSTALLER_RC=0\n",
                expected_recovery_run_id="12345-1",
            )

    def test_lifecycle_skips_install_without_trusted_recovery_id(self):
        args = runner.parse_args(
            [
                "--overlay", "auto_tests/unbound-install-test.qcow2",
                "--firmware", "bios-mbr",
                "--distro", "mint",
                "--evidence-dir", "auto_tests",
                "--receipt", "auto_tests/unbound-install-receipt.json",
                "--persist-overlay",
                "--interactive-linux",
                "--force-tcg",
            ]
        )
        temp_context = mock.MagicMock()
        temp_context.__enter__.return_value = "auto_tests"
        integrity = {field: False for field in runner.guest_seed.INTEGRITY_FIELDS}
        popen = mock.Mock()
        patches = (
            mock.patch.object(
                runner, "LIFECYCLE_PHASES",
                (runner.LifecyclePhase(
                    "linux_install_handoff", (), requires_iso=False, interactive_markers=()
                ),),
            ),
            mock.patch.object(runner.boot_harness, "validate_compatibility"),
            mock.patch.object(runner, "validate_regular_file_path"),
            mock.patch.object(runner, "build_phase_qemu_command", return_value=["qemu"]),
            mock.patch.object(runner.subprocess, "Popen", new=popen),
            mock.patch.object(runner.tempfile, "TemporaryDirectory", return_value=temp_context),
            mock.patch.object(runner.Path, "mkdir"),
            mock.patch.object(runner.Path, "unlink"),
            mock.patch.object(runner.Path, "is_file", return_value=False),
            mock.patch.object(runner.Path, "read_text", return_value=""),
            mock.patch.object(runner.Path, "write_text"),
            mock.patch.object(
                runner.guest_seed, "verify_windows_integrity_pair",
                return_value=(integrity, {}, {}),
            ),
            mock.patch.object(runner.guest_seed, "verify_windows_geometry", return_value=(False, [])),
        )
        with ExitStack() as stack:
            for patcher in patches:
                stack.enter_context(patcher)
            receipt = runner.run_lifecycle(args)

        self.assertFalse(popen.called)
        install_phase = receipt["phases"][0]
        self.assertFalse(install_phase["executed"])
        self.assertFalse(install_phase["verified"])
        self.assertEqual(install_phase["skip_reason"], "trusted_recovery_run_id_unavailable")
        self.assertFalse(receipt["full_lifecycle_verified"])

    def test_run_id_is_validated_and_shell_values_are_quoted(self):
        self.assertEqual(runner.validate_run_id("12345-1"), "12345-1")
        self.assertEqual(
            runner.shell_assignment("GASLUX_PKG_AFTER", "2; echo injected"),
            "GASLUX_PKG_AFTER='2; echo injected'",
        )
        for run_id in (
            "bad;id",
            "$(touch marker)",
            "bad`id",
            "bad id",
            " 12345-1",
        ):
            with self.subTest(run_id=run_id):
                with self.assertRaisesRegex(runner.HarnessError, "--run-id"):
                    runner.validate_run_id(run_id)

        args = runner.parse_args(
            [
                "--overlay", "auto_tests/invalid-run-id.qcow2",
                "--firmware", "bios-mbr",
                "--distro", "mint",
                "--evidence-dir", "auto_tests",
                "--receipt", "auto_tests/invalid-run-id-receipt.json",
                "--dry-run",
            ]
        )
        args.run_id = "run;touch"
        with mock.patch.object(runner.boot_harness, "validate_compatibility"):
            with self.assertRaisesRegex(runner.HarnessError, "--run-id"):
                runner.run_lifecycle(args)

    def test_linux_login_username_rejects_control_characters_before_serial_input(self):
        self.assertEqual(runner.validate_linux_username("gaslux"), "gaslux")
        for username in ("gaslux\nGASLUX_INSTALL_OK", "gaslux\r", "gaslux\x00"):
            with self.subTest(username=repr(username)):
                with self.assertRaisesRegex(runner.HarnessError, "--linux-user"):
                    runner.validate_linux_username(username)

        console = mock.Mock()
        with self.assertRaisesRegex(runner.HarnessError, "--linux-user"):
            runner._drive_linux_phase(
                phase_name="installed_linux_boot",
                console=console,
                distro="mint",
                run_id="12345-1",
                linux_user="gaslux\nGASLUX_INSTALL_OK",
                linux_password="",
                timeout_s=1,
            )
        console.read_until.assert_not_called()

        args = runner.parse_args(
            [
                "--overlay", "auto_tests/invalid-login-user.qcow2",
                "--firmware", "bios-mbr",
                "--distro", "mint",
                "--evidence-dir", "auto_tests",
                "--receipt", "auto_tests/invalid-login-user-receipt.json",
                "--dry-run",
            ]
        )
        args.linux_user = "gaslux\nGASLUX_INSTALL_OK"
        with self.assertRaisesRegex(runner.HarnessError, "--linux-user"):
            runner.run_lifecycle(args)

    def test_rollback_driver_uses_only_bound_recovery_id(self):
        console = mock.Mock()
        console.log_path = Path("auto_tests/rollback-driver-serial.log")
        console.read_until.return_value = b"# "
        console.drain.return_value = b""
        expected_id = "a" * 32
        workflow_id = "12345-9"
        with (
            mock.patch.object(runner.guest_seed, "expected_os_release_id", return_value="mint"),
            mock.patch.object(
                runner.guest_seed,
                "parse_kv_markers",
                return_value=(
                    {
                        "GASLUX_ROLLBACK_RC": "0",
                        "GASLUX_EFI_REMOVED": "1",
                        "GASLUX_WIN_ENTRY_OK": "1",
                    },
                    [],
                ),
            ),
            mock.patch.object(runner.Path, "read_text", return_value=""),
        ):
            result = runner._drive_linux_phase(
                phase_name="uninstall_and_rollback",
                console=console,
                distro="mint",
                run_id=workflow_id,
                expected_recovery_run_id=expected_id,
                linux_user="gaslux",
                linux_password="",
                timeout_s=1,
            )

        self.assertEqual(result["rollback_exit_code"], "0")
        rollback_command = console.sendline.call_args.args[0]
        self.assertIn(f"--recovery-run-id {expected_id}", rollback_command)
        self.assertIn(f"RECOVERY_RUN_ID={expected_id}", rollback_command)
        self.assertNotIn(workflow_id, rollback_command)

        with self.assertRaisesRegex(runner.HarnessError, "trusted expected recoveryRunId"):
            runner._drive_linux_phase(
                phase_name="uninstall_and_rollback",
                console=console,
                distro="mint",
                run_id=workflow_id,
                linux_user="gaslux",
                linux_password="",
                timeout_s=1,
            )

    def test_lifecycle_skips_rollback_without_trusted_recovery_id(self):
        args = runner.parse_args(
            [
                "--overlay", "auto_tests/unbound-rollback-test.qcow2",
                "--firmware", "bios-mbr",
                "--distro", "mint",
                "--evidence-dir", "auto_tests",
                "--receipt", "auto_tests/unbound-rollback-receipt.json",
                "--persist-overlay",
                "--interactive-linux",
                "--force-tcg",
            ]
        )
        temp_context = mock.MagicMock()
        temp_context.__enter__.return_value = "auto_tests"
        popen = mock.Mock()
        patches = (
            mock.patch.object(
                runner, "LIFECYCLE_PHASES",
                (runner.LifecyclePhase(
                    "uninstall_and_rollback", (), interactive_markers=()
                ),),
            ),
            mock.patch.object(runner.boot_harness, "validate_compatibility"),
            mock.patch.object(runner, "validate_regular_file_path"),
            mock.patch.object(runner, "build_phase_qemu_command", return_value=["qemu"]),
            mock.patch.object(runner.subprocess, "Popen", new=popen),
            mock.patch.object(runner.tempfile, "TemporaryDirectory", return_value=temp_context),
            mock.patch.object(runner.Path, "mkdir"),
            mock.patch.object(runner.Path, "unlink"),
            mock.patch.object(runner.Path, "is_file", return_value=False),
            mock.patch.object(runner.Path, "read_text", return_value=""),
            mock.patch.object(runner.Path, "write_text"),
        )
        with ExitStack() as stack:
            for patcher in patches:
                stack.enter_context(patcher)
            receipt = runner.run_lifecycle(args)

        self.assertFalse(popen.called)
        rollback_phase = receipt["phases"][0]
        self.assertFalse(rollback_phase["executed"])
        self.assertFalse(rollback_phase["verified"])
        self.assertEqual(
            rollback_phase["skip_reason"],
            "trusted_recovery_run_id_unavailable",
        )
        self.assertFalse(
            receipt["rollback_driver_evidence"]["expected_recovery_run_id_supplied"]
        )
        self.assertFalse(receipt["full_lifecycle_verified"])

    def test_post_uninstall_windows_failure_invalidates_rollback_phase(self):
        phase_result = {
            "phase": "uninstall_and_rollback",
            "verified": True,
            "failure_diagnosis": "ok",
        }
        runner.invalidate_rollback_phase_after_windows_failure(
            phase_result,
            {"verified": False, "error": "post-uninstall boot timed out"},
        )
        self.assertFalse(phase_result["verified"])
        self.assertEqual(
            phase_result["failure_diagnosis"],
            "post_uninstall_windows_verification_failed",
        )

    def test_run_lifecycle_marks_driver_only_rollback_incomplete_after_windows_failure(self):
        args = runner.parse_args(
            [
                "--overlay", "auto_tests/rollback-driver-test.qcow2",
                "--firmware", "bios-mbr",
                "--distro", "mint",
                "--evidence-dir", "auto_tests",
                "--receipt", "auto_tests/rollback-driver-test-receipt.json",
                "--persist-overlay",
                "--interactive-linux",
                "--force-tcg",
            ]
        )
        stderr = mock.MagicMock()
        stderr.seek.return_value = 0
        stderr.read.return_value = b""
        stderr_context = mock.MagicMock()
        stderr_context.__enter__.return_value = stderr
        temp_context = mock.MagicMock()
        temp_context.__enter__.return_value = "auto_tests"
        monitor_context = mock.MagicMock()
        monitor_context.__enter__.return_value = mock.Mock()
        process = mock.Mock(returncode=0)
        integrity = {field: False for field in runner.guest_seed.INTEGRITY_FIELDS}
        receipt_writes = []

        def capture_receipt_write(path, text, *args, **kwargs):
            if path.name == "rollback-driver-test-receipt.json":
                receipt_writes.append(text)
            return len(text)

        patches = (
            mock.patch.object(
                runner, "LIFECYCLE_PHASES",
                (runner.LifecyclePhase("uninstall_and_rollback", (), interactive_markers=()),),
            ),
            mock.patch.object(
                runner, "resolve_trusted_recovery_run_id", return_value="b" * 32
            ),
            mock.patch.object(runner.boot_harness, "validate_compatibility"),
            mock.patch.object(runner, "validate_regular_file_path"),
            mock.patch.object(runner, "build_phase_qemu_command", return_value=["qemu"]),
            mock.patch.object(runner.subprocess, "Popen", return_value=process),
            mock.patch.object(runner, "SerialConsole", return_value=mock.Mock()),
            mock.patch.object(runner, "windows_monitor", return_value=monitor_context),
            mock.patch.object(runner, "collect_phase_marker_evidence", return_value=((), True, [], [])),
            mock.patch.object(
                runner, "_drive_linux_phase",
                return_value={"rollback_exit_code": "0", "efi_removed": True, "win_entry_ok": True},
            ),
            mock.patch.object(runner, "confirm_guest_shutdown", return_value={"event": "SHUTDOWN"}),
            mock.patch.object(runner, "confirm_windows_shutdown", return_value={"event": "SHUTDOWN"}),
            mock.patch.object(
                runner, "wait_for_serial_markers",
                return_value=(True, ["GASLUX_WINDOWS_UNINSTALL_OK"], []),
            ),
            mock.patch.object(runner.guest_seed, "parse_windows_integrity_markers", return_value={}),
            mock.patch.object(runner, "_terminate_process"),
            mock.patch.object(runner.tempfile, "TemporaryDirectory", return_value=temp_context),
            mock.patch.object(runner.tempfile, "TemporaryFile", return_value=stderr_context),
            mock.patch.object(runner.Path, "mkdir"),
            mock.patch.object(runner.Path, "unlink"),
            mock.patch.object(runner.Path, "is_file", return_value=False),
            mock.patch.object(runner.Path, "read_text", return_value=""),
            mock.patch.object(runner.Path, "write_text", new=capture_receipt_write),
            mock.patch.object(
                runner.guest_seed, "verify_windows_integrity_pair",
                return_value=(integrity, {}, {}),
            ),
            mock.patch.object(runner.guest_seed, "verify_windows_geometry", return_value=(False, [])),
        )
        with ExitStack() as stack:
            for patcher in patches:
                stack.enter_context(patcher)
            receipt = runner.run_lifecycle(args)

        rollback_phase = receipt["phases"][0]
        self.assertFalse(rollback_phase["verified"])
        self.assertEqual(
            rollback_phase["failure_diagnosis"],
            "post_uninstall_windows_verification_failed",
        )
        self.assertTrue(receipt["rollback_driver_evidence"]["driver_checks_verified"])
        self.assertTrue(
            receipt["rollback_driver_evidence"]["expected_recovery_run_id_supplied"]
        )
        self.assertNotIn("b" * 32, json.dumps(receipt))
        self.assertFalse(receipt["rollback_end_to_end_verified"])
        self.assertFalse(receipt["full_lifecycle_verified"])
        self.assertEqual(
            receipt["post_uninstall_windows_boot"]["error"],
            "KeyError: 'esp'",
        )
        self.assertEqual(len(receipt_writes), 1)
        persisted_receipt = json.loads(receipt_writes[0])
        self.assertFalse(persisted_receipt["phases"][0]["verified"])
        self.assertEqual(
            persisted_receipt["post_uninstall_windows_boot"]["error"],
            "KeyError: 'esp'",
        )

    def test_confirm_guest_shutdown_handles_reset_and_forced_exit(self):
        def evt(name, **data):
            return (json.dumps({"event": name, "data": data}) + "\n").encode()

        def monitor(stream):
            return runner.QmpMonitor(mock.Mock(), io.BytesIO(stream))

        proc = mock.Mock()
        proc.wait.return_value = 0
        # Expected RESET succeeds when expect_reset=True.
        self.assertEqual(
            runner.confirm_guest_shutdown(proc, monitor(evt("RESET")), expect_reset=True),
            {"event": "RESET", "data": {}},
        )
        # Unexpected RESET fails closed when expect_reset=False.
        with self.assertRaises(runner.HarnessError):
            runner.confirm_guest_shutdown(proc, monitor(evt("RESET")), expect_reset=False)
        # SIGKILL (-9) after SHUTDOWN fails closed.
        proc.wait.return_value = -9
        with self.assertRaises(runner.HarnessError):
            runner.confirm_guest_shutdown(
                proc, monitor(evt("SHUTDOWN", guest=True, reason="guest-shutdown"))
            )

    def test_qmp_screendump_returns_status(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "fail.ppm"
            out.write_bytes(b"P6")
            monitor = mock.Mock()
            monitor.execute.return_value = {}
            ok = runner.qmp_screendump(monitor, out)
            self.assertTrue(ok)
            monitor.execute.side_effect = runner.HarnessError("screendump failed")
            fail = runner.qmp_screendump(monitor, out)
            self.assertFalse(fail)
            monitor.execute.side_effect = TimeoutError("QMP disconnected")
            disc = runner.qmp_screendump(monitor, out)
            self.assertFalse(disc)

    def test_wait_for_serial_markers_ignores_echoed_commands(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "serial.log"
            log.write_text(
                "root@vm:~# GASLUX_INSTALL_OK\n"
                "echo GASLUX_INSTALL_OK\n"
                "printf GASLUX_INSTALL_OK\n",
                encoding="utf-8",
            )
            ok, matched, missing = runner.wait_for_serial_markers(
                log, ("GASLUX_INSTALL_OK",), timeout_seconds=0
            )
            self.assertFalse(ok)
            self.assertEqual(matched, [])
            self.assertEqual(missing, ["GASLUX_INSTALL_OK"])

    def test_interactive_phase_markers_come_from_log_not_host_scripted_defaults(self):
        phases = {phase.name: phase for phase in runner.LIFECYCLE_PHASES}
        log = mock.Mock()
        log.is_file.return_value = True
        log.exists.return_value = True
        log.read_text.side_effect = [
            "GASLUX_INSTALL_OK\nGASLUX_ROLLBACK_DONE\n",
            "GASLUX_INSTALL_OK\nGASLUX_ROLLBACK_DONE\n",
            "GASLUX_INSTALL_OK\nGASLUX_ROLLBACK_DONE\n",
            "GASLUX_LINUX_BOOT_OK\n",
        ]

        install = runner.collect_phase_marker_evidence(
            log,
            phases["linux_install_handoff"],
            interactive_linux=True,
            timeout_seconds=0,
        )
        self.assertEqual(install, ((), True, [], []))
        self.assertEqual(
            phases["linux_install_handoff"].default_markers,
            ("GASLUX_INSTALL_OK",),
        )

        no_log = mock.Mock()
        no_log.is_file.return_value = False
        self.assertEqual(
            runner.collect_phase_marker_evidence(
                no_log,
                phases["linux_install_handoff"],
                interactive_linux=True,
                timeout_seconds=0,
            ),
            ((), False, [], ["serial_log_missing"]),
        )

        rollback = runner.collect_phase_marker_evidence(
            log,
            phases["uninstall_and_rollback"],
            interactive_linux=True,
            timeout_seconds=0,
        )
        self.assertEqual(rollback, ((), True, [], []))
        self.assertEqual(phases["uninstall_and_rollback"].default_markers, ())
        self.assertTrue(runner.phase_requires_interactive_driver(
            phases["uninstall_and_rollback"], interactive_linux=False
        ))
        self.assertFalse(runner.phase_requires_interactive_driver(
            phases["uninstall_and_rollback"], interactive_linux=True
        ))

        linux_boot = runner.collect_phase_marker_evidence(
            log,
            phases["installed_linux_boot"],
            interactive_linux=True,
            timeout_seconds=0,
        )
        self.assertEqual(
            linux_boot,
            (("GASLUX_LINUX_BOOT_OK",), False, [], ["GASLUX_LINUX_BOOT_OK"]),
        )
        linux_boot = runner.collect_phase_marker_evidence(
            log,
            phases["installed_linux_boot"],
            interactive_linux=True,
            timeout_seconds=0,
        )
        self.assertEqual(
            linux_boot,
            (("GASLUX_LINUX_BOOT_OK",), True, ["GASLUX_LINUX_BOOT_OK"], []),
        )

    def test_package_update_command_selection(self):
        self.assertIn("dnf -y upgrade", runner._package_update_command("nobara"))
        self.assertIn("apt-get -y --only-upgrade install", runner._package_update_command("mint"))
        self.assertIn("apt-get -y --only-upgrade install", runner._package_update_command("zorin"))
        with self.assertRaises(runner.HarnessError):
            runner._package_update_command("unknown-distro")

    def test_lifecycle_workflow_p0_contracts_extended(self):
        wf_path = Path(__file__).resolve().parents[2] / ".github" / "workflows" / "gaslux-agent-lifecycle-research.yml"
        text = wf_path.read_text(encoding="utf-8")
        lifecycle_section = text.split("\n  full-installed-lifecycle:\n", 1)[1]
        self.assertIn("--run-id ", lifecycle_section)
        self.assertIn("--interactive-linux", lifecycle_section)
        self.assertIn(".windows_geometry_verified == true", lifecycle_section)
        self.assertIn(".update_evidence.verified == true", lifecycle_section)
        self.assertIn(".post_uninstall_windows_verified == true", lifecycle_section)
        self.assertIn("all(.phases[]; .executed == true and .verified == true)", lifecycle_section)


if __name__ == "__main__":
    unittest.main()
