import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from auto_tests.tools import gaslux_vm_lifecycle_runner as runner

controller = runner.checkpoint_controller
boot = runner.boot_harness


@unittest.skipUnless(sys.platform.startswith("linux"), "requires Linux inode change time")
class CheckpointPreparationTests(unittest.TestCase):
    def test_hash_reuse_rejects_file_replacement_and_same_size_change(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp).resolve()
            original = directory / "original"
            original.write_bytes(b"before")
            preparation = controller.CheckpointPreparationHashes()
            with mock.patch.object(controller, "sha256_file", wraps=controller.sha256_file) as digest:
                self.assertEqual(preparation.digest(original), preparation.digest(original))
                digest.assert_called_once_with(original)
            before = original.stat()
            original.write_bytes(b"edited")
            os.utime(original, ns=(before.st_atime_ns, before.st_mtime_ns))
            with self.assertRaisesRegex(runner.HarnessError, "changed_during_preparation"):
                preparation.digest(original)

            copy = directory / "copy"
            copy.write_bytes(b"edited")
            preparation = controller.CheckpointPreparationHashes()
            preparation.digest(original)
            copy.replace(original)
            with self.assertRaisesRegex(runner.HarnessError, "changed_during_preparation"):
                preparation.digest(original)


@unittest.skipUnless(
    os.name == "posix" and all(shutil.which(name) for name in (
        "qemu-system-x86_64", "qemu-img", "qemu-io",
    )),
    "requires the existing Linux QEMU contract runner",
)
class TargetedCheckpointTests(unittest.TestCase):
    def launch_paused(self, root, disk, code, variables, name):
        endpoint = controller.QmpEndpoint(root / f"{name}.sock", root)
        cmd = runner.build_phase_qemu_command(
            overlay=disk, firmware="uefi-gpt", kvm_available=False,
            memory_mb=128, cpus=1, serial_log=root / f"{name}.log",
            ovmf_code=code, ovmf_vars_copy=variables, qmp_socket=endpoint.socket_path,
        )
        with subprocess.Popen([*cmd, "-S"], stderr=subprocess.DEVNULL) as process:
            try:
                identity = controller.read_process_identity(process.pid)
                with controller.qmp_connect(endpoint, identity) as monitor:
                    accel = controller.qmp_send(*monitor, "query-kvm")["return"]
                    self.assertFalse(accel["enabled"])
                    block = controller.qmp_send(*monitor, "query-block")["return"]
                    self.assertTrue(any(device.get("inserted", {}).get("file") == str(disk)
                                        for device in block))
                    controller.qmp_send(*monitor, "quit")
                self.assertEqual(process.wait(timeout=15), 0)
            finally:
                if process.poll() is None:
                    process.kill()
            return identity

    def test_exact_cut_reopens_in_real_qemu_and_rejects_mismatches(self):
        with tempfile.TemporaryDirectory(prefix="gltest-", dir="/tmp") as tmp:
            root = Path(tmp)
            backing = root / "base.qcow2"
            overlay = root / "overlay.qcow2"
            subprocess.run(["qemu-img", "create", "-f", "qcow2", str(backing), "64M"], check=True)
            runner.create_owned_overlay(overlay, backing)
            code = root / "code.fd"
            variables = root / "vars.fd"
            for target, candidates in ((code, boot.DEFAULT_OVMF_CODE_CANDIDATES),
                                       (variables, boot.DEFAULT_OVMF_VARS_CANDIDATES)):
                shutil.copyfile(boot.find_ovmf_file(None, candidates, target.name), target)
            identity = self.launch_paused(root, overlay, code, variables, "source")
            binding = {
                "run_id": "contract", "candidate_head": "1" * 40, "platform": "uefi-test",
                "distro": "mint", "iso_sha256": "b" * 64, "transaction_id": "a" * 32,
            }
            source = controller.sha256_file(backing)
            directory = root / "cut"
            cut = controller.capture_pre_linux_checkpoint(
                overlay=overlay, checkpoint_dir=directory, ovmf_vars=variables, ovmf_code=code,
                process=identity, transport={"qmp": {"peer_pid": identity.pid},
                                             "vnc": {"used": False}, "ssh": {"used": False}},
                source_sha256=source, allow_exited_process=True, **binding,
            )
            log = root / "source.log"
            log.write_text("test-only Windows reference", encoding="utf-8")
            inputs = {"source_sha": source, "media": {"ovmf_code": controller.sha256_file(code)}}
            token = runner.save_targeted_cut(directory, cut, inputs, log, "reference", {})
            call = {"directory": directory, "token": token, "inputs": inputs,
                    "overlay": overlay, "backing": backing, **binding}
            call["iso_sha"] = call.pop("iso_sha256")
            for changes, error in (
                ({"token": "0" * 64}, "token mismatch"),
                ({"transaction_id": "0" * 32}, "transaction changed"),
                ({"inputs": {**inputs, "cpus": 4}}, "inputs"),
                ({"candidate_head": "2" * 40}, "candidate_mismatch"),
                ({"iso_sha": "0" * 64}, "iso_mismatch"),
            ):
                with self.subTest(changes=changes):
                    with self.assertRaisesRegex(runner.HarnessError, error):
                        runner.open_targeted_cut(**{**call, **changes})

            for index in range(2):
                preparation = controller.CheckpointPreparationHashes()
                with mock.patch.object(controller, "sha256_file", wraps=controller.sha256_file) as digest:
                    verified_cut, _ = runner.open_targeted_cut(**call, preparation=preparation)
                    child = controller.create_linux_child_overlay(
                        verified_cut, root / f"child-{index}.qcow2", preparation=preparation,
                    )
                    controller.verify_linux_child_overlay(child, cut, preparation=preparation)
                for layer in cut.layers:
                    self.assertEqual(digest.call_args_list.count(mock.call(directory / layer.copy_name)), 1)
                child_vars = root / f"child-{index}.fd"
                shutil.copyfile(directory / controller.CHECKPOINT_OVMF_VARS_NAME, child_vars)
                self.launch_paused(root, child.path, code, child_vars, f"child-{index}")
                subprocess.run(
                    ["qemu-io", "-f", "qcow2", "-c", "write -P 23 0 512", str(child.path)],
                    check=True, stdout=subprocess.DEVNULL,
                )
                controller.verify_linux_child_overlay(child, cut, after_guest_writes=True)
                with self.assertRaisesRegex(runner.HarnessError, "linux_child_changed"):
                    controller.verify_linux_child_overlay(child, cut)
            runner.open_targeted_cut(**call)
            # Byte-for-byte restoration on a different runner cannot recreate
            # the source inode bound to the stopped Windows transaction.
            saved = overlay.rename(root / "retained-source.qcow2")
            shutil.copyfile(saved, overlay)
            with self.assertRaisesRegex(runner.HarnessError, "overlay_changed_after_cut"):
                runner.open_targeted_cut(**call)
            saved.replace(overlay)
            (directory / controller.CHECKPOINT_OVMF_VARS_NAME).write_bytes(b"tampered")
            with self.assertRaisesRegex(runner.HarnessError, "ovmf_changed"):
                runner.open_targeted_cut(**call)


class FirstBootSettleStartupTests(unittest.TestCase):
    class _FakeConsole:
        def __init__(self, script):
            self.script = list(script)
            self.buf = bytearray()
            self.sent = []

        def read_until(self, markers, *, timeout_s):
            if not self.script:
                raise TimeoutError("script exhausted")
            chunk, raise_timeout = self.script.pop(0)
            if raise_timeout:
                raise TimeoutError("simulated timeout")
            self.buf.extend(chunk)
            for marker in markers:
                if marker in chunk:
                    return marker
            raise TimeoutError("marker not found in chunk")

        def sendline(self, line):
            self.sent.append(line)

    def test_firstboot_settle_rearmed_grants_one_bounded_boot2_window(self):
        run_id = "settle-test-1"
        console = self._FakeConsole([
            (b"GASLUX_FIRSTBOOT_SETTLE=rearmed\r\n", False),
            (f"GASLUX_FIRSTBOOT_SETTLE=settled\r\nGASLUX_COLLECTOR_WAIT=baseline:{run_id}\r\n".encode(), False),
            (b"GASLUX_SHUTDOWN_REQUEST=baseline\r\n", False),
        ])
        settled = []
        ready = []
        runner.request_windows_collector_phase(
            console, "baseline", run_id, timeout_s=60.0, startup_timeout_s=10.0,
            on_ready=lambda phase, last: ready.append((phase, last)),
            on_settle=settled.append,
        )
        self.assertEqual(settled, ["windows_firstboot_settle_rearmed"])
        self.assertEqual(ready, [("windows_collector_ready", "collector_run_and_phase_matched")])
        self.assertEqual(console.sent, [f"GASLUX_COLLECTOR_REQUEST=baseline:{run_id}"])

    def test_firstboot_settle_still_times_out_if_boot2_stalls(self):
        console = self._FakeConsole([
            (b"GASLUX_FIRSTBOOT_SETTLE=rearmed\r\n", False),
            (b"", True),
        ])
        settled = []
        ready = []
        with self.assertRaises(runner.WindowsCollectorStartupTimeout):
            runner.request_windows_collector_phase(
                console, "baseline", "settle-test-2", timeout_s=60.0, startup_timeout_s=10.0,
                on_ready=lambda phase, last: ready.append((phase, last)),
                on_settle=settled.append,
            )
        self.assertEqual(settled, ["windows_firstboot_settle_rearmed"])
        self.assertEqual(ready, [])

    def test_servicing_heartbeats_keep_startup_alive_until_ready(self):
        run_id = "svc-progress-1"
        console = self._FakeConsole([
            (b"GASLUX_REBOOT_DIAG=wait_servicing=active procs=TiWorker,TrustedInstaller\r\n", False),
            (b"GASLUX_REBOOT_DIAG=wait_servicing=active procs=TrustedInstaller\r\n", False),
            (f"GASLUX_REBOOT_DIAG=wait_servicing=clear\r\nGASLUX_COLLECTOR_WAIT=baseline:{run_id}\r\n".encode(), False),
            (b"GASLUX_SHUTDOWN_REQUEST=baseline\r\n", False),
        ])
        heartbeats = []
        ready = []
        runner.request_windows_collector_phase(
            console, "baseline", run_id, timeout_s=60.0, startup_timeout_s=10.0,
            on_ready=lambda phase, last: ready.append((phase, last)),
            on_servicing=heartbeats.append,
        )
        self.assertEqual(heartbeats, ["windows_servicing_heartbeat:1", "windows_servicing_heartbeat:2"])
        self.assertEqual(ready, [("windows_collector_ready", "collector_run_and_phase_matched")])
        self.assertEqual(console.sent, [f"GASLUX_COLLECTOR_REQUEST=baseline:{run_id}"])

    def test_servicing_heartbeats_fail_closed_when_missing_or_stalled(self):
        console = self._FakeConsole([
            (b"GASLUX_REBOOT_DIAG=wait_servicing=active procs=TiWorker\r\n", False),
            (b"", True),
        ])
        heartbeats = []
        with self.assertRaises(runner.WindowsCollectorStartupTimeout):
            runner.request_windows_collector_phase(
                console, "baseline", "svc-stall-1", timeout_s=60.0, startup_timeout_s=10.0,
                on_servicing=heartbeats.append,
            )
        self.assertEqual(heartbeats, ["windows_servicing_heartbeat:1"])

    def test_servicing_heartbeats_fail_closed_when_limit_exceeded(self):
        hb = b"GASLUX_REBOOT_DIAG=wait_servicing=active procs=TiWorker,TrustedInstaller\r\n"
        console = self._FakeConsole([(hb, False), (hb, False), (hb, False)])
        with self.assertRaises(runner.WindowsCollectorStartupTimeout):
            runner.request_windows_collector_phase(
                console, "baseline", "svc-limit-1", timeout_s=60.0, startup_timeout_s=10.0,
                max_servicing_heartbeats=2,
            )

    def test_servicing_heartbeats_reject_malformed_line(self):
        console = self._FakeConsole([
            (b"GASLUX_REBOOT_DIAG=wait_servicing=active procs=evil.exe\r\n", False),
        ])
        with self.assertRaisesRegex(runner.HarnessError, "Malformed Windows servicing heartbeat"):
            runner.request_windows_collector_phase(
                console, "baseline", "svc-bad-1", timeout_s=60.0, startup_timeout_s=10.0,
            )

    def test_collector_error_during_servicing_fails_immediately(self):
        console = self._FakeConsole([
            (b"GASLUX_REBOOT_DIAG=wait_servicing=active procs=TiWorker\r\n", False),
            (b"GASLUX_COLLECTOR_ERROR=baseline/host_phase_request\r\n", False),
        ])
        with self.assertRaisesRegex(runner.HarnessError, "failed or deferred"):
            runner.request_windows_collector_phase(
                console, "baseline", "svc-err-1", timeout_s=60.0, startup_timeout_s=10.0,
            )

    def test_repeated_firstboot_settle_rearmed_is_rejected(self):
        console = self._FakeConsole([
            (b"GASLUX_FIRSTBOOT_SETTLE=rearmed\r\n", False),
            (b"GASLUX_FIRSTBOOT_SETTLE=rearmed\r\n", False),
            (b"GASLUX_COLLECTOR_WAIT=baseline:settle-repeat-1\r\n", False),
        ])
        settled = []
        with self.assertRaisesRegex(runner.HarnessError, "Repeated Windows first-boot settle"):
            runner.request_windows_collector_phase(
                console, "baseline", "settle-repeat-1", timeout_s=60.0, startup_timeout_s=10.0,
                on_settle=settled.append,
            )
        self.assertEqual(settled, ["windows_firstboot_settle_rearmed"])
        self.assertEqual(console.sent, [])

    def test_shutdown_marker_preceding_host_request_is_rejected(self):
        run_id = "stale-shutdown-1"
        console = self._FakeConsole([
            (
                f"GASLUX_SHUTDOWN_REQUEST=baseline\r\nGASLUX_COLLECTOR_WAIT=baseline:{run_id}\r\n".encode(),
                False,
            ),
        ])
        with self.assertRaisesRegex(runner.HarnessError, "preceded host request"):
            runner.request_windows_collector_phase(
                console, "baseline", run_id, timeout_s=60.0, startup_timeout_s=10.0,
            )
        self.assertEqual(console.sent, [])

    def test_real_serial_console_cursor_fragmented_stale_dup_and_mixed(self):
        class _DummyPipe:
            def fileno(self):
                return 42

        class _DummyProc:
            def __init__(self):
                self.stdout = _DummyPipe()
                self.stdin = self
                self.sent = bytearray()

            def poll(self):
                return None

            def write(self, data):
                self.sent.extend(data)

            def flush(self):
                pass

        run_id = "real-cursor-1"
        # Feed fragmented chunks mixing a stale marker before start_offset,
        # split servicing heartbeat, duplicated heartbeat, ready marker, and shutdown.
        chunks = [
            b"GASLUX_REBOOT_DIAG=wait_servicing=active procs=TiWor",
            b"ker,TrustedInstaller\r\nGASLUX_REBOOT_DIAG=wait_servicing=",
            b"active procs=TrustedInstaller\r\n",
            f"GASLUX_COLLECTOR_WAIT=baseline:{run_id[:5]}".encode(),
            f"{run_id[5:]}\r\n".encode(),
            b"GASLUX_SHUTDOWN_REQU",
            b"EST=baseline\r\n",
        ]
        chunk_iter = iter(chunks)

        def fake_select(rlist, wlist, xlist, timeout):
            return (rlist, [], [])

        def fake_read(fd, n):
            return next(chunk_iter, b"")

        proc = _DummyProc()
        with tempfile.TemporaryDirectory() as td:
            log_path = Path(td) / "serial.log"
            console = runner.SerialConsole(proc, log_path)
            try:
                heartbeats = []
                with mock.patch.object(runner.select, "select", side_effect=fake_select), \
                        mock.patch.object(runner.os, "read", side_effect=fake_read):
                    runner.request_windows_collector_phase(
                        console, "baseline", run_id,
                        timeout_s=60.0, startup_timeout_s=10.0,
                        max_servicing_heartbeats=2,
                        on_servicing=heartbeats.append,
                    )
                self.assertEqual(
                    heartbeats,
                    ["windows_servicing_heartbeat:1", "windows_servicing_heartbeat:2"],
                )
                self.assertIn(
                    f"GASLUX_COLLECTOR_REQUEST=baseline:{run_id}\n".encode(),
                    bytes(proc.sent),
                )
            finally:
                console.close()

    def test_real_serial_console_read_until_after_skips_stale_and_dup(self):
        class _DummyPipe:
            def fileno(self):
                return 43

        class _DummyProc:
            def __init__(self):
                self.stdout = _DummyPipe()
                self.stdin = None

            def poll(self):
                return None

        chunks = [
            b"MARKER=one\r\nMARKER=one\r\nMARKER=two\r\n",
        ]
        chunk_iter = iter(chunks)
        with tempfile.TemporaryDirectory() as td:
            console = runner.SerialConsole(_DummyProc(), Path(td) / "s.log")
            try:
                with mock.patch.object(runner.select, "select", side_effect=lambda r, w, x, t: (r, [], [])), \
                        mock.patch.object(runner.os, "read", side_effect=lambda fd, n: next(chunk_iter, b"")):
                    m1, off1 = console.read_until_after((b"MARKER=one", b"MARKER=two"), start_offset=0, timeout_s=5.0)
                    m2, off2 = console.read_until_after((b"MARKER=one", b"MARKER=two"), start_offset=off1, timeout_s=5.0)
                    m3, off3 = console.read_until_after((b"MARKER=one", b"MARKER=two"), start_offset=off2, timeout_s=5.0)
                self.assertEqual((m1, m2, m3), (b"MARKER=one", b"MARKER=one", b"MARKER=two"))
                self.assertLess(off1, off2)
                self.assertLess(off2, off3)
            finally:
                console.close()

    def test_normal_startup_without_servicing_succeeds(self):
        run_id = "normal-1"
        console = self._FakeConsole([
            (f"GASLUX_COLLECTOR_WAIT=baseline:{run_id}\r\n".encode(), False),
            (b"GASLUX_SHUTDOWN_REQUEST=baseline\r\n", False),
        ])
        heartbeats = []
        settled = []
        runner.request_windows_collector_phase(
            console, "baseline", run_id, timeout_s=60.0, startup_timeout_s=10.0,
            on_settle=settled.append,
            on_servicing=heartbeats.append,
        )
        self.assertEqual(heartbeats, [])
        self.assertEqual(settled, [])
        self.assertEqual(console.sent, [f"GASLUX_COLLECTOR_REQUEST=baseline:{run_id}"])

    def test_cursor_console_does_not_rematch_previous_servicing_heartbeat(self):
        class _CursorConsole:
            def __init__(self, initial: bytes):
                self.buf = bytearray(initial)
                self.sent = []

            def read_until_after(self, patterns, *, start_offset=0, timeout_s=0):
                best_idx = -1
                best_pat = b""
                for pat in patterns:
                    idx = self.buf.find(pat, start_offset)
                    if idx != -1 and (best_idx == -1 or idx < best_idx):
                        best_idx = idx
                        best_pat = pat
                if best_idx != -1:
                    return best_pat, best_idx + len(best_pat)
                raise TimeoutError("no new token")

            def sendline(self, line):
                self.sent.append(line)
                if line.startswith("GASLUX_COLLECTOR_REQUEST=baseline:"):
                    self.buf.extend(b"GASLUX_SHUTDOWN_REQUEST=baseline\r\n")

        run_id = "cursor-1"
        payload = (
            b"GASLUX_REBOOT_DIAG=wait_servicing=active procs=TiWorker,TrustedInstaller\r\n"
            + f"GASLUX_COLLECTOR_WAIT=baseline:{run_id}\r\n".encode()
        )
        console = _CursorConsole(payload)
        heartbeats = []
        runner.request_windows_collector_phase(
            console, "baseline", run_id, timeout_s=60.0, startup_timeout_s=10.0,
            max_servicing_heartbeats=1,
            on_servicing=heartbeats.append,
        )
        self.assertEqual(heartbeats, ["windows_servicing_heartbeat:1"])
        self.assertEqual(console.sent, [f"GASLUX_COLLECTOR_REQUEST=baseline:{run_id}"])

    def test_servicing_hard_cap_prevents_unbounded_extension(self):
        console = self._FakeConsole([
            (b"GASLUX_REBOOT_DIAG=wait_servicing=active procs=TiWorker\r\n", False),
<<<<<<< origin/main
            (b"", True),
        ])
        now = 100.0
        read = console.read_until

        def timed_read(markers, *, timeout_s):
            nonlocal now
            now += 9.0 if now == 100.0 else timeout_s
            return read(markers, timeout_s=timeout_s)

        with mock.patch.object(runner.time, "monotonic", side_effect=lambda: now), \
                mock.patch.object(console, "read_until", side_effect=timed_read) as serial_read:
=======
        ])
        with mock.patch.object(runner.time, "monotonic", side_effect=[100.0, 100.0, 115.0, 115.0]):
>>>>>>> HEAD
            with self.assertRaises(runner.WindowsCollectorStartupTimeout) as ctx:
                runner.request_windows_collector_phase(
                    console, "baseline", "svc-cap-1",
                    timeout_s=12.0, startup_timeout_s=10.0, servicing_budget_s=5.0,
                    qmp_reset_probe=lambda: 2,
                )
<<<<<<< origin/main
        self.assertEqual([call.kwargs["timeout_s"] for call in serial_read.call_args_list], [10.0, 3.0])
        self.assertEqual(now, 112.0)
=======
>>>>>>> HEAD
        self.assertIn("servicing_heartbeats=1", str(ctx.exception))
        self.assertIn("serial_bytes=", str(ctx.exception))
        self.assertIn("qmp_resets=2", str(ctx.exception))

    def test_servicing_extension_survives_single_reboot_within_budget(self):
        run_id = "svc-reboot-1"
        console = self._FakeConsole([
            (b"GASLUX_REBOOT_DIAG=wait_servicing=active procs=TiWorker,TrustedInstaller\r\n", False),
            (f"GASLUX_COLLECTOR_WAIT=baseline:{run_id}\r\n".encode(), False),
            (b"GASLUX_SHUTDOWN_REQUEST=baseline\r\n", False),
        ])
        heartbeats = []
        # Heartbeat arrives at t=100; next token arrives at t=220 (120s reboot),
        # inside servicing_extension_s=180.0 and servicing_budget_s=360.0.
        clock = iter([100.0, 100.0, 100.0, 100.0, 220.0, 220.0, 220.0, 220.0])
        with mock.patch.object(runner.time, "monotonic", side_effect=lambda: next(clock, 220.0)):
            runner.request_windows_collector_phase(
                console, "baseline", run_id,
                timeout_s=600.0, startup_timeout_s=100.0,
                on_servicing=heartbeats.append,
            )
        self.assertEqual(heartbeats, ["windows_servicing_heartbeat:1"])
        self.assertEqual(console.sent, [f"GASLUX_COLLECTOR_REQUEST=baseline:{run_id}"])

