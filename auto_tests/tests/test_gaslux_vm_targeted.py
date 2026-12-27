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

