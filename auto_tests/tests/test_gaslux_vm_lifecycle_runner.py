#!/usr/bin/env python3
"""Offline unit tests for auto_tests/tools/gaslux_vm_lifecycle_runner.py."""
from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import socket
from contextlib import ExitStack
from pathlib import Path
import shlex
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest import mock
import uuid

from auto_tests.tools import gaslux_vm_lifecycle_runner as runner


class VmLifecycleRunnerTests(unittest.TestCase):
    def test_windows_identity_requires_phase_binding_offline_agreement_and_platform(self):
        def serial(build="26100", edition="Enterprise", *, phase="baseline", run_id="run-123"):
            claim = {"phase": phase, "runId": run_id, "build": build,
                     "edition": edition, "productType": 1}
            payload = base64.b64encode(json.dumps(claim).encode()).decode()
            ready = runner.guest_seed.WINDOWS_PHASE_MARKERS[phase]
            return (f"GASLUX_COLLECTOR_START={phase}\nGASLUX_RUN_ID={run_id}\n"
                    f"GASLUX_COLLECTOR_WAIT={phase}:{run_id}\n"
                    f"GASLUX_WINDOWS_IDENTITY_V1={payload}\n{ready}\n")

        with mock.patch.object(runner, "offline_windows_identity",
                               return_value={"build": "26100", "edition": "Enterprise"}) as offline:
            identity = runner.verify_windows_identity(
                serial(), Path("unused"), platform="windows11-uefi-gpt",
                run_id="run-123", phase="baseline",
            )
            self.assertEqual(identity, {"build": "26100", "edition": "Enterprise"})
            for text, platform, phase, baseline in (
                (serial(), "windows10-uefi-gpt", "baseline", None),
                (serial(build="19045"), "windows11-uefi-gpt", "baseline", None),
                (serial(edition="Professional"), "windows11-uefi-gpt", "baseline", None),
                (serial(run_id="old-run"), "windows11-uefi-gpt", "baseline", None),
                (serial() + serial(), "windows11-uefi-gpt", "baseline", None),
                (serial().replace("GASLUX_RUN_ID=run-123\n",
                                  "GASLUX_RUN_ID=run-123\nGASLUX_RUN_ID=old-run\n"),
                 "windows11-uefi-gpt", "baseline", None),
                (serial().replace("GASLUX_WIN_READY\n",
                                  "GASLUX_WINDOWS_RETURN_OK\nGASLUX_WIN_READY\n"),
                 "windows11-uefi-gpt", "baseline", None),
                (serial().replace("GASLUX_COLLECTOR_WAIT=baseline:run-123\n", ""),
                 "windows11-uefi-gpt", "baseline", None),
                (serial(phase="return"), "windows11-uefi-gpt", "return",
                 {"build": "26100", "edition": "Professional"}),
                (serial(phase="return"), "windows11-uefi-gpt", "return", None),
            ):
                with self.subTest(text=text, platform=platform, phase=phase, baseline=baseline), \
                     self.assertRaises(runner.HarnessError):
                    runner.verify_windows_identity(
                        text, Path("unused"), platform=platform, run_id="run-123",
                        phase=phase, baseline=baseline,
                    )
            self.assertGreater(offline.call_count, 1)
        with mock.patch.object(runner, "offline_windows_identity",
                               return_value={"build": "19045", "edition": "Professional"}):
            base = runner.verify_windows_identity(
                serial(build="19045", edition="Professional"), Path("unused"),
                platform="windows10-uefi-gpt", run_id="run-123", phase="baseline",
            )
            returned = runner.verify_windows_identity(
                serial(build="19045", edition="Professional", phase="return"), Path("unused"),
                platform="windows10-uefi-gpt", run_id="run-123", phase="return", baseline=base,
            )
            self.assertEqual(returned, base)

    def test_identity_preconditions_reject_before_qemu(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            overlay = root / "overlay.qcow2"
            overlay.touch()
            args = runner.parse_args([
                "--overlay", str(overlay), "--firmware", "uefi-gpt", "--distro", "mint",
                "--evidence-dir", tmp, "--receipt", str(root / "receipt.json"),
            ])
            for platform, coordinated, backing in (
                (None, True, str(overlay)), ("windows11-uefi-gpt", False, str(overlay)),
                ("windows11-uefi-gpt", True, None), ("windows10-bios-mbr", True, str(overlay)),
            ):
                with self.subTest(platform=platform, coordinated=coordinated, backing=backing), \
                     mock.patch.object(runner.subprocess, "Popen") as spawn:
                    args.platform = platform
                    args.coordinate_windows_collector = coordinated
                    args.owned_backing_image = backing
                    with self.assertRaises(runner.HarnessError):
                        runner.run_lifecycle(args)
                    spawn.assert_not_called()
                    self.assertFalse((root / "receipt.json").exists())

    def test_offline_windows_identity_reads_owned_guest_registry_readonly(self):
        guest = mock.Mock()
        guest.inspect_os.return_value = ["/dev/sda3"]
        guest.inspect_get_type.return_value = "windows"
        guest.inspect_get_windows_systemroot.return_value = "/Windows"
        guest.case_sensitive_path.side_effect = lambda value: value
        guest.hivex_root.return_value = 1
        guest.hivex_node_get_child.return_value = 2
        handles = {"CurrentBuildNumber": 3, "EditionID": 4, "ProductType": 5, "Current": 6}
        guest.hivex_node_get_value.side_effect = lambda node, key: handles[key]
        guest.hivex_value_string.side_effect = lambda value: {
            3: "26100", 4: "Enterprise", 5: "WinNT",
        }[value]
        guest.hivex_value_type.side_effect = lambda value: 4 if value == 6 else 1
        guest.hivex_value_value.return_value = b"\x01\x00\x00\x00"
        module = mock.Mock()
        module.GuestFS.return_value = guest
        with tempfile.TemporaryDirectory() as tmp, \
             mock.patch.dict(sys.modules, {"guestfs": module}):
            overlay = Path(tmp) / "disk.qcow2"
            overlay.touch()
            self.assertEqual(runner.offline_windows_identity(overlay),
                             {"build": "26100", "edition": "Enterprise"})
            guest.add_drive_opts.assert_called_once_with(
                str(overlay), format="qcow2", readonly=True
            )
            guest.mount_ro.assert_called_once_with("/dev/sda3", "/")
            self.assertEqual(guest.hivex_close.call_count, 4)
            guest.hivex_value_string.side_effect = lambda value: {
                3: "26100", 4: "Enterprise", 5: "ServerNT",
            }[value]
            with self.assertRaises(runner.HarnessError):
                runner.offline_windows_identity(overlay)
            guest.hivex_value_type.return_value = 3
            guest.hivex_value_type.side_effect = None
            with self.assertRaises(runner.HarnessError):
                runner.offline_windows_identity(overlay)
            guest.hivex_value_type.side_effect = lambda value: 4 if value == 6 else 1
            for raw in (b"", b"\x01", b"\x01\x00\x00\x00\x00", "1", bytearray(b"\x01\0\0\0")):
                guest.hivex_value_value.return_value = raw
                with self.subTest(raw=raw), self.assertRaises(runner.HarnessError):
                    runner.offline_windows_identity(overlay)
            guest.inspect_os.return_value = ["/dev/sda3", "/dev/sdb2"]
            with self.assertRaises(runner.HarnessError):
                runner.offline_windows_identity(overlay)
            # On a dual-boot disk after Linux install, exactly one Windows root
            # alongside a Linux root is accepted.
            guest.inspect_os.return_value = ["/dev/sda3", "/dev/sda5"]
            guest.inspect_get_type.side_effect = lambda root: "windows" if root == "/dev/sda3" else "linux"
            guest.hivex_value_type.side_effect = lambda value: 4 if value == 6 else 1
            guest.hivex_value_value.return_value = (1).to_bytes(4, "little")
            guest.hivex_value_string.side_effect = lambda value: {
                3: "26100", 4: "Enterprise", 5: "WinNT",
            }[value]
            self.assertEqual(runner.offline_windows_identity(overlay),
                             {"build": "26100", "edition": "Enterprise"})

    def test_baseline_consumes_identity_and_blocks_handoff_on_mismatch(self):
        for claim_build, offline_build, valid in (
            ("26100", "26100", True),
            ("26100", "19045", False),
            ("19045", "19045", False),
        ):
            with self.subTest(claim_build=claim_build, offline_build=offline_build), \
                 tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                overlay = root / "overlay.qcow2"
                overlay.touch()
                iso = root / "mint.iso"
                iso.write_bytes(b"fixture")
                args = runner.parse_args([
                    "--overlay", str(overlay), "--owned-backing-image", str(overlay),
                    "--persist-overlay", "--force-tcg",
                    "--firmware", "uefi-gpt", "--distro", "mint", "--run-id", "run-123",
                    "--platform", "windows11-uefi-gpt", "--coordinate-windows-collector",
                    "--ovmf-code", str(overlay), "--ovmf-vars", str(overlay),
                    "--iso", str(iso), "--iso-sha256", hashlib.sha256(b"fixture").hexdigest(),
                    "--evidence-dir", tmp, "--receipt", str(root / "receipt.json"),
                ])
                claim = {"phase": "baseline", "runId": "run-123", "build": claim_build,
                         "edition": "Enterprise", "productType": 1}
                payload = base64.b64encode(json.dumps(claim).encode()).decode()

                def start(*args, _root=root, _payload=payload, **kwargs):
                    (_root / "base_windows_boot-serial.log").write_text(
                        "GASLUX_COLLECTOR_START=baseline\nGASLUX_RUN_ID=run-123\n"
                        "GASLUX_COLLECTOR_WAIT=baseline:run-123\n"
                        f"GASLUX_WINDOWS_IDENTITY_V1={_payload}\nGASLUX_WIN_READY\n"
                        "GASLUX_SHUTDOWN_REQUEST=baseline\n"
                        + "".join(f"GASLUX_INTEGRITY_{key}={'a'*64}\n"
                                  for key in ("ESP", "WINRE", "DATA")),
                        encoding="utf-8",
                    )
                    proc = mock.Mock(returncode=0)
                    proc.poll.side_effect = [None, 0]
                    return proc

                with mock.patch.object(runner.subprocess, "Popen", side_effect=start) as spawn, \
                     mock.patch.object(runner, "capture_owned_image_chain",
                                       return_value=mock.Mock(virtual_size=4096)), \
                     mock.patch.object(runner, "revalidate_owned_image_chain"), \
                     mock.patch.object(runner, "windows_monitor"), \
                     mock.patch.object(runner, "SerialConsole"), \
                     mock.patch.object(runner, "request_windows_collector_phase"), \
                     mock.patch.object(
                         runner, "confirm_windows_shutdown_with_console",
                         return_value={"event": "SHUTDOWN",
                                       "data": {"guest": True, "reason": "guest-shutdown"}},
                     ), \
                     mock.patch.object(
                         runner, "offline_windows_identity",
                         return_value={"build": offline_build, "edition": "Enterprise"},
                     ), \
                     mock.patch.object(runner, "offline_bcd", return_value="b" * 64) as bcd:
                    receipt = runner.run_lifecycle(args)
                self.assertEqual(spawn.call_count, 1)
                self.assertEqual(receipt["phases"][0]["verified"], valid)
                self.assertEqual(bcd.call_count, int(valid))
                self.assertFalse(receipt["windows_identity_authenticated"])
                self.assertFalse(receipt["full_lifecycle_verified"])
                if valid:
                    self.assertEqual(receipt["phases"][1]["skip_reason"],
                                     "trusted_transaction_binding_unavailable")
                else:
                    self.assertEqual(receipt["phases"][0]["failure_diagnosis"],
                                     "windows_identity_failed")
                self.assertFalse(any(row["executed"] for row in receipt["phases"][1:]))

    @unittest.skipUnless(sys.platform.startswith("linux") and hasattr(socket, "SO_PEERCRED"),
                         "requires Linux Unix peer credentials")
    def test_monitor_real_unix_peer_pid_and_uid(self):
        server = r"""
import os, socket, sys
path = sys.argv[1]
listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
bound = False
try:
    listener.bind(path)
    bound = True
    listener.listen(1)
    listener.settimeout(10)
    print("ready", flush=True)
    peer, _ = listener.accept()
    with peer:
        peer.settimeout(10)
        try:
            peer.sendall(b'{"QMP":{}}\n')
            request = peer.recv(4096)
            if request == b'{"execute":"qmp_capabilities"}\n':
                peer.sendall(b'{"return":{}}\n')
                print("handshake", flush=True)
            elif not request:
                print("rejected", flush=True)
            else:
                raise RuntimeError("unexpected QMP request")
        except (BrokenPipeError, ConnectionResetError):
            print("rejected", flush=True)
finally:
    listener.close()
    if bound:
        os.unlink(path)
"""
        for case in ("match", "wrong_pid", "wrong_expected_uid"):
            with self.subTest(case=case):
                path = Path.cwd() / f".qmp-peer-{uuid.uuid4().hex}.sock"
                runner.validate_qmp_socket_path(path)
                proc = subprocess.Popen(
                    [sys.executable, "-c", server, str(path)],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                )
                other = None
                try:
                    self.assertEqual(proc.stdout.readline().strip(), "ready")
                    expected = proc
                    if case == "wrong_pid":
                        other = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(20)"])
                        expected = other
                    if case == "match":
                        with runner.windows_monitor(path, expected) as (peer, _):
                            pid, uid, _ = struct.unpack(
                                "3i", peer.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
                            )
                            self.assertEqual((pid, uid), (proc.pid, os.getuid()))
                    else:
                        with ExitStack() as stack:
                            if case == "wrong_expected_uid":
                                stack.enter_context(mock.patch.object(runner.os, "getuid", return_value=os.getuid() + 1))
                            with self.assertRaisesRegex(runner.HarnessError, "not the launched QEMU"):
                                with runner.windows_monitor(path, expected):
                                    self.fail("mismatched peer accepted")
                    stdout, stderr = proc.communicate(timeout=15)
                    self.assertEqual(proc.returncode, 0, stderr)
                    self.assertEqual(stdout.strip(), "handshake" if case == "match" else "rejected")
                finally:
                    for child in (other, proc):
                        if child is not None and child.poll() is None:
                            child.kill()
                            child.wait(timeout=5)
                    if path.is_socket():
                        path.unlink()

    def test_monitor_requires_launched_qemu_peer_before_qmp_handshake(self):
        proc = mock.Mock(pid=1234)
        proc.poll.return_value = None
        fake_os = mock.Mock(name="posix")
        fake_os.name = "posix"
        fake_os.getuid.return_value = 1000
        fake_socket = mock.MagicMock()
        fake_socket.SO_PEERCRED = 17
        sock = fake_socket.socket.return_value.__enter__.return_value

        for credentials, exited, accepted in (
            (struct.pack("3i", 1234, 1000, 1000), False, True),
            (struct.pack("3i", 4321, 1000, 1000), False, False),
            (struct.pack("3i", 1234, 1001, 1000), False, False),
            (b"short", False, False),
            (OSError("unavailable"), False, False),
            (struct.pack("3i", 1234, 1000, 1000), True, False),
        ):
            with self.subTest(credentials=credentials, exited=exited):
                sock.reset_mock()
                sock.getsockopt.side_effect = credentials if isinstance(credentials, Exception) else None
                sock.getsockopt.return_value = credentials
                sock.makefile.return_value.__enter__.return_value = io.BytesIO(
                    b'{"QMP":{}}\n{"return":{}}\n'
                )
                proc.poll.side_effect = [None, 0 if exited else None]
                with mock.patch.object(runner, "os", fake_os), \
                     mock.patch.object(runner, "socket", fake_socket):
                    if accepted:
                        with runner.windows_monitor(Path("monitor.sock"), proc):
                            pass
                        sock.sendall.assert_called_once()
                    else:
                        with self.assertRaises(runner.HarnessError):
                            with runner.windows_monitor(Path("monitor.sock"), proc):
                                self.fail("unverified peer accepted")
                        sock.sendall.assert_not_called()
                        sock.makefile.assert_not_called()

    def test_monitor_fails_closed_without_peer_credentials(self):
        proc = mock.Mock(pid=1234)
        proc.poll.return_value = None
        fake_os = SimpleNamespace(name="posix", getuid=lambda: 1000)
        fake_socket = SimpleNamespace()
        with mock.patch.object(runner, "os", fake_os), \
             mock.patch.object(runner, "socket", fake_socket), \
             self.assertRaisesRegex(runner.HarnessError, "requires Linux peer credentials"):
            with runner.windows_monitor(Path("monitor.sock"), proc):
                self.fail("unverified peer accepted")

    @staticmethod
    def qcow_header(backing=None, *, virtual_size=16 * 1024 * 1024, format_name=b"qcow2"):
        data = bytearray(512)
        data[:4] = b"QFI\xfb"
        struct.pack_into(">I", data, 4, 3)
        struct.pack_into(">I", data, 20, 9)
        struct.pack_into(">Q", data, 24, virtual_size)
        struct.pack_into(">I", data, 100, 104)
        if backing is not None:
            name = os.fsencode(backing)
            struct.pack_into(">Q", data, 8, 256)
            struct.pack_into(">I", data, 16, len(name))
            struct.pack_into(">II", data, 104, 0xE2792ACA, len(format_name))
            data[112:112 + len(format_name)] = format_name
            data[256:256 + len(name)] = name
        return data

    def test_qcow_header_rejects_unowned_and_unsupported_references(self):
        backing = Path("owned-base.qcow2")
        base = self.qcow_header()
        overlay = self.qcow_header(backing)
        self.assertEqual(runner._qcow2_header(io.BytesIO(base), len(base), None), 16 * 1024 * 1024)
        self.assertEqual(
            runner._qcow2_header(io.BytesIO(overlay), len(overlay), backing), 16 * 1024 * 1024
        )
        with self.assertRaises(runner.HarnessError):
            runner._qcow2_header(io.BytesIO(overlay), len(overlay), Path("wrong.qcow2"))
        with self.assertRaises(runner.HarnessError):
            runner._qcow2_header(io.BytesIO(overlay), len(overlay), None)
        with self.assertRaises(runner.HarnessError):
            runner._qcow2_header(io.BytesIO(base), len(base), backing)
        malformed_base = self.qcow_header()
        struct.pack_into(">I", malformed_base, 16, 1)
        with self.assertRaises(runner.HarnessError):
            runner._qcow2_header(io.BytesIO(malformed_base), len(malformed_base), None)
        wrong_format = self.qcow_header(backing, format_name=b"raw")
        with self.assertRaises(runner.HarnessError):
            runner._qcow2_header(io.BytesIO(wrong_format), len(wrong_format), backing)
        external = self.qcow_header()
        struct.pack_into(">Q", external, 72, 1 << 2)
        with self.assertRaises(runner.HarnessError):
            runner._qcow2_header(io.BytesIO(external), len(external), None)
        unknown_extension = self.qcow_header()
        struct.pack_into(">II", unknown_extension, 104, 0x44415441, 4)
        with self.assertRaises(runner.HarnessError):
            runner._qcow2_header(io.BytesIO(unknown_extension), len(unknown_extension), None)
        with self.assertRaises(runner.HarnessError):
            runner._qcow2_header(io.BytesIO(base[:120]), 120, None)

    def test_owned_chain_detects_mutation_substitution_and_hardlinks(self):
        with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
            root = Path(tmp).resolve()
            root.chmod(0o700)
            backing = root / "base.qcow2"
            overlay = root / "overlay.qcow2"
            backing.write_bytes(self.qcow_header())
            overlay.write_bytes(self.qcow_header(backing))
            if os.name != "posix":
                stack.enter_context(mock.patch.object(
                    runner, "_private_chain_workspace", return_value=(root, backing.stat().st_uid)
                ))
                stack.enter_context(mock.patch.object(runner.os, "O_NOFOLLOW", 0, create=True))
            witness = runner.capture_owned_image_chain(overlay, backing)
            runner.revalidate_owned_image_chain(witness)
            overlay.write_bytes(self.qcow_header(backing, virtual_size=32 * 1024 * 1024))
            with self.assertRaises(runner.HarnessError):
                runner.capture_owned_image_chain(overlay, backing)
            overlay.write_bytes(self.qcow_header(backing))
            with backing.open("ab") as stream:
                stream.write(b"changed")
            with self.assertRaises(runner.HarnessError):
                runner.revalidate_owned_image_chain(witness)
            backing.write_bytes(self.qcow_header())
            witness = runner.capture_owned_image_chain(overlay, backing)
            replacement = root / "replacement.qcow2"
            replacement.write_bytes(self.qcow_header(backing))
            replacement.replace(overlay)
            with self.assertRaises(runner.HarnessError):
                runner.revalidate_owned_image_chain(witness)
            hardlink = root / "linked.qcow2"
            os.link(backing, hardlink)
            with self.assertRaises(runner.HarnessError):
                runner.capture_owned_image_chain(overlay, backing)

    def test_owned_file_detects_change_during_inspection(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "base.qcow2"
            path.write_bytes(b"before")
            with mock.patch.object(runner.os, "O_NOFOLLOW", getattr(os, "O_NOFOLLOW", 0), create=True):
                with self.assertRaises(runner.HarnessError):
                    with runner._owned_chain_file(path, path.stat().st_uid):
                        with path.open("ab") as stream:
                            stream.write(b"after")

    def test_owned_state_checkpoint_binds_overlay_and_ovmf_cut(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            overlay = root / "overlay.qcow2"
            ovmf_vars = root / "OVMF_VARS.fd"
            overlay.write_bytes(b"stopped-overlay-state")
            ovmf_vars.write_bytes(b"stopped-firmware-state")
            checkpoint = runner.capture_owned_state_checkpoint(overlay, ovmf_vars)
            runner.verify_owned_state_checkpoint(checkpoint, overlay, ovmf_vars)
            self.assertEqual(checkpoint.receipt()["schema"], runner.CHECKPOINT_SCHEMA)
            self.assertEqual(len(checkpoint.overlay_sha256), 64)
            self.assertEqual(len(checkpoint.ovmf_vars_sha256 or ""), 64)
            self.assertNotEqual(
                checkpoint, runner.capture_owned_state_checkpoint(overlay, None)
            )
            with self.assertRaises(runner.HarnessError):
                runner.verify_owned_state_checkpoint(checkpoint, overlay, None)

            overlay.write_bytes(b"moved-overlay-state")
            with self.assertRaises(runner.HarnessError):
                runner.verify_owned_state_checkpoint(checkpoint, overlay, ovmf_vars)
            overlay.write_bytes(b"stopped-overlay-state")
            ovmf_vars.write_bytes(b"moved-firmware-state")
            with self.assertRaises(runner.HarnessError):
                runner.verify_owned_state_checkpoint(checkpoint, overlay, ovmf_vars)

            link = root / "link.fd"
            if hasattr(os, "symlink"):
                link.symlink_to(ovmf_vars)
                with self.assertRaises(runner.HarnessError):
                    runner.capture_owned_state_checkpoint(overlay, link)
            with self.assertRaises(runner.HarnessError):
                runner.capture_owned_state_checkpoint(Path("relative-overlay.qcow2"), ovmf_vars)
            ovmf_vars.unlink()
            with self.assertRaises(runner.HarnessError):
                runner.capture_owned_state_checkpoint(overlay, ovmf_vars)

    def test_preparation_rejects_bad_backing_before_create_customize_or_qemu(self):
        with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
            root = Path(tmp).resolve()
            overlay, backing = root / "overlay.qcow2", root / "base.qcow2"
            backing.write_bytes(self.qcow_header(root / "unowned.qcow2"))
            if os.name != "posix":
                stack.enter_context(mock.patch.object(
                    runner, "_private_chain_workspace", return_value=(root, backing.stat().st_uid)
                ))
                stack.enter_context(mock.patch.object(runner.os, "O_NOFOLLOW", 0, create=True))
            stack.enter_context(mock.patch.object(runner.subprocess, "Popen"))
            run = stack.enter_context(mock.patch.object(runner.subprocess, "run"))
            for content in (self.qcow_header(root / "unowned.qcow2"), b"invalid"):
                with self.subTest(content=content[:4]):
                    backing.write_bytes(content)
                    with self.assertRaises(runner.HarnessError):
                        runner.create_owned_overlay(overlay, backing)
            run.assert_not_called()
            runner.subprocess.Popen.assert_not_called()
            self.assertFalse(overlay.exists())

    def test_preparation_rejects_bad_overlay_before_customize_or_qemu(self):
        with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
            root = Path(tmp).resolve()
            overlay, backing, collector = root / "overlay.qcow2", root / "base.qcow2", root / "collector.ps1"
            backing.write_bytes(self.qcow_header())
            overlay.write_bytes(self.qcow_header(root / "unowned.qcow2"))
            collector.write_text("collector", encoding="utf-8")
            if os.name != "posix":
                stack.enter_context(mock.patch.object(
                    runner, "_private_chain_workspace", return_value=(root, backing.stat().st_uid)
                ))
                stack.enter_context(mock.patch.object(runner.os, "O_NOFOLLOW", 0, create=True))
            stack.enter_context(mock.patch.object(runner.subprocess, "Popen"))
            run = stack.enter_context(mock.patch.object(runner.subprocess, "run"))
            with self.assertRaises(runner.HarnessError):
                runner.prepare_owned_windows_collector(overlay, backing, collector, "run-1")
            run.assert_not_called()
            runner.subprocess.Popen.assert_not_called()

    def test_created_invalid_overlay_stops_before_customize_and_guest(self):
        with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
            root = Path(tmp).resolve()
            overlay, backing, collector = root / "overlay.qcow2", root / "base.qcow2", root / "collector.ps1"
            backing.write_bytes(self.qcow_header())
            collector.write_text("collector", encoding="utf-8")
            if os.name != "posix":
                stack.enter_context(mock.patch.object(
                    runner, "_private_chain_workspace", return_value=(root, backing.stat().st_uid)
                ))
                stack.enter_context(mock.patch.object(runner.os, "O_NOFOLLOW", 0, create=True))

            def create(command, **kwargs):
                self.assertEqual(command[0], "qemu-img")
                overlay.write_bytes(self.qcow_header(root / "unowned.qcow2"))

            with mock.patch.object(runner.subprocess, "run", side_effect=create) as commands, \
                 mock.patch.object(runner.subprocess, "Popen") as qemu:
                with self.assertRaises(runner.HarnessError):
                    runner.create_owned_overlay(overlay, backing)
                    runner.prepare_owned_windows_collector(overlay, backing, collector, "run-1")
                commands.assert_called_once()
                qemu.assert_not_called()

    def test_preparation_checks_chain_before_and_after_customization(self):
        with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
            root = Path(tmp).resolve()
            overlay, backing, collector = root / "overlay.qcow2", root / "base.qcow2", root / "collector.ps1"
            backing.write_bytes(self.qcow_header())
            collector.write_text("collector", encoding="utf-8")
            if os.name != "posix":
                stack.enter_context(mock.patch.object(
                    runner, "_private_chain_workspace", return_value=(root, backing.stat().st_uid)
                ))
                stack.enter_context(mock.patch.object(runner.os, "O_NOFOLLOW", 0, create=True))

            def create(command, **kwargs):
                self.assertEqual(command[0], "qemu-img")
                overlay.write_bytes(self.qcow_header(backing))

            with mock.patch.object(runner.subprocess, "run", side_effect=create):
                runner.create_owned_overlay(overlay, backing)
            with mock.patch.object(runner.subprocess, "run") as customize:
                runner.prepare_owned_windows_collector(overlay, backing, collector, "run-1")
                self.assertEqual(customize.call_args.args[0][0], "virt-customize")
            def tamper(command, **kwargs):
                backing.write_bytes(self.qcow_header() + b"changed")
            with mock.patch.object(runner.subprocess, "run", side_effect=tamper), \
                 mock.patch.object(runner.subprocess, "Popen") as qemu:
                with self.assertRaises(runner.HarnessError):
                    runner.prepare_owned_windows_collector(overlay, backing, collector, "run-1")
                qemu.assert_not_called()

    def test_collector_command_pins_the_expected_product_digest(self):
        with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
            root = Path(tmp).resolve()
            overlay, backing, collector = root / "overlay.qcow2", root / "base.qcow2", root / "collector.ps1"
            backing.write_bytes(self.qcow_header())
            collector.write_text("collector", encoding="utf-8")
            if os.name != "posix":
                stack.enter_context(mock.patch.object(
                    runner, "_private_chain_workspace", return_value=(root, backing.stat().st_uid)
                ))
                stack.enter_context(mock.patch.object(runner.os, "O_NOFOLLOW", 0, create=True))

            def create(command, **kwargs):
                if command[0] == "qemu-img":
                    overlay.write_bytes(self.qcow_header(backing))

            product = {
                "run_product": True,
                "distribution": "mint",
                "linux_size_gib": 32,
                "linux_username": "gaslux",
                "linux_password": "Gaslux-" + "a" * 32,
                "computer_name": "gaslux-lab",
            }
            with mock.patch.object(runner.subprocess, "run", side_effect=create):
                runner.create_owned_overlay(overlay, backing)
            with mock.patch.object(runner.subprocess, "run", side_effect=create) as customize:
                runner.prepare_owned_windows_collector(
                    overlay, backing, collector, "run-1",
                    expected_product_sha256="b" * 64, **product,
                )
                command = customize.call_args.args[0]
                self.assertEqual(command[0], "virt-customize")
                firstboot = command[command.index("--firstboot-command") + 1]
                self.assertIn("-ExpectedProductSha256 " + "b" * 64, firstboot)

            with mock.patch.object(runner.subprocess, "run") as run:
                with self.assertRaisesRegex(
                    runner.HarnessError, "Invalid unattended product parameters"
                ):
                    runner.prepare_owned_windows_collector(
                        overlay, backing, collector, "run-1",
                        expected_product_sha256="", **product,
                    )
                run.assert_not_called()

    @unittest.skipUnless(os.name == "posix", "Private workspace enforcement requires POSIX")
    def test_owned_chain_rejects_symlink_and_nonprivate_workspace(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            root.chmod(0o700)
            backing = root / "base.qcow2"
            overlay = root / "overlay.qcow2"
            backing.write_bytes(self.qcow_header())
            overlay.write_bytes(self.qcow_header(backing))
            link = root / "link.qcow2"
            link.symlink_to(backing)
            with self.assertRaises((OSError, runner.HarnessError)):
                runner.capture_owned_image_chain(overlay, link)
            root.chmod(0o755)
            with self.assertRaises(runner.HarnessError):
                runner.capture_owned_image_chain(overlay, backing)

    @unittest.skipUnless(os.name == "posix" and shutil.which("qemu-img"), "Requires POSIX qemu-img")
    def test_owned_chain_accepts_fresh_qemu_images(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            root.chmod(0o700)
            backing = root / "base.qcow2"
            overlay = root / "overlay.qcow2"
            subprocess.run(["qemu-img", "create", "-q", "-f", "qcow2", str(backing), "16M"], check=True)
            runner.create_owned_overlay(overlay, backing)
            witness = runner.capture_owned_image_chain(overlay, backing)
            self.assertEqual(witness.virtual_size, 16 * 1024 * 1024)
            runner.revalidate_owned_image_chain(witness)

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

    def test_bios_lifecycle_rejected_before_outputs_or_qemu(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            overlay = root / "overlay.qcow2"
            overlay.touch()
            for dry_run in (False, True):
                with self.subTest(dry_run=dry_run):
                    output = root / str(dry_run)
                    argv = [
                        "--overlay", str(overlay), "--firmware", "bios-mbr", "--distro", "mint",
                        "--evidence-dir", str(output), "--receipt", str(output / "receipt.json"),
                        "--persist-overlay", "--force-tcg",
                    ]
                    if dry_run:
                        argv.append("--dry-run")
                    args = runner.parse_args(argv)
                    with mock.patch.object(runner.subprocess, "Popen",
                                           side_effect=AssertionError("QEMU must not start")) as spawn:
                        with self.assertRaisesRegex(runner.HarnessError, "BIOS/MBR lifecycle"):
                            runner.run_lifecycle(args)
                        spawn.assert_not_called()
                    self.assertFalse(output.exists())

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

    def test_windows_shutdown_request_requires_one_ordered_error_free_phase(self):
        ready = "GASLUX_WINDOWS_UNINSTALL_OK"
        request = "GASLUX_SHUTDOWN_REQUEST=post_uninstall"
        runner.verify_windows_shutdown_request(f"{ready}\r\n{request}\r\n", "post_uninstall", ready)
        for text in (
            ready,
            f"{request}\n{ready}\n",
            f"{ready}\nGASLUX_SHUTDOWN_REQUEST=return\n",
            f"{ready}\n{request}\n{request}\n",
            f"{ready}\n{ready}\n{request}\n",
            f"{ready}\n{request}\nGASLUX_COLLECTOR_ERROR=post_uninstall/shutdown\n",
        ):
            with self.subTest(text=text), self.assertRaises(runner.HarnessError):
                runner.verify_windows_shutdown_request(text, "post_uninstall", ready)

    def test_post_uninstall_bcd_requires_shutdown_request_after_clean_exit(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "serial"
            overlay = Path(tmp) / "overlay"
            ready = "GASLUX_WINDOWS_UNINSTALL_OK\n"
            esp = f"GASLUX_INTEGRITY_ESP={'a' * 64}\n"
            request = "GASLUX_SHUTDOWN_REQUEST=post_uninstall\n"
            with mock.patch.object(runner, "confirm_windows_shutdown") as shutdown, \
                 mock.patch.object(runner, "offline_bcd", return_value="b" * 64) as offline:
                for text in (ready + esp, ready + esp + request + "GASLUX_COLLECTOR_ERROR=post_uninstall/shutdown\n",
                             ready + request):
                    with self.subTest(text=text):
                        log.write_text(text, encoding="utf-8")
                        with self.assertRaises(runner.HarnessError):
                            runner.post_uninstall_offline_bcd(mock.Mock(), mock.Mock(), log, overlay)
                        offline.assert_not_called()
                log.write_text(ready + esp + request, encoding="utf-8")
                self.assertEqual(
                    runner.post_uninstall_offline_bcd(mock.Mock(), mock.Mock(), log, overlay), "b" * 64
                )
                self.assertEqual(shutdown.call_count, 4)
                offline.assert_called_once_with(overlay, "a" * 64)
                offline.reset_mock()
                witness = runner.OwnedImageChain(
                    Path(tmp), overlay, Path(tmp) / "base", (1, 2), (1, 3), "a" * 64, 4096
                )
                with mock.patch.object(runner, "revalidate_owned_image_chain",
                                       side_effect=runner.HarnessError("chain changed")):
                    with self.assertRaises(runner.HarnessError):
                        runner.post_uninstall_offline_bcd(
                            mock.Mock(), mock.Mock(), log, overlay, owned_chain=witness
                        )
                offline.assert_not_called()
                shutdown.side_effect = runner.HarnessError("unclean shutdown")
                offline.reset_mock()
                with self.assertRaises(runner.HarnessError):
                    runner.post_uninstall_offline_bcd(mock.Mock(), mock.Mock(), log, overlay)
                offline.assert_not_called()

    def test_offline_audit_requires_clean_exit_and_blocks_handoff_on_failure(self):
        for clean, requested in ((False, True), (True, False), (True, True)):
            with self.subTest(clean=clean, requested=requested), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                disk = root / "overlay.qcow2"
                disk.touch()
                args = runner.parse_args([
                    "--overlay", str(disk), "--owned-backing-image", str(disk),
                    "--persist-overlay", "--force-tcg",
                    "--firmware", "uefi-gpt", "--distro", "mint",
                    "--platform", "windows11-uefi-gpt", "--coordinate-windows-collector",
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
                     mock.patch.object(runner, "capture_owned_image_chain",
                                       return_value=mock.Mock(virtual_size=4096)), \
                     mock.patch.object(runner, "revalidate_owned_image_chain"), \
                     mock.patch.object(runner, "windows_monitor"), \
                     mock.patch.object(runner, "SerialConsole"), \
                     mock.patch.object(runner, "request_windows_collector_phase"), \
                     mock.patch.object(runner, "confirm_windows_shutdown_with_console", shutdown), \
                     mock.patch.object(runner, "verify_windows_identity",
                                       return_value={"build": "26100", "edition": "Enterprise"}), \
                     mock.patch.object(runner, "offline_bcd", inspect):
                    receipt = runner.run_lifecycle(args)
                self.assertEqual(events, ["shutdown", "offline"] if clean and requested else ["shutdown"])
                first = receipt["phases"][0]
                self.assertTrue(first["guest_boot_verified"])
                self.assertEqual(first["clean_shutdown_verified"], clean and requested)
                self.assertFalse(first["verified"])
                self.assertFalse(receipt["full_lifecycle_verified"])
                self.assertFalse(any(row["executed"] for row in receipt["phases"][1:]))

    def test_windows_collector_phase_request_rejects_stale_or_ambiguous_markers(self):
        class FakeConsole:
            def __init__(self, chunks):
                self.chunks = iter(chunks)
                self.buf = bytearray()
                self.sent = []

            def read_until(self, patterns, timeout_s):
                self.buf.extend(next(self.chunks, b""))
                for pattern in patterns:
                    if pattern in self.buf:
                        return pattern
                raise TimeoutError("marker missing")

            def sendline(self, line):
                self.sent.append(line)

        for phase in ("baseline", "return", "post_uninstall"):
            marker = f"GASLUX_COLLECTOR_WAIT={phase}:run-123\n".encode()
            shutdown = f"GASLUX_SHUTDOWN_REQUEST={phase}\n".encode()
            console = FakeConsole([marker, shutdown])
            runner.request_windows_collector_phase(console, phase, "run-123", timeout_s=2)
            self.assertEqual(console.sent, [f"GASLUX_COLLECTOR_REQUEST={phase}:run-123"])

            for first in (b"", b"GASLUX_COLLECTOR_WAIT=return:stale\n", marker + marker,
                          b"prefix" + marker, b"GASLUX_COLLECTOR_ERROR=return/start\n" + marker,
                          b"GASLUX_COLLECTOR_DEFERRED=return\n"):
                console = FakeConsole([first])
                with self.assertRaises((runner.HarnessError, TimeoutError)):
                    runner.request_windows_collector_phase(console, phase, "run-123", timeout_s=2)
                self.assertEqual(console.sent, [])

            console = FakeConsole([marker, b""])
            with self.assertRaisesRegex(TimeoutError, "^Windows collector phase marker timed out$"):
                runner.request_windows_collector_phase(console, phase, "run-123", timeout_s=2)
            console = FakeConsole([marker, b"GASLUX_COLLECTOR_ERROR=return/storage\n"])
            with self.assertRaises(runner.HarnessError):
                runner.request_windows_collector_phase(console, phase, "run-123", timeout_s=2)
        with self.assertRaises(runner.HarnessError):
            runner.request_windows_collector_phase(FakeConsole([]), "return", "bad id", timeout_s=2)

        console = FakeConsole([
            b"GASLUX_COLLECTOR_WAIT=baseline:run-123\n",
            b"GASLUX_SHUTDOWN_REQUEST=baseline\n",
        ])
        with mock.patch.object(console, "read_until", wraps=console.read_until) as read:
            runner.request_windows_collector_phase(
                console, "baseline", "run-123", timeout_s=4200, startup_timeout_s=300,
            )
        startup, product = (call.kwargs["timeout_s"] for call in read.call_args_list)
        self.assertGreater(startup, 299)
        self.assertLessEqual(startup, 300)
        self.assertGreater(product, 4199)
        self.assertLessEqual(product, 4200)

    def test_windows_collector_bounded_progress_and_failure_classification(self):
        class CursorFakeConsole:
            def __init__(self, chunks):
                self.chunks = list(chunks)
                self.buf = bytearray()
                self.sent = []
                self.clock = 0.0

            def _feed_next(self):
                if self.chunks:
                    delay, data = self.chunks.pop(0)
                    self.clock += delay
                    self.buf.extend(data)
                    return True
                return False

            def read_until_after(self, tokens, *, start_offset=0, timeout_s=0):
                deadline = self.clock + timeout_s
                while True:
                    hay = bytes(self.buf[start_offset:])
                    best_idx = None
                    best_tok = None
                    for tok in tokens:
                        idx = hay.find(tok)
                        if idx != -1 and (best_idx is None or idx < best_idx):
                            best_idx = idx
                            best_tok = tok
                    if best_idx is not None:
                        return best_tok, start_offset + best_idx + len(best_tok)
                    if not self._feed_next():
                        self.clock = deadline
                        raise TimeoutError("timed out")
                    if self.clock >= deadline:
                        raise TimeoutError("timed out")

            def sendline(self, line):
                self.sent.append(line)

        def run_with_fake_clock(console, **kwargs):
            with mock.patch.object(runner.time, "monotonic", side_effect=lambda: console.clock):
                return runner.request_windows_collector_phase(console, "baseline", "run-123", **kwargs)

        wait_line = b"GASLUX_COLLECTOR_WAIT=baseline:run-123\n"
        ack_line = b"GASLUX_COLLECTOR_ACK=baseline:run-123\n"
        op_prod = b"GASLUX_COLLECTOR_OP=baseline/product\n"
        stage_inst = b"GASLUX_PRODUCT_STAGE=installation-started\n"
        stage_ack = b"GASLUX_PRODUCT_STAGE_ACK_CONSUMED=installation-started\n"
        hb_line = b"GASLUX_PRODUCT_HEARTBEAT=stage=installation-started;seq=7;elapsed=60;idle=60;alive=true\n"
        win_ready = b"GASLUX_WIN_READY\n"
        shutdown_line = b"GASLUX_SHUTDOWN_REQUEST=baseline\n"

        # 1. Request delivery failure: host sends request, guest never ACKs.
        c_no_ack = CursorFakeConsole([(0.1, wait_line)])
        with self.assertRaises(runner.WindowsCollectorRequestAckTimeout):
            run_with_fake_clock(
                c_no_ack, timeout_s=60, request_ack_timeout_s=5, operation_idle_timeout_s=20,
            )
        self.assertEqual(c_no_ack.sent, ["GASLUX_COLLECTOR_REQUEST=baseline:run-123"])

        # 2. Neither diagnostic-only heartbeats nor a product ACK witness reset idle.
        c_stalled = CursorFakeConsole([
            (0.1, wait_line),
            (0.2, ack_line),
            (0.2, stage_ack),
            (0.2, op_prod),
            (0.2, stage_inst),
            (5.0, stage_ack),
            (5.0, hb_line),
            (5.0, hb_line),
            (5.0, hb_line),
        ])
        progress_events = []
        diag = {}
        with self.assertRaises(runner.WindowsCollectorOperationStalled) as ctx:
            run_with_fake_clock(
                c_stalled, timeout_s=300, request_ack_timeout_s=10,
                operation_idle_timeout_s=15, on_progress=progress_events.append,
                public_diagnostics=diag,
            )
        self.assertIn("last_stage='installation-started'", str(ctx.exception))
        self.assertIn("last_op='product:installation-started'", str(ctx.exception))
        self.assertIn({"kind": "collector_ack"}, progress_events)
        self.assertIn({"kind": "product_stage", "stage": "installation-started"}, progress_events)
        self.assertIn({"kind": "product_heartbeat"}, progress_events)
        self.assertAlmostEqual(c_stalled.clock, 15.9)
        self.assertEqual(diag, {
            "guest_reported_installation_started_ack_consumed": True,
            "last_accepted_progress": {"kind": "product_stage", "stage": "installation-started"},
        })

        unrelated = b"private-guest-value"
        c_private = CursorFakeConsole([
            (0.1, wait_line), (0.2, ack_line), (0.1, stage_ack), (0.2, stage_inst),
            (0.1, b"diagnostic prefix: " + stage_ack),
            (0.1, stage_ack[:-1] + b"-suffix\n"),
            (0.2, b"GASLUX_PRODUCT_LEDGER=rev=4;stage=" + unrelated + b";pct=25\n"),
            (0.2, b"GASLUX_PRODUCT_HEARTBEAT=stage=" + unrelated + b"\n"),
        ])
        diag = {}
        stdout = io.StringIO()
        publisher = runner.LifecycleProgress(stream=stdout)
        with self.assertRaises(runner.WindowsCollectorOperationStalled) as ctx:
            run_with_fake_clock(c_private, timeout_s=30, operation_idle_timeout_s=15,
                                public_diagnostics=diag, on_progress=publisher.windows_milestone)
        self.assertEqual(diag, {
            "last_accepted_progress": {"kind": "product_ledger", "revision": 4, "stage": None},
        })
        self.assertNotIn(unrelated.decode(), stdout.getvalue())
        self.assertNotIn(unrelated.decode(), str(ctx.exception))
        published = [
            json.loads(line.removeprefix("GASLUX_PROGRESS "))["windows_progress"]
            for line in stdout.getvalue().splitlines()
        ]
        self.assertEqual(published[-2], diag["last_accepted_progress"])
        self.assertEqual(published[-1], {"kind": "product_heartbeat"})

        c_download = CursorFakeConsole([
            (0.1, wait_line), (0.2, ack_line), (0.2, stage_inst), (0.1, stage_ack),
            (0.5, b"GASLUX_PRODUCT_BYTES=bytes=2147483648;delta=2147483648;stage=live-iso-download\n"),
            (5.0, b"GASLUX_PRODUCT_BYTES=bytes=2147483649;delta=1;stage=live-iso-download\n"),
            (5.0, b"GASLUX_PRODUCT_BYTES=bytes=9999999999999;delta=1;stage=live-iso-download\n"),
        ])
        diag = {}
        stdout = io.StringIO()
        publisher = runner.LifecycleProgress(stream=stdout)
        with self.assertRaises(runner.WindowsCollectorOperationStalled):
            run_with_fake_clock(c_download, timeout_s=30, operation_idle_timeout_s=15,
                                public_diagnostics=diag, on_progress=publisher.windows_milestone)
        self.assertAlmostEqual(c_download.clock, 16.1)
        self.assertEqual(diag, {
            "guest_reported_installation_started_ack_consumed": True,
            "last_accepted_progress": {
                "kind": "product_bytes", "bytes": 2147483648, "stage": "live-iso-download",
            },
        })
        self.assertNotIn("2147483649", stdout.getvalue())
        self.assertNotIn("9999999999999", stdout.getvalue())
        last_line = stdout.getvalue().splitlines()[-1]
        self.assertEqual(json.loads(last_line.removeprefix("GASLUX_PROGRESS "))["windows_progress"],
                         diag["last_accepted_progress"])

        # 3. Collector error after ACK fails closed immediately.
        c_err = CursorFakeConsole([
            (0.1, wait_line),
            (0.2, ack_line),
            (0.2, b"GASLUX_COLLECTOR_ERROR=baseline/product\n"),
        ])
        with self.assertRaises(runner.HarnessError):
            run_with_fake_clock(
                c_err, timeout_s=60, request_ack_timeout_s=10, operation_idle_timeout_s=20,
            )

        # 4. Missing shutdown marker AFTER GASLUX_WIN_READY raises plain TimeoutError
        #    (distinguished from WindowsCollectorOperationStalled).
        c_no_shutdown = CursorFakeConsole([
            (0.1, wait_line),
            (0.2, ack_line),
            (0.2, win_ready),
        ])
        with self.assertRaises(TimeoutError) as ctx_sd:
            run_with_fake_clock(
                c_no_shutdown, timeout_s=60, request_ack_timeout_s=10, operation_idle_timeout_s=20,
            )
        self.assertNotIsInstance(ctx_sd.exception, runner.WindowsCollectorOperationStalled)
        self.assertIn("GASLUX_WIN_READY", str(ctx_sd.exception))

        # 5. Normal complete handshake with monotonic execution-ledger progress
        #    extending the idle deadline across a long-running operation.
        c_ok = CursorFakeConsole([
            (0.1, wait_line),
            (0.2, ack_line),
            (0.2, b"GASLUX_COLLECTOR_OP=baseline/windows_identity\n"),
            (0.2, b"GASLUX_COLLECTOR_READ=baseline/ESP\n"),
            (0.2, op_prod),
            (0.2, stage_inst),
            (8.0, b"GASLUX_PRODUCT_LEDGER=rev=2;stage=installer-iso-download;pct=30\n"),
            (8.0, b"GASLUX_PRODUCT_BYTES=bytes=104857600;delta=104857600;stage=installer-iso-download\n"),
            (8.0, hb_line),
            (6.0, b"GASLUX_PRODUCT_BYTES=bytes=209715200;delta=104857600;stage=installer-iso-download\n"),
            (6.0, b"GASLUX_PRODUCT_LEDGER=rev=3;stage=staging-partition;pct=52\n"),
            (8.0, b"GASLUX_PRODUCT_LEDGER=rev=4;stage=temporary-boot;pct=90\n"),
            (5.0, b"GASLUX_PRODUCT_STAGE=reboot-ready\n"),
            (0.5, win_ready),
            (0.2, shutdown_line),
        ])
        ok_events = []
        run_with_fake_clock(
            c_ok, timeout_s=120, request_ack_timeout_s=10,
            operation_idle_timeout_s=15, on_progress=ok_events.append,
        )
        self.assertIn({"kind": "collector_read", "field": "ESP"}, ok_events)
        self.assertIn({"kind": "product_ledger", "revision": 2, "stage": "installer-iso-download"}, ok_events)
        self.assertIn({"kind": "product_ledger", "revision": 4, "stage": "temporary-boot"}, ok_events)
        self.assertIn({"kind": "product_stage", "stage": "reboot-ready"}, ok_events)

        # 5b. Progress before explicit ACK is rejected.
        c_early_op = CursorFakeConsole([
            (0.1, wait_line),
            (0.2, op_prod),
        ])
        with self.assertRaisesRegex(runner.HarnessError, "before transaction ACK"):
            run_with_fake_clock(
                c_early_op, timeout_s=60, request_ack_timeout_s=10, operation_idle_timeout_s=15,
            )

        # 5c. Duplicate ACK is rejected.
        c_dup_ack = CursorFakeConsole([
            (0.1, wait_line),
            (0.2, ack_line),
            (0.2, ack_line),
        ])
        with self.assertRaisesRegex(runner.HarnessError, "Duplicate Windows collector ACK"):
            run_with_fake_clock(
                c_dup_ack, timeout_s=60, request_ack_timeout_s=10, operation_idle_timeout_s=15,
            )

        # 5d. Duplicate / wrong-phase OP and READ and duplicate STAGE are rejected.
        for bad_seq, msg in [
            ([op_prod, op_prod], "Invalid or duplicate Windows collector op"),
            ([b"GASLUX_COLLECTOR_OP=return/windows_identity\n"], "Invalid or duplicate Windows collector op"),
            ([b"GASLUX_COLLECTOR_READ=baseline/ESP\n", b"GASLUX_COLLECTOR_READ=baseline/ESP\n"], "Invalid or duplicate Windows collector read"),
            ([stage_inst, stage_inst], "Invalid or duplicate Windows product stage"),
            ([b"GASLUX_PRODUCT_LEDGER=rev=5;stage=a;pct=10\n", b"GASLUX_PRODUCT_LEDGER=rev=5;stage=a;pct=10\n"], "Stale or duplicate Windows product ledger"),
            ([b"GASLUX_PRODUCT_LEDGER=rev=5;stage=a;pct=10\n", b"GASLUX_PRODUCT_LEDGER=rev=4;stage=b;pct=20\n"], "Stale or duplicate Windows product ledger"),
            ([b"GASLUX_PRODUCT_BYTES=bytes=100;delta=100;stage=a\n", b"GASLUX_PRODUCT_BYTES=bytes=100;delta=0;stage=a\n"], "Stale or duplicate Windows product byte progress"),
            ([b"GASLUX_PRODUCT_BYTES=bytes=200;delta=200;stage=a\n", b"GASLUX_PRODUCT_BYTES=bytes=100;delta=100;stage=a\n"], "Stale or duplicate Windows product byte progress"),
        ]:
            c_bad = CursorFakeConsole([(0.1, wait_line), (0.2, ack_line)] + [(0.2, s) for s in bad_seq])
            with self.assertRaisesRegex(runner.HarnessError, msg):
                run_with_fake_clock(
                    c_bad, timeout_s=60, request_ack_timeout_s=10, operation_idle_timeout_s=15,
                )

        # 6. Guest collector script contract includes ACK, ledger polling, stage idle timeout, and heartbeat.
        script = runner.guest_seed.WINDOWS_COLLECTOR_PS1
        self.assertIn("GASLUX_COLLECTOR_ACK=${Phase}:${RunId}", script)
        self.assertIn("GASLUX_PRODUCT_LEDGER=rev=", script)
        self.assertIn("GASLUX_PRODUCT_BYTES=bytes=", script)
        self.assertIn("Write-SanitizedInstallerTail", script)
        self.assertIn("installation-plan.json", script)
        self.assertIn("installation-state.json", script)
        self.assertIn("ProductStageIdleSeconds", script)
        self.assertIn("GASLUX_PRODUCT_HEARTBEAT=", script)
        self.assertIn("stage-idle-timeout", script)

        # 7. Every real runtime call site activates request_ack_timeout_s & operation_idle_timeout_s.
        runner_src = (Path(__file__).resolve().parents[1] / "tools" / "gaslux_vm_lifecycle_runner.py").read_text(encoding="utf-8")
        self.assertEqual(runner_src.count("request_windows_collector_phase("), 4)  # 1 def + 3 call sites
        self.assertEqual(runner_src.count("request_ack_timeout_s=min(60.0,"), 3)
        self.assertEqual(runner_src.count("operation_idle_timeout_s=min(720.0,"), 3)

    def test_baseline_only_flag_and_fail_closed_gate(self):
        base = [
            "--overlay", "/tmp/overlay.qcow2",
            "--firmware", "uefi-gpt",
            "--distro", "mint",
            "--platform", "windows11-uefi-gpt",
            "--evidence-dir", "/tmp/ev",
            "--receipt", "/tmp/r.json",
        ]
        self.assertTrue(runner.parse_args(base + ["--baseline-only"]).baseline_only)
        self.assertFalse(runner.parse_args(base).baseline_only)

    def test_bounded_process_async_execution_and_no_dism_retry(self):
        import re
        import shutil
        import subprocess
        script = runner.guest_seed.WINDOWS_COLLECTOR_PS1
        # Confirm no retry after GASLUX_DISM_TIMEOUT sentinel.
        self.assertIn("GASLUX_DISM_TIMEOUT:*", script)
        self.assertIn("taskkill.exe", script)
        self.assertIn("Send-CollectorOpOnce", script)
        m = re.search(
            r"(function Invoke-BoundedProcess\b.*?\n\})\r?\n\r?\nfunction Assert-RecoveryImage\b",
            script,
            re.DOTALL,
        )
        self.assertIsNotNone(m, "Invoke-BoundedProcess not found")
        fn_src = m.group(1)
        ps_bin = shutil.which("pwsh") or shutil.which("powershell.exe") or shutil.which("powershell")
        self.assertIsNotNone(ps_bin, "No PowerShell binary available")

        def run_ps(body: str):
            return subprocess.run(
                [ps_bin, "-NoProfile", "-NonInteractive", "-Command", f"{fn_src}\n{body}"],
                capture_output=True, text=True, timeout=30,
            )

        # 1. Success path returns ExitCode=0 and StdOut.
        ok = run_ps(
            '$r = Invoke-BoundedProcess -FileName "powershell.exe" '
            '-Arguments "-NoProfile -Command Write-Output OK_MARKER" -TimeoutSeconds 15; '
            'if ($r.ExitCode -ne 0 -or $r.StdOut.Trim() -ne "OK_MARKER") { exit 9 }; '
            'Write-Output "BOUNDED_OK"'
            if "powershell" in Path(ps_bin).name.lower()
            else '$r = Invoke-BoundedProcess -FileName "pwsh" '
                 '-Arguments "-NoProfile -Command Write-Output OK_MARKER" -TimeoutSeconds 15; '
                 'if ($r.ExitCode -ne 0 -or $r.StdOut.Trim() -ne "OK_MARKER") { exit 9 }; '
                 'Write-Output "BOUNDED_OK"'
        )
        self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)
        self.assertIn("BOUNDED_OK", ok.stdout)

        # 2. Timeout path kills child tree and raises GASLUX_DISM_TIMEOUT with terminated=True.
        child_arg = "-NoProfile -Command Start-Sleep -Seconds 30"
        ps_name = Path(ps_bin).name
        timed = run_ps(
            f'try {{ Invoke-BoundedProcess -FileName "{ps_name}" '
            f'-Arguments "{child_arg}" -TimeoutSeconds 1; exit 9 }} '
            'catch { Write-Output $_.Exception.Message; exit 0 }'
        )
        self.assertEqual(timed.returncode, 0, timed.stdout + timed.stderr)
        self.assertIn("GASLUX_DISM_TIMEOUT:", timed.stdout)
        self.assertIn("terminated=True", timed.stdout)

        # 3. Non-zero exit path preserves ExitCode and StdErr.
        fail = run_ps(
            f'$r = Invoke-BoundedProcess -FileName "{ps_name}" '
            '-Arguments "-NoProfile -Command [Console]::Error.WriteLine(\'BOOM\'); exit 7" -TimeoutSeconds 15; '
            'Write-Output "RC=$($r.ExitCode) ERR=$($r.StdErr.Trim())"'
        )
        self.assertEqual(fail.returncode, 0, fail.stdout + fail.stderr)
        self.assertIn("RC=7", fail.stdout)
        self.assertIn("ERR=BOOM", fail.stdout)

    def test_serial_drain_reads_through_eof_and_fails_on_incomplete_stream(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc = mock.Mock()
            proc.stdout.fileno.return_value = 19
            proc.poll.return_value = 0
            path = Path(tmp) / "serial.log"
            console = runner.SerialConsole(proc, path)
            try:
                with mock.patch.object(runner.select, "select", return_value=([19], [], [])), \
                     mock.patch.object(runner.os, "read", side_effect=[b"late error\n", b""]):
                    console.drain_until_eof()
                self.assertEqual(path.read_bytes(), b"late error\n")
                with self.assertRaises(runner.HarnessError):
                    console.drain_until_eof(timeout_s=0)
                proc.stdout = None
                with self.assertRaises(runner.HarnessError):
                    console.drain_until_eof()
            finally:
                console.close()
            limited = runner.SerialConsole(mock.Mock(), Path(tmp) / "limited.log", max_bytes=2)
            try:
                with self.assertRaises(runner.HarnessError):
                    limited._record(b"large")
                self.assertEqual(limited.log_path.read_bytes(), b"")
            finally:
                limited.close()

    def test_owned_chain_witness_guards_baseline_and_offline_audit(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            overlay = root / "overlay.qcow2"
            backing = root / "base.qcow2"
            overlay.touch()
            backing.touch()
            args = runner.parse_args([
                "--overlay", str(overlay), "--owned-backing-image", str(backing),
                "--persist-overlay", "--force-tcg", "--firmware", "uefi-gpt",
                "--distro", "mint", "--ovmf-code", str(overlay), "--ovmf-vars", str(overlay),
                "--platform", "windows11-uefi-gpt", "--coordinate-windows-collector",
                "--evidence-dir", tmp, "--receipt", str(root / "receipt.json"),
            ])
            with mock.patch.object(runner, "capture_owned_image_chain",
                                   side_effect=runner.HarnessError("bad backing")), \
                 mock.patch.object(runner.subprocess, "Popen") as spawn:
                with self.assertRaises(runner.HarnessError):
                    runner.run_lifecycle(args)
                spawn.assert_not_called()

            witness = runner.OwnedImageChain(root, overlay, backing, (1, 2), (1, 3), "a" * 64, 4096)

            def start(*args, **kwargs):
                (root / "base_windows_boot-serial.log").write_text(
                    "GASLUX_WIN_READY\nGASLUX_SHUTDOWN_REQUEST=baseline\n"
                    + "".join(f"GASLUX_INTEGRITY_{key}={'a'*64}\n"
                              for key in ("ESP", "WINRE", "DATA")),
                    encoding="utf-8",
                )
                proc = mock.Mock(returncode=0)
                proc.poll.side_effect = [None, 0]
                return proc

            for changed in (False, True):
                with self.subTest(changed=changed), \
                     mock.patch.object(runner, "capture_owned_image_chain", return_value=witness), \
                     mock.patch.object(runner, "revalidate_owned_image_chain",
                                       side_effect=runner.HarnessError("changed") if changed else None) as verify, \
                     mock.patch.object(runner.subprocess, "Popen", side_effect=start) as spawn, \
                     mock.patch.object(runner, "windows_monitor"), \
                     mock.patch.object(runner, "SerialConsole"), \
                     mock.patch.object(runner, "request_windows_collector_phase"), \
                     mock.patch.object(runner, "verify_windows_identity",
                                       return_value={"build": "26100", "edition": "Enterprise"}), \
                     mock.patch.object(
                         runner, "confirm_windows_shutdown_with_console",
                         return_value={"event": "SHUTDOWN",
                                       "data": {"guest": True, "reason": "guest-shutdown"}},
                     ), \
                     mock.patch.object(runner, "offline_bcd", return_value="b" * 64) as audit:
                    receipt = runner.run_lifecycle(args)
                verify.assert_called_once_with(witness)
                self.assertEqual(spawn.call_count, 1)
                self.assertEqual(audit.call_count, 0 if changed else 1)
                self.assertEqual(receipt["phases"][0]["verified"], not changed)
                self.assertEqual(receipt["owned_image_chain"]["after_baseline_checked"], not changed)
                self.assertFalse(receipt["owned_image_chain"]["source_authenticated"])
                self.assertFalse(receipt["owned_image_chain"]["transaction_binding_verified"])
                self.assertFalse(receipt["owned_image_chain"]["checkpoint_verified"])
                self.assertFalse(any(row["executed"] for row in receipt["phases"][1:]))
                self.assertFalse(receipt["full_lifecycle_verified"])

    def test_missing_baseline_phase_request_blocks_offline_and_handoff(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            overlay = root / "overlay.qcow2"
            overlay.touch()
            args = runner.parse_args([
                "--overlay", str(overlay), "--owned-backing-image", str(overlay),
                "--persist-overlay", "--force-tcg",
                "--firmware", "uefi-gpt", "--distro", "mint", "--run-id", "run-123",
                "--platform", "windows11-uefi-gpt",
                "--ovmf-code", str(overlay), "--ovmf-vars", str(overlay),
                "--coordinate-windows-collector", "--evidence-dir", tmp,
                "--receipt", str(root / "receipt.json"),
            ])
            proc = mock.Mock(returncode=0)
            proc.poll.return_value = 0
            with mock.patch.object(runner.subprocess, "Popen", return_value=proc) as spawn, \
                 mock.patch.object(runner, "capture_owned_image_chain",
                                   return_value=mock.Mock(virtual_size=4096)), \
                 mock.patch.object(runner, "windows_monitor"), \
                 mock.patch.object(runner, "request_windows_collector_phase", side_effect=TimeoutError), \
                 mock.patch.object(runner, "confirm_windows_shutdown") as shutdown, \
                 mock.patch.object(runner, "offline_bcd") as audit:
                receipt = runner.run_lifecycle(args)
            self.assertEqual(spawn.call_count, 1)
            shutdown.assert_not_called()
            audit.assert_not_called()
            self.assertFalse(receipt["phases"][0]["verified"])
            self.assertFalse(any(row["executed"] for row in receipt["phases"][1:]))
            self.assertFalse(receipt["full_lifecycle_verified"])

    def test_return_consumer_requires_clean_qmp_shutdown_before_offline_audit(self):
        for clean, late_failure in ((False, ""), (True, ""), (True, "error"), (True, "no-eof")):
            with self.subTest(clean=clean, late_failure=late_failure), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                overlay = root / "overlay.qcow2"
                overlay.touch()
                args = runner.parse_args([
                    "--overlay", str(overlay), "--owned-backing-image", str(overlay),
                    "--persist-overlay", "--force-tcg",
                    "--firmware", "uefi-gpt", "--distro", "mint", "--run-id", "run-123",
                    "--platform", "windows11-uefi-gpt",
                    "--ovmf-code", str(overlay), "--ovmf-vars", str(overlay),
                    "--coordinate-windows-collector", "--evidence-dir", tmp,
                    "--receipt", str(root / "receipt.json"),
                ])
                commands = []
                sent = []

                def start(cmd, **kwargs):
                    commands.append(cmd)
                    if len(commands) == 1:
                        (root / "base_windows_boot-serial.log").write_text(
                            "GASLUX_WIN_READY\nGASLUX_SHUTDOWN_REQUEST=baseline\n"
                            + "".join(f"GASLUX_INTEGRITY_{key}={'a'*64}\n"
                                      for key in ("ESP", "WINRE", "DATA")),
                            encoding="utf-8",
                        )
                    proc = mock.Mock(returncode=0)
                    proc.poll.side_effect = [None, 0]
                    return proc

                class FakeConsole:
                    def __init__(self, proc, path, *, max_bytes=None):
                        self.buf = bytearray()
                        self.path = path
                        self.phase = "baseline" if path.name.startswith("base_") else "return"
                        self.reads = 0

                    def read_until(self, patterns, timeout_s):
                        self.reads += 1
                        if self.reads == 1:
                            chunk = f"GASLUX_COLLECTOR_WAIT={self.phase}:run-123\n".encode()
                        else:
                            ready = "GASLUX_WIN_READY" if self.phase == "baseline" else "GASLUX_WINDOWS_RETURN_OK"
                            chunk = (
                                ready + "\n"
                                + "".join(f"GASLUX_INTEGRITY_{key}={'a'*64}\n"
                                          for key in ("ESP", "WINRE", "DATA"))
                                + f"GASLUX_SHUTDOWN_REQUEST={self.phase}\n"
                            ).encode()
                        self.buf.extend(chunk)
                        self.path.write_bytes(self.buf)
                        return next(pattern for pattern in patterns if pattern in self.buf)

                    def sendline(self, line):
                        sent.append(line)

                    def drain_until_eof(self, stop_event=None):
                        if self.phase == "return" and late_failure == "no-eof":
                            raise runner.HarnessError("Serial stream did not reach EOF")
                        if self.phase == "return" and late_failure == "error":
                            self.buf.extend(b"GASLUX_COLLECTOR_ERROR=return/shutdown\n")
                            self.path.write_bytes(self.buf)

                    def close(self):
                        pass

                event = {"event": "SHUTDOWN", "data": {"guest": True, "reason": "guest-shutdown"}}
                shutdown = [event, event if clean else runner.HarnessError("abnormal QEMU exit")]
                phases = (runner.LIFECYCLE_PHASES[0], runner.LIFECYCLE_PHASES[3])
                with mock.patch.object(runner, "LIFECYCLE_PHASES", phases), \
                     mock.patch.object(runner, "capture_owned_image_chain",
                                       return_value=mock.Mock(virtual_size=4096)), \
                     mock.patch.object(runner, "revalidate_owned_image_chain"), \
                     mock.patch.object(runner.subprocess, "Popen", side_effect=start), \
                     mock.patch.object(runner, "windows_monitor"), \
                     mock.patch.object(runner, "SerialConsole", FakeConsole), \
                     mock.patch.object(runner, "confirm_windows_shutdown", side_effect=shutdown), \
                     mock.patch.object(runner, "verify_windows_identity",
                                       return_value={"build": "26100", "edition": "Enterprise"}), \
                     mock.patch.object(runner, "offline_bcd", return_value="b" * 64) as audit:
                    receipt = runner.run_lifecycle(args)

                self.assertEqual(len(commands), 2)
                self.assertIn("stdio", commands[0])
                self.assertIn("stdio", commands[1])
                self.assertEqual(sent, ["GASLUX_COLLECTOR_REQUEST=baseline:run-123",
                                        "GASLUX_COLLECTOR_REQUEST=return:run-123"])
                self.assertEqual(audit.call_count, 2 if clean and not late_failure else 1)
                self.assertEqual(receipt["phases"][1]["verified"], clean and not late_failure)
                self.assertFalse(receipt["full_lifecycle_verified"])

    def test_linux_handoff_never_starts_without_host_transaction_binding(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            overlay = root / "overlay.qcow2"
            overlay.touch()
            iso = root / "mint.iso"
            iso.write_bytes(b"fixture")
            args = runner.parse_args([
                "--overlay", str(overlay), "--owned-backing-image", str(overlay),
                "--persist-overlay", "--force-tcg",
                "--firmware", "uefi-gpt", "--distro", "mint",
                "--platform", "windows11-uefi-gpt",
                "--ovmf-code", str(overlay), "--ovmf-vars", str(overlay),
                "--iso", str(iso), "--iso-sha256", hashlib.sha256(b"fixture").hexdigest(),
                "--evidence-dir", tmp, "--receipt", str(root / "receipt.json"),
            ])

            spawned = []

            def start(*args, **kwargs):
                if spawned:
                    raise AssertionError("Linux QEMU must not start")
                spawned.append(True)
                (root / "base_windows_boot-serial.log").write_text(
                    "GASLUX_WIN_READY\nGASLUX_SHUTDOWN_REQUEST=baseline\n"
                    "GASLUX_INSTALL_OK\nGASLUX_TRANSACTION_ID=guest-assertion\n"
                    + "".join(f"GASLUX_INTEGRITY_{key}={'a'*64}\n"
                              for key in ("ESP", "WINRE", "DATA")),
                    encoding="utf-8",
                )
                proc = mock.Mock(returncode=0)
                proc.poll.side_effect = [None, 0]
                return proc

            for interactive, coordinated in ((False, True), (True, True)):
                with self.subTest(interactive=interactive, coordinated=coordinated):
                    args.interactive_linux = interactive
                    args.coordinate_windows_collector = coordinated
                    spawned.clear()
                    with mock.patch.object(runner.subprocess, "Popen", side_effect=start) as spawn, \
                         mock.patch.object(
                             runner, "capture_owned_image_chain",
                             return_value=mock.Mock(virtual_size=4096),
                         ), \
                         mock.patch.object(runner, "revalidate_owned_image_chain"), \
                         mock.patch.object(runner, "windows_monitor"), \
                    mock.patch.object(runner, "SerialConsole"), \
                         mock.patch.object(runner, "request_windows_collector_phase"), \
                         mock.patch.object(
                             runner, "verify_windows_identity",
                             return_value={"build": "26100", "edition": "Enterprise"},
                         ), \
                         mock.patch.object(runner, "confirm_windows_shutdown_with_console", return_value={
                             "event": "SHUTDOWN", "data": {"guest": True, "reason": "guest-shutdown"},
                         }), \
                         mock.patch.object(runner, "confirm_windows_shutdown", return_value={
                             "event": "SHUTDOWN", "data": {"guest": True, "reason": "guest-shutdown"},
                         }), \
                         mock.patch.object(runner, "offline_bcd", return_value="b" * 64):
                        receipt = runner.run_lifecycle(args)

                    self.assertEqual(spawn.call_count, 1)
                    self.assertTrue(receipt["phases"][0]["verified"])
                    handoff = receipt["phases"][1]
                    self.assertFalse(handoff["executed"])
                    self.assertEqual(handoff["skip_reason"], "trusted_transaction_binding_unavailable")
                    self.assertFalse(any(row["executed"] for row in receipt["phases"][1:]))
                    self.assertFalse(receipt["full_lifecycle_verified"])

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
            return runner.confirm_windows_shutdown(proc, (mock.Mock(), io.BytesIO(stream)))

        for stream in (
            b"", event("RESET") + clean, event("POWERDOWN"),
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
        self.assertIn("set -euo pipefail", runner_step)
        self.assertIn("PLATFORM: ${{ matrix.platform }}", runner_step)
        self.assertLess(runner_step.index("lifecycle.create_owned_overlay("),
                        runner_step.index("lifecycle.prepare_owned_windows_collector("))
        self.assertLess(runner_step.index("lifecycle.prepare_owned_windows_collector("),
                        runner_step.index("auto_tests/tools/gaslux_vm_lifecycle_runner.py"))
        self.assertIn("--coordinate-windows-collector", runner_step)
        self.assertIn('--platform "$PLATFORM"', runner_step)
        self.assertIn('--owned-backing-image "$WORKDIR/windows-base.qcow2"', runner_step)
        collector = runner.guest_seed.WINDOWS_COLLECTOR_PS1
        self.assertIn("New-ScheduledTaskTrigger -AtStartup", collector)
        self.assertLess(collector.index('Register-NextCollector "return"'), collector.index("GASLUX_WIN_READY"))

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
            self.assertTrue(any("id=liveefi" in c and "snapshot=on" in c for c in cmd))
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

    def test_live_efi_requires_controlled_snapshot_directory_before_outputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            overlay = root / "overlay.qcow2"
            live_efi = root / "live.img"
            overlay.touch()
            live_efi.touch()
            controlled = root / "qemu-tmp"
            controlled.mkdir(mode=0o700)
            elsewhere = root / "elsewhere"
            elsewhere.mkdir()
            foreign_efi = elsewhere / "live.img"
            foreign_efi.touch()
            with self.assertRaisesRegex(runner.HarnessError, "workspace child"):
                runner.validate_snapshot_tmpdir(overlay, foreign_efi, str(controlled))
            if os.name == "posix":
                controlled.chmod(0o755)
                with self.assertRaisesRegex(runner.HarnessError, "mode 0700"):
                    runner.validate_snapshot_tmpdir(overlay, live_efi, str(controlled))
                controlled.chmod(0o700)
            args = runner.parse_args([
                "--overlay", str(overlay), "--firmware", "uefi-gpt", "--distro", "mint",
                "--owned-backing-image", str(overlay), "--platform", "windows11-uefi-gpt",
                "--coordinate-windows-collector",
                "--live-efi-disk", str(live_efi), "--force-tcg",
                "--evidence-dir", str(root / "evidence"), "--receipt", str(root / "receipt.json"),
            ])
            for value in ("", "relative", str(root)):
                with self.subTest(tmpdir=value), mock.patch.dict(os.environ, {"TMPDIR": value}):
                    with mock.patch.object(runner.subprocess, "Popen") as spawn:
                        with self.assertRaises(runner.HarnessError):
                            runner.run_lifecycle(args)
                        spawn.assert_not_called()
                    self.assertFalse((root / "evidence").exists())

            with mock.patch.dict(os.environ, {"TMPDIR": str(controlled)}), \
                 mock.patch.object(runner, "capture_owned_image_chain",
                                   return_value=mock.Mock(virtual_size=4096)), \
                 mock.patch.object(runner.tempfile, "TemporaryDirectory",
                                   wraps=tempfile.TemporaryDirectory) as temp_factory, \
                 mock.patch.object(runner.boot_harness, "find_ovmf_file",
                                   side_effect=runner.HarnessError("stop before QEMU")):
                with self.assertRaisesRegex(runner.HarnessError, "stop before QEMU"):
                    runner.run_lifecycle(args)
                temp_factory.assert_called_once_with(prefix="gl-", dir=controlled)
            self.assertEqual(list(controlled.iterdir()), [])

            with mock.patch.dict(os.environ, {"TMPDIR": str(controlled)}), \
                 mock.patch.object(runner, "capture_owned_image_chain",
                                   return_value=mock.Mock(virtual_size=4096)), \
                 mock.patch.object(runner.boot_harness, "find_ovmf_file", return_value=overlay), \
                 mock.patch.object(runner.subprocess, "Popen",
                                   side_effect=runner.HarnessError("intercept QEMU")) as spawn:
                with self.assertRaisesRegex(runner.HarnessError, "intercept QEMU"):
                    runner.run_lifecycle(args)
                self.assertEqual(spawn.call_args.kwargs["env"]["TMPDIR"], str(controlled))
                qmp_arg = next(arg for arg in spawn.call_args.args[0] if arg.startswith("unix:"))
                self.assertTrue(qmp_arg.startswith(f"unix:{controlled}{os.sep}gl-"))
            self.assertEqual(list(controlled.iterdir()), [])

    def test_qmp_socket_path_linux_limit_is_checked_in_bytes(self):
        short = Path("/" + "a" * 106)
        long = Path("/" + "a" * 107)
        multibyte = Path("/" + "é" * 54)
        with mock.patch.object(runner.os, "name", "posix"):
            runner.validate_qmp_socket_path(short)
            for path in (long, multibyte):
                with self.subTest(path=path):
                    with self.assertRaisesRegex(runner.HarnessError, "sun_path"):
                        runner.validate_qmp_socket_path(path)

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
        valid = {
            "schemaVersion": 1,
            "planId": "a" * 32,
            "revision": 28,
            "status": "succeeded",
            "phase": "complete",
            "activeStep": None,
            "completedSteps": [
                "windows.preflight-verified",
                "windows.artifacts-verified",
                "windows.recovery-armed",
                "windows.system-volume-shrunk",
                "windows.installer-partition-created",
                "windows.live-media-prepared",
                "windows.temporary-boot-prepared",
                "live.preflight-verified",
                "live.installer-partition-expanded",
                "live.target-filesystem-created",
                "live.distribution-extracted",
                "target.system-configured",
                "target.bootloader-installed",
                "target.installation-verified",
            ],
            "compensatedSteps": [],
            "failure": None,
            "updatedAtUtc": "2026-12-25T03:00:00Z",
        }
        parsed = runner.parse_transaction_ledger(json.dumps(valid))
        self.assertEqual(parsed, valid)

        for label, bad in (
            ("invalid_json", "{not-json"),
            ("not_object", "[]"),
            ("duplicate_json_key", json.dumps(valid)[:-1] + ', "planId": "' + "a" * 32 + '"}'),
            ("wrong_status", json.dumps({**valid, "status": "running"})),
            ("wrong_phase", json.dumps({**valid, "phase": "live"})),
            ("unknown_property", json.dumps({**valid, "recoveryRunId": "a" * 32})),
            ("missing_revision", json.dumps({k: v for k, v in valid.items() if k != "revision"})),
            ("invalid_plan_id", json.dumps({**valid, "planId": "run-1"})),
            ("missing_step", json.dumps({**valid, "completedSteps": valid["completedSteps"][:-1]})),
            ("duplicate_step", json.dumps({
                **valid, "completedSteps": valid["completedSteps"] + [valid["completedSteps"][0]],
            })),
            ("out_of_order", json.dumps({**valid, "completedSteps": valid["completedSteps"][::-1]})),
            ("active_step", json.dumps({**valid, "activeStep": "target.installation-verified"})),
            ("invalid_time", json.dumps({**valid, "updatedAtUtc": "not-a-time"})),
            ("has_failure", json.dumps({
                **valid, "failure": {"code": "x", "message": "failure", "component": "live"},
            })),
        ):
            with self.subTest(label=label), self.assertRaises(runner.HarnessError):
                runner.parse_transaction_ledger(bad)

        with mock.patch.object(
            runner.importlib.util, "spec_from_file_location", return_value=None
        ), self.assertRaisesRegex(runner.HarnessError, "validator"):
            runner.parse_transaction_ledger(json.dumps(valid))

        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "serial.log"
            log.write_text(
                "GASLUX_GUEST_AUTH=root:8f1c2d3e-4a5b-4c6d-8e7f-90a1b2c3d4e5:51714971866-1\n"
                "GASLUX_INSTALL_OK\nGASLUX_INSTALLER_RC=0\nGASLUX_LEDGER_JSON=" +
                json.dumps(valid) + "\n", encoding="utf-8")
            console = mock.Mock(log_path=log)
            info = runner._drive_linux_phase(
                phase_name="linux_install_handoff", console=console, distro="mint",
                run_id="51714971866-1", linux_user="gaslux", linux_password="", timeout_s=1,
            )
            self.assertEqual(info["plan_id"], "a" * 32)
            self.assertEqual(info["ledger_source"], "guest_serial_untrusted")
            self.assertTrue(info["guest_authenticated"])
            self.assertEqual(info["guest_auth"]["login_user"], "mint")
            self.assertEqual(info["guest_auth"]["run_id"], "51714971866-1")

            for label, text in (
                ("missing_ledger", "GASLUX_INSTALL_OK\nGASLUX_INSTALLER_RC=0\n"),
                ("missing_success_marker", "GASLUX_INSTALLER_RC=0\nGASLUX_LEDGER_JSON=" +
                 json.dumps(valid) + "\n"),
                ("invalid_ledger", "GASLUX_INSTALL_OK\nGASLUX_INSTALLER_RC=0\n"
                 "GASLUX_LEDGER_JSON={\"status\":\"completed\"}\n"),
            ):
                with self.subTest(label=label):
                    log.write_text(text, encoding="utf-8")
                    with self.assertRaises(runner.HarnessError):
                        runner._drive_linux_phase(
                            phase_name="linux_install_handoff", console=console, distro="mint",
                            run_id="51714971866-1", linux_user="gaslux", linux_password="",
                            timeout_s=1,
                        )

    def test_guest_console_auth_proof_fails_closed_on_mismatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "serial.log"
            console = mock.Mock(log_path=log)
            for text, reason in (
                ("", "marker missing"),
                ("GASLUX_GUEST_AUTH=mint:8f1c2d3e-4a5b-4c6d-8e7f-90a1b2c3d4e5:run-1\n",
                 "wrong effective user"),
                ("GASLUX_GUEST_AUTH=root:8f1c2d3e-4a5b-4c6d-8e7f-90a1b2c3d4e5:other-run\n",
                 "wrong run id"),
            ):
                with self.subTest(reason=reason):
                    log.write_text(text, encoding="utf-8")
                    with self.assertRaises(runner.HarnessError):
                        runner._prove_guest_console_auth(
                            console, {}, phase_name="installed_linux_boot",
                            login_user="gaslux", expected_user="root",
                            run_id="run-1", timeout_s=1,
                        )
            log.write_text(
                "GASLUX_GUEST_AUTH=root:8f1c2d3e-4a5b-4c6d-8e7f-90a1b2c3d4e5:run-1\n",
                encoding="utf-8",
            )
            info = {}
            proof = runner._prove_guest_console_auth(
                console, info, phase_name="installed_linux_boot",
                login_user="gaslux", expected_user="root", run_id="run-1", timeout_s=1,
            )
            self.assertTrue(proof["authenticated"])
            self.assertEqual(proof["login_user"], "gaslux")
            self.assertEqual(info["guest_auth"], proof)

    def test_main_returns_nonzero_for_incomplete_real_lifecycle(self):
        argv = [
            "--overlay", "/tmp/overlay.qcow2", "--firmware", "uefi-gpt",
            "--distro", "mint", "--evidence-dir", "/tmp/evidence",
            "--receipt", "/tmp/receipt.json",
        ]
        with mock.patch.object(runner, "run_lifecycle",
                               return_value={"full_lifecycle_verified": False}):
            self.assertEqual(runner.main(argv), 3)
        with mock.patch.object(runner, "run_lifecycle",
                               return_value={"full_lifecycle_verified": False}):
            self.assertEqual(runner.main(argv + ["--dry-run"]), 0)
        with mock.patch.object(runner, "run_lifecycle",
                               return_value={"full_lifecycle_verified": True}):
            self.assertEqual(runner.main(argv), 0)

    def test_parse_transaction_ledger_rejects_noncanonical_fixture(self):
        noncanonical = json.dumps({
            "schemaVersion": 1, "planId": "a" * 32, "status": "completed",
            "phase": "completed",
            "completedSteps": ["windows.preflight-verified", "linux.completed"],
            "failure": None, "recoveryRunId": "run-1",
        })
        with self.assertRaises(runner.HarnessError):
            runner.parse_transaction_ledger(noncanonical)

    def test_confirm_guest_shutdown_handles_reset_and_forced_exit(self):
        def evt(name, **data):
            return (json.dumps({"event": name, "data": data}) + "\n").encode()

        proc = mock.Mock()
        proc.wait.return_value = 0
        # Expected RESET succeeds when expect_reset=True.
        self.assertEqual(
            runner.confirm_guest_shutdown(proc, (mock.Mock(), io.BytesIO(evt("RESET"))), expect_reset=True),
            {"event": "RESET", "data": {}},
        )
        # Unexpected RESET fails closed when expect_reset=False.
        with self.assertRaises(runner.HarnessError):
            runner.confirm_guest_shutdown(proc, (mock.Mock(), io.BytesIO(evt("RESET"))), expect_reset=False)
        # SIGKILL (-9) after SHUTDOWN fails closed.
        proc.wait.return_value = -9
        with self.assertRaises(runner.HarnessError):
            runner.confirm_guest_shutdown(
                proc, (mock.Mock(), io.BytesIO(evt("SHUTDOWN", guest=True, reason="guest-shutdown")))
            )

    def test_qmp_screendump_returns_status(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "fail.ppm"
            out.write_bytes(b"P6")
            sock = mock.Mock()
            ok = runner.qmp_screendump((sock, io.BytesIO(b'{"return": {}}\n')), out)
            self.assertTrue(ok)
            fail = runner.qmp_screendump((sock, io.BytesIO(b'{"error": {"desc": "no"}}\n')), out)
            self.assertFalse(fail)
            disc = runner.qmp_screendump((sock, io.BytesIO(b"")), out)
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

    def test_package_update_command_selection(self):
        nobara_cmd = runner._package_update_command("nobara")
        self.assertIn("dnf -y upgrade", nobara_cmd)
        self.assertIn("gpgcheck=1", nobara_cmd)
        self.assertIn("dnf check-upgrade", nobara_cmd)
        self.assertIn("tzdata ca-certificates curl bash nobara-release", nobara_cmd)
        self.assertIn("nobara-release", nobara_cmd)
        self.assertIn("apt-get -y --only-upgrade install", runner._package_update_command("mint"))
        self.assertIn("apt-get -y --only-upgrade install", runner._package_update_command("zorin"))
        self.assertIn("base-files", runner._package_update_command("mint"))
        self.assertNotIn("gaslux-update-fixture", runner._package_update_command("mint"))
        self.assertEqual(runner._package_name("mint"), "base-files")
        self.assertEqual(runner._package_name("nobara"), "nobara-release")
        self.assertEqual(runner._package_name("cachyos"), "cachyos-release")
        cachy_cmd = runner._package_update_command("cachyos")
        self.assertIn("pacman -Syu --noconfirm", cachy_cmd)
        self.assertNotIn("pacman -Sy --noconfirm", cachy_cmd)
        self.assertIn("assess_pacman_policy", cachy_cmd)
        self.assertIn("pacman-conf --repo-list", cachy_cmd)
        self.assertIn("pacman-conf --repo \"$r\" SigLevel", cachy_cmd)
        self.assertIn("core extra cachyos", cachy_cmd)
        self.assertIn("mkinitcpio -P", cachy_cmd)
        self.assertIn("grub-script-check /boot/grub/grub.cfg", cachy_cmd)
        self.assertEqual(runner._package_name("bazzite"), "bazzite-deployment")
        bazzite_cmd = runner._package_update_command("bazzite")
        self.assertIn("bootc upgrade", bazzite_cmd)
        self.assertIn("rpm-ostree upgrade", bazzite_cmd)
        self.assertNotIn("dnf -y upgrade", bazzite_cmd)
        self.assertNotIn("apt-get", bazzite_cmd)
        popos_cmd = runner._package_update_command("popos")
        self.assertIn("kernelstub", popos_cmd)
        self.assertIn("/boot/efi/loader/loader.conf", popos_cmd)
        self.assertIn("grub-script-check /boot/grub/grub.cfg", runner._package_update_command("mint"))
        self.assertIn("grub-script-check /boot/grub/grub.cfg", runner._package_update_command("zorin"))
        self.assertIn("grub-script-check /boot/grub/grub.cfg", runner._package_update_command("q4os"))
        prod_rb = runner._rollback_shell_command("run-rb-1", run_product=True)
        self.assertNotIn("rm -rf /boot/efi/EFI/Libertix", prod_rb)
        self.assertNotIn("--rollback-lab-vm", prod_rb)
        self.assertIn("production_windows_uninstall_required", prod_rb)
        self.assertIn("ROLLBACK_MODE=production_windows_required", prod_rb)
        lab_rb = runner._rollback_shell_command("run-rb-1", run_product=False)
        self.assertIn("ROLLBACK_MODE=lab_only_cleanup", lab_rb)
        self.assertIn("ROLLBACK_MODE=lab_adapter", lab_rb)
        # Verify production Windows uninstall contract symbols exist in UninstallLinux.xaml.cs.
        uninstall_cs = (
            Path(__file__).resolve().parents[2] / "Pages" / "UninstallLinux.xaml.cs"
        ).read_text(encoding="utf-8")
        for sym in (
            "RecoveryCodeUpgrade.Prepare",
            "-VerifiedUninstall",
            "InstallationStateMachine.GetRollbackProgressPercent",
            "InstalledLinuxRecoveryLocator.VerifyRollbackResult",
        ):
            self.assertIn(sym, uninstall_cs)
        with self.assertRaises(runner.HarnessError):
            runner._package_update_command("unknown-distro")

    def test_bazzite_update_reboot_verifies_booted_deployment_identity(self):
        before = "sha256:" + "1" * 64
        after = "sha256:" + "2" * 64
        base_lines = [
            "GASLUX_RUN_ID=bazz-1",
            "GASLUX_LINUX_ID=bazzite",
            "GASLUX_ROOT_FSTYPE=btrfs",
            "GASLUX_ROOT_UUID=11111111-2222-3333-4444-555555555555",
            "GASLUX_BOOT_ID=new-boot-id-2",
            f"GASLUX_PKG_BEFORE={before}",
            f"GASLUX_PKG_AFTER={after}",
            f"GASLUX_KERNEL_SHA256={'a' * 64}",
            "GASLUX_UPDATE_REBOOT_OK",
        ]
        # 1. Genuine booted new deployment passes.
        ok, _, errs = runner.guest_seed.verify_update_reboot_evidence(
            "\n".join(base_lines + [
                f"GASLUX_PKG_INSTALLED={after}",
                f"GASLUX_BOOTED_DEPLOYMENT_ID={after}",
            ]),
            expected_distro="bazzite",
            expected_root_uuid="11111111-2222-3333-4444-555555555555",
            previous_boot_id="old-boot-id-1",
            run_id="bazz-1",
        )
        self.assertTrue(ok, errs)
        # 2. Staged-but-unbooted deployment (booted == before) fails closed.
        ok, _, errs = runner.guest_seed.verify_update_reboot_evidence(
            "\n".join(base_lines + [
                f"GASLUX_PKG_INSTALLED={after}",
                f"GASLUX_BOOTED_DEPLOYMENT_ID={before}",
            ]),
            expected_distro="bazzite",
            expected_root_uuid="11111111-2222-3333-4444-555555555555",
            previous_boot_id="old-boot-id-1",
            run_id="bazz-1",
        )
        self.assertFalse(ok)
        self.assertIn("booted_deployment_mismatch", errs)
        # 3. Missing booted deployment identity fails closed.
        ok, _, errs = runner.guest_seed.verify_update_reboot_evidence(
            "\n".join(base_lines + [f"GASLUX_PKG_INSTALLED={after}"]),
            expected_distro="bazzite",
            expected_root_uuid="11111111-2222-3333-4444-555555555555",
            previous_boot_id="old-boot-id-1",
            run_id="bazz-1",
        )
        self.assertFalse(ok)
        self.assertIn("missing_booted_deployment_id", errs)

    def test_verify_product_uninstall_markers_behavioral(self):
        good = "\n".join([
            "GASLUX_RUN_ID=pu-1",
            "GASLUX_UNINSTALL_MODE=windows_product_uninstall",
            "GASLUX_UNINSTALL_DRIVER=drive_installed_linux_uninstall.ps1",
            "GASLUX_UNINSTALL_ACTION_INSPECT=OK",
            "GASLUX_UNINSTALL_ACTION_REQUEST=OK",
            "GASLUX_UNINSTALL_ACTION_CONFIRM=OK",
            "GASLUX_UNINSTALL_ACTION_COMPLETE=OK",
            "GASLUX_UNINSTALL_PROGRESS=100",
            "GASLUX_UNINSTALL_RESULT=OK",
            "GASLUX_WINDOWS_UNINSTALL_OK",
        ])
        ok, _, errs = runner.guest_seed.verify_product_uninstall_markers(good, run_id="pu-1")
        self.assertTrue(ok, errs)
        # Reject lab_adapter / non-product mode.
        bad_mode = good.replace("windows_product_uninstall", "lab_adapter")
        ok, _, errs = runner.guest_seed.verify_product_uninstall_markers(bad_mode, run_id="pu-1")
        self.assertFalse(ok)
        self.assertIn("missing_windows_product_uninstall_mode", errs)
        # Reject incomplete progress.
        bad_prog = good.replace("GASLUX_UNINSTALL_PROGRESS=100", "GASLUX_UNINSTALL_PROGRESS=85")
        ok, _, errs = runner.guest_seed.verify_product_uninstall_markers(bad_prog, run_id="pu-1")
        self.assertFalse(ok)
        self.assertIn("uninstall_progress_not_100", errs)
        # Reject missing driver result marker.
        bad_res = good.replace("GASLUX_UNINSTALL_RESULT=OK", "")
        ok, _, errs = runner.guest_seed.verify_product_uninstall_markers(bad_res, run_id="pu-1")
        self.assertFalse(ok)
        self.assertIn("missing_uninstall_result_ok", errs)

    def test_seed_bundle_stages_uninstall_driver_and_interactive_launcher(self):
        with tempfile.TemporaryDirectory() as tmp:
            bundle = runner.guest_seed.write_guest_seed_bundle(
                Path(tmp), distro="mint", firmware="uefi-gpt", run_id="bundle-1"
            )
            self.assertIn("drive_installed_linux_uninstall.ps1", bundle["files"])
            self.assertIn("launch_libertix_elevated.ps1", bundle["files"])
            self.assertTrue((Path(tmp) / "drive_installed_linux_uninstall.ps1").is_file())
            self.assertTrue((Path(tmp) / "launch_libertix_elevated.ps1").is_file())

    def test_register_next_collector_propagates_identity_without_rerunning_install(self):
        ps1 = runner.guest_seed.WINDOWS_COLLECTOR_PS1
        # Execute the real ordering invariant: uninstall precedes integrity collection.
        self.assertLess(
            ps1.index("if ($RunProduct -and $Phase -eq 'post_uninstall')"),
            ps1.index("foreach ($field in $checks.Keys)"),
        )
        # Verify return carries -ExpectedProductSha256 WITHOUT -RunProduct, and
        # post_uninstall receives both -RunProduct and -ExpectedProductSha256.
        fn_start = ps1.index("function Register-NextCollector")
        fn_end = ps1.index("function Register-FirstBootSettle")
        fn_body = ps1[fn_start:fn_end]
        return_block = "\n".join(
            line for line in fn_body[
                fn_body.index('if ($NextPhase -eq "return")'):
                fn_body.index('if ($NextPhase -eq "post_uninstall"')
            ].splitlines()
            if not line.lstrip().startswith("#")
        )
        self.assertIn("-ExpectedProductSha256", return_block)
        self.assertNotIn("-RunProduct", return_block)
        pu_block = fn_body[fn_body.index('if ($NextPhase -eq "post_uninstall"'):fn_body.index("if ($ShutdownAfterCollection)")]
        self.assertIn("-RunProduct -ExpectedProductSha256", pu_block)
        # Verify Invoke-GasluxProductUninstall is defined BEFORE its call site
        # and reuses launch_libertix_elevated.ps1 directly (no duplicated schtasks).
        self.assertLess(
            ps1.index("function Invoke-GasluxProductUninstall {"),
            ps1.index("if ($RunProduct -and $Phase -eq 'post_uninstall')"),
        )
        fn_u_start = ps1.index("function Invoke-GasluxProductUninstall {")
        fn_u_end = ps1.index("function Start-GasluxProduct {")
        fn_u_body = ps1[fn_u_start:fn_u_end]
        self.assertIn("launch_libertix_elevated.ps1", fn_u_body)
        self.assertNotIn("schtasks.exe", fn_u_body)
        self.assertIn("LAUNCHER_PID=", fn_u_body)

    def test_update_verify_sets_bootnext_windows_before_poweroff(self):
        run_id = "upd-bn-1"
        boot_id_prev = "11111111-1111-1111-1111-111111111111"
        boot_id_new = "22222222-2222-2222-2222-222222222222"
        sent: list[str] = []

        class _FakeUpdateConsole:
            def __init__(self, log_path: Path):
                self.log_path = log_path
                self.buf = bytearray()

            def clear_buf(self):
                self.buf.clear()

            def sendline(self, line: str):
                sent.append(line)
                if line == "gaslux":
                    self.buf.extend(b"Password: ")
                elif line == "pw":
                    self.buf.extend(b"$ ")
                elif line == "sudo -i":
                    self.buf.extend(b"# ")
                elif "GUEST_AUTH" in line:
                    self.log_path.write_text(
                        f"GASLUX_GUEST_AUTH=root:{boot_id_new}:{run_id}\n",
                        encoding="utf-8",
                    )
                    self.buf.extend(b"GASLUX_GUEST_AUTH=")
                elif "mount -o ro LABEL=GASLUXSEED" in line:
                    self.buf.extend(b"# ")
                elif "collect-linux-evidence.sh update_reboot" in line:
                    with self.log_path.open("a", encoding="utf-8") as fh:
                        fh.write(
                            f"GASLUX_RUN_ID={run_id}\n"
                            "GASLUX_UPDATE_VERIFY_RC=0\n"
                            "Boot0001* Windows Boot Manager\tHD(1,GPT,00000000-0000-0000-0000-000000000000,0x800,0x32000)/File(\\EFI\\Microsoft\\Boot\\bootmgfw.efi)\n"
                            "GASLUX_EFI_UPDATE_LIST_DONE\n"
                        )
                    self.buf.extend(b"GASLUX_UPDATE_VERIFY_RC=0\nGASLUX_EFI_UPDATE_LIST_DONE\n")

            def read_until(self, tokens, timeout_s=0):
                for tok in tokens:
                    if tok in self.buf:
                        return tok
                if b"login:" in tokens:
                    return b"login:"
                raise TimeoutError(f"missing {tokens}")

            def drain(self, timeout_s=0):
                pass

        with tempfile.TemporaryDirectory() as tmp:
            con = _FakeUpdateConsole(Path(tmp) / "serial.log")
            info = runner._drive_linux_phase(
                phase_name="update_verify",
                console=con,
                distro="mint",
                run_id=run_id,
                linux_user="gaslux",
                linux_password="pw",
                timeout_s=60.0,
                previous_boot_id=boot_id_prev,
                expected_root_uuid="aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
                pkg_before="1.0",
                pkg_after="1.1",
                run_product=True,
                firmware="uefi-gpt",
            )
            self.assertEqual(info["windows_boot_num"], "0001")
            self.assertEqual(sent[-1], "efibootmgr --bootnext 0001 && (systemctl poweroff || poweroff)")
            # BIOS / non-product lab path does not emit efibootmgr --bootnext.
            bios_con = _FakeUpdateConsole(Path(tmp) / "serial-bios.log")
            sent.clear()
            runner._drive_linux_phase(
                phase_name="update_verify",
                console=bios_con,
                distro="mint",
                run_id=run_id,
                linux_user="gaslux",
                linux_password="pw",
                timeout_s=60.0,
                previous_boot_id=boot_id_prev,
                expected_root_uuid="aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
                pkg_before="1.0",
                pkg_after="1.1",
                run_product=False,
                firmware="bios-mbr",
            )
            self.assertEqual(sent[-1], "systemctl poweroff || poweroff")

    def test_media_barrier_holds_on_uefi_and_bios_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            overlay = root / "overlay.qcow2"
            iso = root / "mint.iso"
            live_efi = root / "live.img"
            ovmf_code = root / "CODE.fd"
            ovmf_vars = root / "VARS.fd"
            for path in (overlay, iso, live_efi, ovmf_code, ovmf_vars):
                path.write_bytes(b"fixture")
            common = dict(
                overlay=overlay, kvm_available=False, memory_mb=1024, cpus=1,
                serial_log=root / "serial.log", iso_path=iso,
            )
            for firmware in ("uefi-gpt", "bios-mbr"):
                with self.subTest(firmware=firmware):
                    extra = (
                        dict(ovmf_code=ovmf_code, ovmf_vars_copy=ovmf_vars, live_efi_disk=live_efi)
                        if firmware == "uefi-gpt" else {}
                    )
                    with self.assertRaisesRegex(
                        runner.HarnessError, "guest_media_before_checkpoint"
                    ):
                        runner.build_phase_qemu_command(
                            firmware=firmware, boot_from_cdrom=True,
                            require_pre_linux_checkpoint=True, **common, **extra,
                        )
                    with mock.patch.object(runner, "validate_regular_file_path"):
                        argv = runner.build_phase_qemu_command(
                            firmware=firmware, boot_from_cdrom=True,
                            pre_linux_checkpoint=object(),
                            require_pre_linux_checkpoint=True, **common, **extra,
                        )
                    self.assertIn(str(iso), " ".join(argv))

    def test_product_binding_verifies_sha_and_candidate(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            exe = root / "GASLUX.exe"
            exe.write_bytes(b"compiled-product")
            exe_sha = hashlib.sha256(b"compiled-product").hexdigest()
            head = "a" * 40
            manifest = root / "product-build.json"
            manifest.write_text(json.dumps({
                "schema": "gaslux-product-build-v1",
                "candidate_sha": head,
                "exe_sha256": exe_sha,
            }), encoding="utf-8")
            receipt = runner.verify_product_binding(
                exe, manifest, exe_sha, candidate_head=head, base_sha="b" * 40,
            )
            self.assertTrue(receipt["verified"])
            self.assertEqual(receipt["sha256"], exe_sha)
            self.assertEqual(receipt["candidate_sha"], head)

            with self.assertRaisesRegex(runner.HarnessError, "SHA-256 mismatch"):
                runner.verify_product_binding(
                    exe, manifest, "c" * 64, candidate_head=head, base_sha=None)
            with self.assertRaisesRegex(runner.HarnessError, "different candidate SHA"):
                runner.verify_product_binding(
                    exe, manifest, exe_sha, candidate_head="d" * 40, base_sha=head)
            forged = root / "forged.json"
            forged.write_text(json.dumps({
                "schema": "gaslux-product-build-v1",
                "candidate_sha": head,
                "exe_sha256": "e" * 64,
            }), encoding="utf-8")
            with self.assertRaisesRegex(runner.HarnessError, "SHA-256 mismatch"):
                runner.verify_product_binding(
                    exe, forged, "e" * 64, candidate_head=head, base_sha=None)
            exe.write_bytes(b"tampered-product")
            with self.assertRaisesRegex(runner.HarnessError, "SHA-256 mismatch"):
                runner.verify_product_binding(
                    exe, manifest, exe_sha, candidate_head=head, base_sha=None)

    def test_lifecycle_workflow_p0_contracts_extended(self):
        wf_path = Path(__file__).resolve().parents[2] / ".github" / "workflows" / "gaslux-agent-lifecycle-research.yml"
        text = wf_path.read_text(encoding="utf-8")
        lifecycle_section = text.split("\n  full-installed-lifecycle:\n", 1)[1]
        self.assertIn("--run-id ", lifecycle_section)
        self.assertIn("--interactive-linux", lifecycle_section)
        self.assertIn("build_live_boot_efi_disk", lifecycle_section)
        self.assertIn('--live-efi-disk "$live_efi_disk"', lifecycle_section)
        self.assertIn("grub-efi-amd64-bin", lifecycle_section)
        self.assertIn("mtools dosfstools gdisk", lifecycle_section)
        self.assertIn(".windows_geometry_verified == true", lifecycle_section)
        self.assertIn(".update_evidence.verified == true", lifecycle_section)
        self.assertIn(".post_uninstall_windows_verified == true", lifecycle_section)
        self.assertIn("all(.phases[]; .executed == true and .verified == true)", lifecycle_section)
        # Exact run/head binding in the final fail-closed gate.
        self.assertIn("GASLUX_EXPECTED_RUN_ID=$run_id", lifecycle_section)
        self.assertIn(".run_id == $expected_run", lifecycle_section)
        self.assertIn("((.candidate_head // \"\") == $expected_candidate)", lifecycle_section)
        self.assertIn(".base_sha == $expected_base", lifecycle_section)
        # Credentialed jobs use an immutable action pin and bounded downloads.
        self.assertIn("tailscale/github-action@6cae46e2d796f265265cfcf628b72a32b4d7cade", lifecycle_section)
        self.assertNotIn("tailscale/github-action@v3", lifecycle_section)
        self.assertIn("--max-time 2400", lifecycle_section)
        self.assertNotIn("--max-time 6600", lifecycle_section)

    def test_protected_workflow_r6_product_provenance_and_guest_auth(self):
        wf_path = Path(__file__).resolve().parents[2] / ".github" / "workflows" / "gaslux-agent-lifecycle-research.yml"
        text = wf_path.read_text(encoding="utf-8")
        lifecycle_section = text.split("\n  full-installed-lifecycle:\n", 1)[1]
        product = text.split("\n  product_candidate_build:\n", 1)[1].split(
            "\n  full-installed-lifecycle:\n", 1
        )[0]
        self.assertIn("needs: [plan_vm_acceptance, product_candidate_build]", lifecycle_section)
        self.assertIn("name: gaslux-product-candidate", product)
        self.assertIn("gaslux-product-build-v1", product)
        self.assertIn("Get-FileHash -Algorithm SHA256", product)
        self.assertIn("actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02", product)
        self.assertNotIn("secrets.", product)
        self.assertNotIn("environment:", product)
        self.assertIn("github.event.pull_request.head.sha", product)
        self.assertNotIn("github.event.pull_request.head.sha", lifecycle_section)
        self.assertIn("actions/download-artifact@v4", lifecycle_section)
        for needle in (
            '--product-exe "$product_dir/GASLUX.exe"',
            '--product-manifest "$product_dir/product-build.json"',
            '--product-sha256 "$product_sha"',
            "--ssh-run-keys",
            '--decompressed-backing-sha256 "$DECOMPRESSED_REFERENCE"',
            "GASLUX_PRIVATE_WIN_DECOMPRESSED_SHA256",
            "decompressed-reference.sha256",
            "openssh-client",
            "mtools dosfstools gdisk",
        ):
            self.assertIn(needle, lifecycle_section)
        for gate in (
            ".owned_image_chain.source_authenticated == true",
            ".owned_image_chain.transaction_binding_report.checkpoint_verified == true",
            ".pre_linux_checkpoint.transaction_id != null",
            ".guest_authentication.authenticated == true",
            ".product.verified == true",
            ".installer_iso_provenance.verified == true",
            ".installer_iso_provenance.authorized_source_commit == $expected_source_commit",
            ".installer_iso_provenance.embedded_source_commit == $expected_source_commit",
            ".installer_iso_provenance.plan_live_iso_sha256 == $expected_mini_iso_sha256",
            ".product.installer_mini_iso_source_commit == $expected_source_commit",
            ".ssh_transport.fingerprint_pinned == true",
            ".ssh_transport.forward_owner_verified == true",
            ".run_id == $expected_run",
            ".base_sha == $expected_base",
        ):
            self.assertIn(gate, lifecycle_section)
        runner_step = lifecycle_section.split(
            "      - name: Download pinned Linux ISO and run disposable QEMU 6-phase lifecycle harness (no media secrets)\n",
            1,
        )[1].split("      - name: Clean up disposable VM workspace\n", 1)[0]
        self.assertNotIn("secrets.", runner_step)

    @unittest.skipUnless(sys.platform == "linux" and shutil.which("jq") and shutil.which("bash"),
                         "Linux serial pipes, bash and jq are required to execute the failure log")
    def test_failure_log_exposes_fixed_codes_without_guest_serial_text(self):
        wf_path = Path(__file__).resolve().parents[2] / ".github" / "workflows" / "gaslux-agent-lifecycle-research.yml"
        step = wf_path.read_text(encoding="utf-8").split(
            "      - name: Preserve sanitized lifecycle diagnostics on failure\n", 1
        )[1].split("      - name: Clean up disposable VM workspace\n", 1)[0]
        failure_log = step.split("        run: |\n", 1)[1]
        guest_text = "guest-controlled-unique-diagnostic"
        ack = f"GASLUX_COLLECTOR_ACK=baseline:run-123 {guest_text}"
        servicing = "GASLUX_REBOOT_DIAG=wait_servicing=active procs="
        for case, serial_text, code in [
            ("ack_suffix", ack + "\n", "windows_collector_ack_malformed"),
            ("ack_incomplete", ack, "windows_collector_ack_malformed"),
            ("heartbeat", servicing + "TiWorker\n" + servicing + guest_text + "\n",
             "windows_servicing_heartbeat_malformed"),
            ("heartbeat_incomplete", servicing + guest_text, "windows_servicing_heartbeat_malformed"),
            ("linux_wait", "ERROR: " + guest_text + "\n", "serial_console_timeout"),
            ("linux_cursor_wait", "WARNING: " + guest_text + "\n", "serial_console_timeout"),
        ]:
            with self.subTest(case=case), tempfile.TemporaryDirectory(dir=".") as tmp:
                root = Path(tmp).resolve()
                serial_dir = root / "serial"
                serial_dir.mkdir()
                child = "import sys; "
                if case.startswith("ack_"):
                    child += "print('GASLUX_COLLECTOR_WAIT=baseline:run-123'); sys.stdin.readline(); "
                child += "sys.stdout.write(sys.argv[1])"
                diagnostics = {}
                with subprocess.Popen([sys.executable, "-u", "-c", child, serial_text],
                                      stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proc:
                    console = runner.SerialConsole(proc, serial_dir / "guest.log")
                    try:
                        with self.assertRaises((runner.HarnessError, TimeoutError)) as ctx:
                            if case == "linux_wait":
                                console.read_until((b"EXPECTED_MARKER",), timeout_s=2)
                            elif case == "linux_cursor_wait":
                                console.read_until_after((b"EXPECTED_MARKER",), timeout_s=2)
                            else:
                                runner.request_windows_collector_phase(
                                    console, "baseline", "run-123", timeout_s=5, startup_timeout_s=2,
                                    request_ack_timeout_s=3, operation_idle_timeout_s=3,
                                    public_diagnostics=diagnostics,
                                )
                    finally:
                        console.close()
                self.assertIn(guest_text, (serial_dir / "guest.log").read_text(encoding="utf-8"))
                self.assertNotIn(guest_text, str(ctx.exception))
                self.assertEqual(runner.phase_error_code(ctx.exception), code)
                evidence = root / "evidence"
                evidence.mkdir()
                (root / "lifecycle-run.log").write_text(f"ERROR: {guest_text}\n", encoding="utf-8")
                (evidence / "lifecycle-receipt.json").write_text(json.dumps({
                    "phases": [{
                        "phase": "linux_install_handoff" if case.startswith("linux_") else "base_windows_boot",
                        "verified": False, "phase_error_code": runner.phase_error_code(ctx.exception),
                        "qmp_error": guest_text, "windows_identity_error": guest_text, "offline_error": guest_text,
                        "windows_progress": diagnostics,
                    }],
                }), encoding="utf-8")
                logged = subprocess.run(
                    ["bash", "-c", "sudo() { return 0; }\n" + failure_log],
                    cwd=root, env=dict(os.environ, WORKDIR=str(root)), text=True,
                    capture_output=True, check=True, timeout=10,
                )
                self.assertIn(f'"phase_error_code": "{code}"', logged.stdout)
                if case == "heartbeat":
                    self.assertIn('"servicing_heartbeats": 1', logged.stdout)
                self.assertNotIn(guest_text, logged.stdout + logged.stderr)

    @staticmethod
    def _project_public_receipt(receipt):
        wf_path = Path(__file__).resolve().parents[2] / ".github" / "workflows" / "gaslux-agent-lifecycle-research.yml"
        step = wf_path.read_text(encoding="utf-8").split(
            "      - name: Select public lifecycle evidence\n", 1
        )[1].split("      - name: Upload lifecycle receipt only\n", 1)[0]
        projection = step.split("jq '", 1)[1].split("' evidence/lifecycle-receipt.json", 1)[0]
        return json.loads(subprocess.run(
            ["jq", projection], input=json.dumps(receipt), text=True, capture_output=True, check=True,
        ).stdout)

    @unittest.skipUnless(shutil.which("jq"), "jq is required to execute the public receipt projection")
    def test_public_receipt_limits_windows_progress_to_allowlisted_fields(self):
        receipt = {
            "qemu_accel": "kvm", "qemu_accel_confirmed": True,
            "phases": [{
                "phase": "base_windows_boot",
                "phase_error_code": "windows_servicing_heartbeat_malformed",
                "qmp_error": "private exception body",
                "windows_progress": {
                    "guest_reported_installation_started_ack_consumed": True, "raw_ack": "not public",
                    "servicing_heartbeats": 2,
                    "last_accepted_progress": {
                        "kind": "product_ledger", "revision": 5, "raw_serial": "not public",
                    },
                },
            }, {"phase": "linux_install_handoff"}],
        }
        projected = self._project_public_receipt(receipt)
        self.assertEqual((projected["qemu_accel"], projected["qemu_accel_confirmed"]), ("kvm", True))
        self.assertEqual(projected["phases"][0]["phase_error_code"], "windows_servicing_heartbeat_malformed")
        self.assertNotIn("qmp_error", projected["phases"][0])
        self.assertEqual(projected["phases"][0]["windows_progress"], {
            "guest_reported_installation_started_ack_consumed": True,
            "servicing_heartbeats": 2,
            "last_accepted_progress": {"kind": "product_ledger", "revision": 5},
        })
        self.assertIsNone(projected["phases"][1]["windows_progress"])

    @unittest.skipUnless(shutil.which("jq"), "jq is required to execute the public receipt projection")
    def test_public_receipt_distinguishes_well_formed_provenance_mismatch_from_malformed_input(self):
        expected_commit, stale_commit = "a" * 40, "b" * 40
        expected_digest, measured_digest = "c" * 64, "d" * 64
        build_id = "20261229-231820-bbbbbbb"
        provenance = {
            "authorized_source_commit": expected_commit, "plan_live_iso_sha256": expected_digest,
            "embedded_source_commit": stale_commit, "embedded_build_id": build_id,
            "installer_mini_iso_sha256": measured_digest, "build_commit_suffix": "bbbbbbb",
            "full_commit_match": False, "matches_authorized_commit": False,
            "matches_plan_live_iso_sha256": False, "commit_conflict": False, "verified": False,
            "serial_tail": "private",
        }
        expected = {
            "authorized_source_commit": expected_commit, "plan_live_iso_sha256": expected_digest,
            "guest_reported_source_commit": stale_commit, "guest_reported_build_id": build_id,
            "guest_reported_installer_mini_iso_sha256": measured_digest,
            "full_commit_match": False, "matches_authorized_commit": False,
            "matches_plan_live_iso_sha256": False, "commit_conflict": False, "verified": False,
        }
        receipt = self._project_public_receipt({"installer_iso_provenance": provenance, "phases": []})
        self.assertEqual(receipt["installer_iso_provenance"], expected)

        malformed = dict(
            provenance, embedded_source_commit=stale_commit + "\n",
            embedded_build_id=build_id + " extra", installer_mini_iso_sha256={"raw": "private"},
        )
        receipt = self._project_public_receipt({"installer_iso_provenance": malformed, "phases": []})
        self.assertEqual(receipt["installer_iso_provenance"], {
            key: val for key, val in expected.items() if not key.startswith("guest_reported_")
        })

    @unittest.skipUnless(shutil.which("jq"), "jq is required to execute the workflow receipt gate")
    def test_protected_workflow_receipt_gate(self):
        wf_path = Path(__file__).resolve().parents[2] / ".github" / "workflows" / "gaslux-agent-lifecycle-research.yml"
        gate = wf_path.read_text(encoding="utf-8").split(
            "      - name: Require full_lifecycle_verified=true (fail closed)\n", 1
        )[1].split("\n  media_digest_probe:", 1)[0].split("        run: >-\n", 1)[1]
        command = shlex.split(gate)
        self.assertEqual(command[-1], "evidence/lifecycle-receipt.json")
        command[-1] = "-"

        sha = "a" * 40
        digest = "b" * 64
        transaction = "c" * 32
        baseline = {
            "run_id": "123-1", "candidate_head": None, "base_sha": sha,
            "baseline_only": True, "baseline_verified": True, "full_lifecycle_verified": False,
            "network_isolation_verified": True, "pre_linux_checkpoint_verified": True,
            "pre_linux_checkpoint": {"transaction_id": transaction, "checkpoint_id": "cut"},
            "product": {"verified": True, "executed": True, "ack_consumed": True, "product_exit_code": 0},
            "phases": [{"phase": "base_windows_boot", "verified": True}],
        }
        full = dict(
            baseline, baseline_only=False, full_lifecycle_verified=True,
            windows_geometry_verified=True, windows_plan_geometry_verified=True,
            update_evidence={"verified": True}, post_uninstall_windows_verified=True,
            owned_image_chain={"transaction_binding_verified": True, "checkpoint_verified": True,
                               "source_authenticated": True,
                               "transaction_binding_report": {"checkpoint_verified": True}},
            guest_authentication={"authenticated": True},
            installer_iso_provenance={
                "verified": True, "authorized_source_commit": sha,
                "embedded_source_commit": sha, "plan_live_iso_sha256": digest,
                "installer_mini_iso_sha256": digest,
            },
            product=dict(
                baseline["product"], transaction_id=transaction, plan_geometry_verified=True,
                windows_install_log_sha256=digest, controller_checkpoint_id="cut",
                installer_mini_iso_sha256=digest, installer_mini_iso_source_commit=sha,
                accepted_ack={}, accepted_ack_sha256=digest,
                controller_checkpoint_ack={"accepted_product_ack": {"sha256": digest},
                                           "linux_media_authorized": True},
            ),
            ssh_transport={"fingerprint_pinned": True, "forward_owner_verified": True},
            phases=[{"executed": True, "verified": True}] * 6,
            checkpoint_chain={"verified": True, "steps": [{"verified": True}, {"verified": True}]},
        )
        for name, receipt, baseline_only, expected in (
            ("full passes", full, False, 0),
            ("step unverified", dict(full, checkpoint_chain={
                "verified": True, "steps": [{"verified": True}, {"verified": False}],
            }), False, 1),
            ("steps missing", dict(full, checkpoint_chain={"verified": True}), False, 1),
            ("steps empty", dict(full, checkpoint_chain={"verified": True, "steps": []}), False, 1),
            ("steps not an array", dict(full, checkpoint_chain={
                "verified": True, "steps": {"one": {"verified": True}},
            }), False, 1),
            ("later FULL checks still apply", dict(full, ssh_transport={
                "fingerprint_pinned": True, "forward_owner_verified": False,
            }), False, 1),
            ("provenance commit differs from signed metadata", dict(
                full, installer_iso_provenance=dict(
                    full["installer_iso_provenance"], embedded_source_commit="e" * 40,
                )), False, 1),
            ("provenance mini-ISO differs from signed metadata", dict(
                full, installer_iso_provenance=dict(
                    full["installer_iso_provenance"], plan_live_iso_sha256="f" * 64,
                )), False, 1),
            ("product mini-ISO differs from signed metadata", dict(
                full, product=dict(full["product"], installer_mini_iso_sha256="f" * 64,
                )), False, 1),
            ("baseline passes without FULL evidence", baseline, True, 0),
            ("baseline cannot satisfy FULL", baseline, False, 1),
            ("baseline missing its checkpoint", dict(baseline, pre_linux_checkpoint_verified=False), True, 1),
        ):
            with self.subTest(name=name):
                values = {
                    "$GASLUX_EXPECTED_RUN_ID": "123-1",
                    "$GASLUX_EXPECTED_CANDIDATE_HEAD": "",
                    "$GASLUX_EXPECTED_BASE_SHA": sha,
                    "$GASLUX_EXPECTED_SOURCE_COMMIT": sha,
                    "$GASLUX_EXPECTED_MINI_ISO_SHA256": digest,
                    "$BASELINE_ONLY": str(baseline_only).lower(),
                }
                result = subprocess.run(
                    [values.get(arg, arg) for arg in command],
                    input=json.dumps(receipt), capture_output=True, text=True, check=False,
                )
                self.assertEqual(result.returncode, expected, result.stderr)
                self.assertEqual(result.stdout.strip(), "true" if expected == 0 else "false")

    def test_media_digest_probe_emits_only_the_verified_decompressed_digest(self):
        wf_path = Path(__file__).resolve().parents[2] / ".github" / "workflows" / "gaslux-agent-lifecycle-research.yml"
        text = wf_path.read_text(encoding="utf-8")
        probe = text.split("\n  media_digest_probe:\n", 1)[1]
        self.assertIn("inputs.media_digest_probe == true", probe)
        self.assertIn("github.ref == 'refs/heads/main'", probe)
        self.assertIn("environment: gaslux-private-windows-media", probe)
        self.assertIn('echo "${MEDIA_SHA256}  $target" | sha256sum -c -', probe)
        self.assertIn('zstd -dc -- "$target" | sha256sum', probe)
        self.assertIn('echo "decompressed_sha256=$digest"', probe)
        self.assertIn("trap 'rm -rf -- \"$workdir\"' EXIT", probe)
        self.assertNotIn("upload-artifact", probe)
        self.assertNotIn("--run-product", probe)
        self.assertNotIn("qemu-system", probe)

    def test_host_ssh_is_stopped_before_the_guest_nic(self):
        wf_path = Path(__file__).resolve().parents[2] / ".github" / "workflows" / "gaslux-agent-lifecycle-research.yml"
        text = wf_path.read_text(encoding="utf-8")
        lifecycle_section = text.split("\n  full-installed-lifecycle:\n", 1)[1]
        harness_step = "      - name: Download pinned Linux ISO and run disposable QEMU 6-phase lifecycle harness (no media secrets)\n"
        ssh_step = lifecycle_section.split(
            "      - name: Stop host SSH service and socket activation before any guest gets a NIC\n",
            1,
        )[1].split("      - name: Download the SHA-bound compiled product\n", 1)[0]
        # The hosted runner's sshd listens on 0.0.0.0:22 and [::]:22, which the
        # guest reaches through the user-net gateway 10.0.2.2. Stop, disable
        # and mask both the service and its socket activation before QEMU.
        self.assertIn("ssh.service", ssh_step)
        self.assertIn("ssh.socket", ssh_step)
        self.assertIn('sudo systemctl stop "$unit"', ssh_step)
        self.assertIn('sudo systemctl disable "$unit"', ssh_step)
        self.assertIn('sudo systemctl mask "$unit"', ssh_step)
        self.assertIn("test \"$ssh_units\" -gt 0", ssh_step)
        self.assertIn('lifecycle.host_loopback_listeners()', ssh_step)
        self.assertIn("unexpected host loopback listeners before the guest NIC", ssh_step)
        self.assertNotIn("secrets.", ssh_step)
        self.assertLess(
            lifecycle_section.index("Stop host SSH service and socket activation"),
            lifecycle_section.index(harness_step),
        )
        # The isolation gate keeps its allowlist: port 22 is never allowlisted.
        self.assertNotIn(":22", " ".join(sorted(runner.LOOPBACK_LISTENER_ALLOWLIST)))

    def test_seed_volume_is_a_partitioned_disk_the_guest_can_mount(self):
        wf_path = Path(__file__).resolve().parents[2] / ".github" / "workflows" / "gaslux-agent-lifecycle-research.yml"
        text = wf_path.read_text(encoding="utf-8")
        lifecycle_section = text.split("\n  full-installed-lifecycle:\n", 1)[1]
        harness_step = lifecycle_section.split(
            "      - name: Download pinned Linux ISO and run disposable QEMU 6-phase lifecycle harness (no media secrets)\n",
            1,
        )[1]
        # Windows gives a drive letter only to a partition. A bare FAT
        # superfloppy reported no MSFT_Partition and the product phase failed
        # closed with 'GASLUX seed volume was not found' (run 51974141990).
        self.assertIn("sfdisk -q", harness_step)
        self.assertIn("label: dos", harness_step)
        # A data volume must not carry the MBR active flag.
        self.assertNotIn(", bootable\n'", harness_step)
        self.assertIn('mkfs.vfat -n GASLUXSEED --offset="$seed_offset_sectors"', harness_step)
        self.assertIn('mcopy -i "$seed_disk@@$seed_offset_bytes"', harness_step)

    def test_failed_lifecycle_preserves_sanitized_diagnostics(self):
        wf_path = Path(__file__).resolve().parents[2] / ".github" / "workflows" / "gaslux-agent-lifecycle-research.yml"
        text = wf_path.read_text(encoding="utf-8")
        lifecycle_section = text.split("\n  full-installed-lifecycle:\n", 1)[1]
        diagnostics = lifecycle_section.split(
            "      - name: Preserve sanitized lifecycle diagnostics on failure\n",
            1,
        )[1].split("      - name: Clean up disposable VM workspace\n", 1)[0]
        self.assertIn("if: failure() && steps.media.outputs.workdir != ''", diagnostics)
        self.assertIn("ss -ltn", diagnostics)
        self.assertIn("evidence/lifecycle-receipt.json", diagnostics)
        self.assertIn("network_isolation_verified", diagnostics)
        self.assertIn("missing_markers", diagnostics)
        # Diagnostics stay sanitized: no credential, media URL or image path.
        self.assertNotIn("secrets.", diagnostics)
        self.assertNotIn("MEDIA_URL", diagnostics)
        self.assertNotIn("R2_", diagnostics)
        self.assertNotIn(".qcow2", diagnostics)
        self.assertNotIn("upload-artifact", diagnostics)

    def test_workflow_contract_step_installs_the_ledger_validator(self):
        wf_path = Path(__file__).resolve().parents[2] / ".github" / "workflows" / "gaslux-agent-lifecycle-research.yml"
        text = wf_path.read_text(encoding="utf-8")
        contract = text.split("\n  workflow_contract:\n", 1)[1]
        seed_step = contract.split("      - name: Realize disposable seed disks on QEMU q35 and pc\n", 1)[1].split(
            "      - name: Validate real current-dev research entrypoints", 1
        )[0]
        self.assertIn("python3-jsonschema", seed_step)
        self.assertLess(
            seed_step.index("python3-jsonschema"),
            seed_step.index("test_gaslux_vm_*.py"),
        )

    def test_candidate_mint_probe_is_isolated_from_private_lifecycle(self):
        wf_path = Path(__file__).resolve().parents[2] / ".github" / "workflows" / "gaslux-agent-lifecycle-research.yml"
        text = wf_path.read_text(encoding="utf-8")
        probe = text.split("\n  candidate-mint-efi-probe:\n", 1)[1].split("\n  workflow_contract:\n", 1)[0]
        self.assertIn("github.event_name == 'workflow_dispatch'", probe)
        self.assertIn("github.ref == 'refs/heads/fix/611-lifecycle-complete'", probe)
        self.assertIn("inputs.candidate_mint_boot_probe == true", probe)
        self.assertIn("ref: 9fe3e6c6213bb67ddd35be8a06c4730fc39df378", probe)
        self.assertIn("persist-credentials: false", probe)
        self.assertNotIn("secrets.", probe)
        self.assertNotIn("environment:", probe)
        self.assertIn("TMPDIR: ${{ github.workspace }}/.gaslux-619-efi-probe/qemu-tmp", probe)
        self.assertIn('"snapshot_location_verified": snapshot_inside', probe)
        self.assertIn("efi_before != efi_after or not snapshot_inside", probe)
        self.assertIn('cmd.extend(["-nic", "none", "-no-reboot"])', probe)
        self.assertIn('"windows_media_used": False', probe)
        self.assertIn('"full_lifecycle_verified": False', probe)
        lifecycle = text.split("\n  full-installed-lifecycle:\n", 1)[1]
        self.assertIn("ref: main", lifecycle)
        self.assertIn('workdir="$workspace/.gaslux-full-vm-${GITHUB_RUN_ID}-${GITHUB_RUN_ATTEMPT}"', lifecycle)
        self.assertIn('export TMPDIR="$WORKDIR/qemu-tmp"', lifecycle)
        self.assertIn('test "$WORKDIR" = "$expected"', lifecycle)
        self.assertIn('test "$(realpath -e "$TMPDIR")" = "$WORKDIR/qemu-tmp"', lifecycle)
        self.assertIn(".windows_geometry_verified == true", lifecycle)
        self.assertNotIn("github.event.pull_request.head.sha", lifecycle)


class ExecutedProductTests(unittest.TestCase):
    GIB = 1024 ** 3

    def _plan(self) -> dict:
        return {
            "schemaVersion": 5,
            "planId": "a" * 32,
            "firmware": "uefi",
            "distribution": {
                "id": "mint",
                "liveIsoSha256": "5" * 64,
                "installerIsoSha256": "6" * 64,
            },
            "runtime": {"recoveryRunId": "a" * 32},
            "disk": {
                "number": 0,
                "sizeBytes": 100 * self.GIB,
                "logicalSectorSizeBytes": 512,
                "partitionStyle": "GPT",
                "windows": {"number": 3, "offsetBytes": 1 << 20, "sizeBytes": 60 * self.GIB},
                "boot": {
                    "number": 1,
                    "offsetBytes": 60 * self.GIB + (1 << 20),
                    "sizeBytes": 100 << 20,
                },
                "recovery": {"number": 4, "offsetBytes": 61 * self.GIB, "sizeBytes": self.GIB},
                "installer": {
                    "finalOffsetBytes": 62 * self.GIB,
                    "finalSizeBytes": 32 * self.GIB,
                    "stagingSizeBytes": 34 * self.GIB,
                    "resizeMode": "windows-online",
                },
            },
            "allocation": {"sizeBytes": 100 * self.GIB},
        }

    def _run(self) -> dict:
        ack = {"schemaVersion": 1, "sequence": 2, "transactionId": "a" * 32}
        raw = json.dumps(ack, separators=(",", ":")).encode("utf-8")
        return {
            "executed": True,
            "transaction_id": "a" * 32,
            "exe_sha256": "b" * 64,
            "sequence": 2,
            "product_exit_code": 0,
            "ack_consumed": True,
            "stages": ["compatibility-running", "reboot-ready"],
            "ack": ack,
            "ack_sha256": hashlib.sha256(raw).hexdigest(),
            "ack_raw_b64": base64.b64encode(raw).decode("ascii"),
            **{
                claim: self._documents()[key]["sha256"]
                for key, claim in (
                    ("plan", "plan_sha256"), ("state", "ledger_sha256"),
                    ("baseline", "baseline_sha256"), ("transaction", "transaction_sha256"),
                    ("windows_install_log", "media_log_sha256"),
                )
            },
            "observation": {"recoveryRunId": "a" * 32},
        }

    def _documents(self, plan: dict | None = None, state: dict | None = None) -> dict:
        plan = plan or self._plan()
        state = state or {"planId": "a" * 32, "status": "in-progress"}
        baseline = {"planId": "a" * 32}
        measurements = {
            "schemaVersion": 1,
            "transactionId": "a" * 32,
            "miniIsoSha256": plan["distribution"]["liveIsoSha256"],
            "sourceCommit": "d" * 40,
        }
        return {
            key: {"name": key, "sha256": hashlib.sha256(text.encode()).hexdigest(), "text": text}
            for key, document in (
                ("plan", plan), ("state", state), ("baseline", baseline),
                ("transaction", {"RecoveryRunId": "a" * 32}),
                ("windows_install_log", measurements),
            )
            for text in (json.dumps(document),)
        }

    def _verify_product(self, product, documents, *, expected_exe_sha256,
                        expected_distro, disk_size_bytes):
        return runner.verify_executed_product(
            product, documents, expected_exe_sha256=expected_exe_sha256,
            expected_distro=expected_distro,
            expected_source_commit="d" * 40,
            expected_distro_iso_sha256=self._plan()["distribution"]["installerIsoSha256"],
            disk_size_bytes=disk_size_bytes,
        )

    def test_executed_product_binds_offline_plan_and_ledger(self):
        report = self._verify_product(
            self._run(),
            self._documents(),
            expected_exe_sha256="b" * 64,
            expected_distro="mint",
            disk_size_bytes=100 * self.GIB,
        )
        self.assertTrue(report["executed"])
        self.assertTrue(report["plan_geometry_verified"])
        self.assertEqual(report["transaction_id"], "a" * 32)
        self.assertEqual(report["plan"]["planId"], "a" * 32)

    def test_executed_product_rejects_tampered_or_unbound_documents(self):
        documents = self._documents()
        documents["plan"] = {**documents["plan"], "sha256": "9" * 64}
        with self.assertRaisesRegex(runner.HarnessError, "digest differs"):
            self._verify_product(
                self._run(), documents, expected_exe_sha256="b" * 64,
                expected_distro="mint", disk_size_bytes=100 * self.GIB,
            )
        with self.assertRaisesRegex(runner.HarnessError, "executable"):
            self._verify_product(
                self._run(), self._documents(), expected_exe_sha256="c" * 64,
                expected_distro="mint", disk_size_bytes=100 * self.GIB,
            )
        with self.assertRaisesRegex(runner.HarnessError, "distribution"):
            self._verify_product(
                self._run(), self._documents(), expected_exe_sha256="b" * 64,
                expected_distro="zorin", disk_size_bytes=100 * self.GIB,
            )
        with self.assertRaisesRegex(runner.HarnessError, "does not fit"):
            self._verify_product(
                self._run(), self._documents(), expected_exe_sha256="b" * 64,
                expected_distro="mint", disk_size_bytes=90 * self.GIB,
            )

    def test_executed_product_rejects_missing_replayed_or_conflicting_provenance(self):
        for field in ("transaction_id", "transaction_sha256", "media_log_sha256"):
            product = self._run()
            del product[field]
            with self.subTest(field=field), self.assertRaises(runner.HarnessError):
                self._verify_product(product, self._documents(), expected_exe_sha256="b" * 64,
                                     expected_distro="mint", disk_size_bytes=100 * self.GIB)
        for field, value in (("transactionId", "b" * 32), ("miniIsoSha256", None),
                             ("miniIsoSha256", "9" * 64), ("sourceCommit", "f" * 40)):
            product = self._run()
            documents = self._documents()
            measurement = json.loads(documents["windows_install_log"]["text"])
            measurement[field] = value
            text = json.dumps(measurement)
            digest = hashlib.sha256(text.encode()).hexdigest()
            documents["windows_install_log"] = {"text": text, "sha256": digest}
            product["media_log_sha256"] = digest
            with self.subTest(field=field, value=value), self.assertRaises(runner.HarnessError):
                self._verify_product(product, documents, expected_exe_sha256="b" * 64,
                                     expected_distro="mint", disk_size_bytes=100 * self.GIB)
        documents = self._documents()
        del documents["windows_install_log"]
        with self.assertRaises(runner.HarnessError):
            self._verify_product(self._run(), documents, expected_exe_sha256="b" * 64,
                                 expected_distro="mint", disk_size_bytes=100 * self.GIB)

    def test_guest_network_is_egress_only_and_only_when_requested(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            base = dict(
                overlay=root / "overlay.qcow2",
                firmware="uefi-gpt",
                kvm_available=False,
                memory_mb=1024,
                cpus=1,
                serial_log=root / "s.log",
                ovmf_code=root / "CODE.fd",
                ovmf_vars_copy=root / "VARS.fd",
            )
            self.assertNotIn("gasluxnet", runner.build_phase_qemu_command(**base))
            cmd = runner.build_phase_qemu_command(**base, guest_network=True)
            self.assertIn("user,id=gasluxnet", cmd)
            self.assertFalse(any("hostfwd" in item for item in cmd))


if __name__ == "__main__":
    unittest.main()


class CheckpointChainTests(unittest.TestCase):
    """The product ACK and the controller receipt are separate documents."""

    RUN_ID = "run-20261226-01"
    TXN = "0123456789abcdef0123456789abcdef"
    ACK_SHA = "a" * 64
    PLAN_SHA = "b" * 64
    LEDGER_SHA = "c" * 64
    BASELINE_SHA = "d" * 64

    def _checkpoint(self, tmp_path: Path):
        controller = runner.checkpoint_controller
        layer = controller.CheckpointLayer(
            index=0, role="top", source_path="/w/overlay.qcow2",
            copy_name="overlay.qcow2", dev=1, ino=2, size=3,
            sha256="e" * 64, header_version=3, virtual_size=1 << 30,
            backing_path=None,
        )
        checkpoint = controller.PreLinuxCheckpoint(
            run_id=self.RUN_ID, candidate_head="f" * 40, platform="linux",
            distro="mint", iso_sha256="1" * 64, layers=(layer,),
            ovmf={"vars": None, "code_sha256": None}, transport={},
            process={}, source={"authenticated": True, "sha256": "2" * 64,
                                "reason": None},
            directory=tmp_path, checkpoint_id="", transaction_id=self.TXN,
        )
        return controller.PreLinuxCheckpoint(
            **{**checkpoint.__dict__, "checkpoint_id": checkpoint.computed_id()}
        )

    def _plan(self):
        return {
            "planId": self.TXN,
            "runtime": {"recoveryRunId": self.TXN},
            "disk": {"number": 0, "uniqueId": "0123456789abcdef"},
        }

    def _state(self):
        return {"planId": self.TXN}

    def _ack(self):
        return {"schemaVersion": 1, "sequence": 4, "transactionId": self.TXN}

    def _product(self, checkpoint):
        controller = runner.checkpoint_controller
        ack = self._ack()
        raw = json.dumps(ack, separators=(",", ":")).encode("utf-8")
        ack_sha = hashlib.sha256(raw).hexdigest()
        product = {
            "executed": True,
            "transaction_id": self.TXN,
            "accepted_ack": ack,
            "accepted_ack_sha256": ack_sha,
            "accepted_ack_raw_b64": base64.b64encode(raw).decode("ascii"),
            "plan_sha256": self.PLAN_SHA,
            "ledger_sha256": self.LEDGER_SHA,
            "baseline_sha256": self.BASELINE_SHA,
            "product_exit_code": 0,
            "ack_consumed": True,
        }
        receipt = controller.build_controller_checkpoint_ack(
            run_id=self.RUN_ID, accepted_ack=ack,
            accepted_ack_sha256=ack_sha, plan=self._plan(),
            state=self._state(), checkpoint=checkpoint,
            plan_sha256=self.PLAN_SHA, ledger_sha256=self.LEDGER_SHA,
            baseline_sha256=self.BASELINE_SHA,
        )
        return product, receipt

    def test_chain_binds_product_ack_to_the_later_controller_receipt(self):
        controller = runner.checkpoint_controller
        with tempfile.TemporaryDirectory() as raw_dir:
            checkpoint = self._checkpoint(Path(raw_dir))
            product, receipt = self._product(checkpoint)
            self.assertNotIn("checkpointId", product["accepted_ack"])
            self.assertEqual(receipt["checkpoint_id"], checkpoint.checkpoint_id)
            self.assertTrue(receipt["linux_media_authorized"])
            self.assertEqual(
                receipt["accepted_product_ack"]["sha256"],
                product["accepted_ack_sha256"],
            )
            chain = controller.verify_checkpoint_chain(
                run_id=self.RUN_ID, product=product, controller_ack=receipt,
                plan=self._plan(), state=self._state(), checkpoint=checkpoint,
            )
            self.assertTrue(chain["verified"], chain["steps"])
            self.assertGreaterEqual(len(chain["steps"]), 7)

            # An enriched product ACK is refused: the host must not present its
            # own document as accepted by the product.
            enriched = {**product["accepted_ack"], "checkpointId": checkpoint.checkpoint_id}
            with self.assertRaises(Exception):
                controller.build_controller_checkpoint_ack(
                    run_id=self.RUN_ID, accepted_ack=enriched,
                    accepted_ack_sha256=product["accepted_ack_sha256"],
                    plan=self._plan(), state=self._state(), checkpoint=checkpoint,
                    plan_sha256=self.PLAN_SHA, ledger_sha256=self.LEDGER_SHA,
                    baseline_sha256=self.BASELINE_SHA,
                )

    def test_chain_rejects_a_receipt_that_quotes_another_ack(self):
        controller = runner.checkpoint_controller
        with tempfile.TemporaryDirectory() as raw_dir:
            checkpoint = self._checkpoint(Path(raw_dir))
            product, receipt = self._product(checkpoint)
            receipt["accepted_product_ack"]["sha256"] = "9" * 64
            chain = controller.verify_checkpoint_chain(
                run_id=self.RUN_ID, product=product, controller_ack=receipt,
                plan=self._plan(), state=self._state(), checkpoint=checkpoint,
            )
            self.assertFalse(chain["verified"])
            failed = {step["step"] for step in chain["steps"] if not step["verified"]}
            self.assertIn("controller_receipt_quotes_ack", failed)

    def test_chain_requires_a_consumed_ack_and_a_clean_product_exit(self):
        controller = runner.checkpoint_controller
        with tempfile.TemporaryDirectory() as raw_dir:
            checkpoint = self._checkpoint(Path(raw_dir))
            product, receipt = self._product(checkpoint)
            for change in (
                {"ack_consumed": False},
                {"product_exit_code": 1},
                {"ack_consumed": None, "product_exit_code": None},
            ):
                with self.subTest(change=change):
                    chain = controller.verify_checkpoint_chain(
                        run_id=self.RUN_ID, product={**product, **change},
                        controller_ack=receipt, plan=self._plan(),
                        state=self._state(), checkpoint=checkpoint,
                    )
                    self.assertFalse(chain["verified"])
                    failed = {
                        step["step"] for step in chain["steps"] if not step["verified"]
                    }
                    self.assertIn("product_ack_consumed", failed)

    def test_chain_rejects_another_run_or_transaction(self):
        controller = runner.checkpoint_controller
        with tempfile.TemporaryDirectory() as raw_dir:
            checkpoint = self._checkpoint(Path(raw_dir))
            product, receipt = self._product(checkpoint)
            other_run = controller.verify_checkpoint_chain(
                run_id="run-other", product=product, controller_ack=receipt,
                plan=self._plan(), state=self._state(), checkpoint=checkpoint,
            )
            self.assertFalse(other_run["verified"])
            self.assertIn(
                "checkpoint_binding",
                {step["step"] for step in other_run["steps"] if not step["verified"]},
            )
            other_txn = {**product, "transaction_id": "3" * 32}
            wrong = controller.verify_checkpoint_chain(
                run_id=self.RUN_ID, product=other_txn, controller_ack=receipt,
                plan=self._plan(), state=self._state(), checkpoint=checkpoint,
            )
            self.assertFalse(wrong["verified"])


class GuestNetworkIsolationTests(unittest.TestCase):

    def test_audit_accepts_only_dns_stubs_and_fails_closed(self):
        with mock.patch.object(
            runner, "host_loopback_listeners",
            return_value=["127.0.0.53:53", "127.0.0.54:53"],
        ):
            audit = runner.audit_guest_network_isolation()
        self.assertTrue(audit["isolated"])
        self.assertEqual(audit["unexpected_host_loopback_listeners"], [])
        self.assertFalse(audit["host_forwarding"])
        self.assertEqual(audit["inbound_ports"], [])

        with mock.patch.object(
            runner, "host_loopback_listeners",
            return_value=["127.0.0.53:53", "127.0.0.1:22"],
        ):
            audit = runner.audit_guest_network_isolation()
        self.assertFalse(audit["isolated"])
        self.assertEqual(audit["unexpected_host_loopback_listeners"], ["127.0.0.1:22"])

    def test_listener_audit_parses_proc_net_tcp(self):
        tcp = (
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
            "   0: 0100007F:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 1\n"
            "   1: 3500007F:0035 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2 1\n"
            "   2: 0100007F:1F90 0100007F:D431 01 00000000:00000000 00:00000000 00000000     0        0 3 1\n"
        )
        real_read_text = Path.read_text

        def fake_read_text(self, *args, **kwargs):
            if str(self) == "/proc/net/tcp":
                return tcp
            if str(self) == "/proc/net/tcp6":
                return tcp.splitlines()[0] + "\n"
            return real_read_text(self, *args, **kwargs)

        with mock.patch.object(Path, "read_text", fake_read_text):
            listeners = runner.host_loopback_listeners()
        self.assertEqual(listeners, ["127.0.0.1:22", "127.0.0.53:53"])

    def test_audit_fails_closed_when_the_listener_table_is_unreadable(self):
        real_read_text = Path.read_text

        def denied(self, *args, **kwargs):
            if str(self) in ("/proc/net/tcp", "/proc/net/tcp6"):
                raise OSError("permission denied")
            return real_read_text(self, *args, **kwargs)

        with mock.patch.object(Path, "read_text", denied):
            with self.assertRaisesRegex(runner.HarnessError, "cannot read"):
                runner.audit_guest_network_isolation()

    def test_audit_fails_closed_on_a_malformed_listener_row(self):
        real_read_text = Path.read_text

        def malformed(self, *args, **kwargs):
            if str(self) == "/proc/net/tcp":
                return "  sl  local_address rem_address   st\n   0: broken\n"
            if str(self) == "/proc/net/tcp6":
                return "  sl  local_address rem_address   st\n"
            return real_read_text(self, *args, **kwargs)

        with mock.patch.object(Path, "read_text", malformed):
            with self.assertRaisesRegex(runner.HarnessError, "malformed"):
                runner.audit_guest_network_isolation()

    def test_audit_rejects_host_forwarding_and_extra_netdevs(self):
        qemu = [
            "qemu-system-x86_64",
            "-netdev", "user,id=gasluxnet",
            "-device", "e1000,netdev=gasluxnet",
        ]
        with mock.patch.object(runner, "host_loopback_listeners", return_value=[]):
            audit = runner.audit_guest_network_isolation(qemu_command=qemu)
            self.assertTrue(audit["isolated"])
            self.assertEqual(audit["qemu_network_command"]["nic_model"], "e1000")
            self.assertFalse(audit["host_forwarding"])

            # A NIC model outside the allowlist, or two NICs on the netdev,
            # fails the command audit even with the correct egress-only netdev.
            unsupported = [
                "qemu-system-x86_64", "-netdev", "user,id=gasluxnet",
                "-device", "vmxnet3,netdev=gasluxnet",
            ]
            self.assertFalse(runner.verify_guest_network_command(unsupported)["verified"])
            doubled = qemu + ["-device", "virtio-net-pci,netdev=gasluxnet"]
            self.assertFalse(runner.verify_guest_network_command(doubled)["verified"])

            forwarded = qemu + ["-netdev", "user,id=ssh,hostfwd=tcp:127.0.0.1:2222-:22"]
            audit = runner.audit_guest_network_isolation(qemu_command=forwarded)
            self.assertFalse(audit["isolated"])
            self.assertTrue(audit["host_forwarding"])
            self.assertIn("hostfwd=", audit["inbound_ports"])

            shared = qemu + ["-virtfs", "local,path=/,mount_tag=host"]
            audit = runner.audit_guest_network_isolation(qemu_command=shared)
            self.assertFalse(audit["isolated"])
            self.assertFalse(runner.verify_guest_network_command(shared)["verified"])
            self.assertTrue(runner.verify_guest_network_command(qemu)["verified"])


class OvmfPairTests(unittest.TestCase):
    def test_ovmf_pair_refuses_mixed_builds_and_malformed_images(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            code = root / "OVMF_CODE_4M.fd"
            vars_4m = root / "OVMF_VARS_4M.fd"
            vars_2m = root / "OVMF_VARS.fd"
            for image in (code, vars_4m, vars_2m):
                image.write_bytes(b"\0" * 4096)
            runner.boot_harness.verify_ovmf_pair(code, vars_4m)
            with self.assertRaises(runner.boot_harness.HarnessError):
                runner.boot_harness.verify_ovmf_pair(code, vars_2m)
            unaligned = root / "OVMF_VARS_4M_partial.fd"
            unaligned.write_bytes(b"\0" * 4097)
            with self.assertRaises(runner.boot_harness.HarnessError):
                runner.boot_harness.verify_ovmf_pair(code, unaligned)
            with self.assertRaises(runner.boot_harness.HarnessError):
                runner.boot_harness.verify_ovmf_pair(root / "missing-code.fd", vars_4m)


class MiniIsoInstallResultTests(unittest.TestCase):
    def test_wait_for_mini_iso_install_result_contracts(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "serial.log"
            log.write_text(
                "STAGE: 150-final-verify\n"
                "FINAL VERIFY: success\n"
                "LIBERTIX_INSTALL_STAGE=150-final-verify\n"
                "LIBERTIX_INSTALL_RC=0\n"
                "LIBERTIX_INSTALL_STAGE=installer-success\n",
                encoding="utf-8",
            )
            ok, matched, missing = runner.wait_for_mini_iso_install_result(
                log, timeout_seconds=0.1
            )
            self.assertTrue(ok)
            self.assertEqual(missing, [])
            self.assertIn("LIBERTIX_INSTALL_STAGE=installer-success", matched)
            self.assertIn("LIBERTIX_INSTALL_RC=0", matched)

            log.write_text(
                "LIBERTIX_INSTALL_STAGE=installer-success\n",
                encoding="utf-8",
            )
            ok2, _matched2, missing2 = runner.wait_for_mini_iso_install_result(
                log, timeout_seconds=0.05
            )
            self.assertFalse(ok2)
            self.assertEqual(missing2, ["LIBERTIX_INSTALL_RC=0"])

            log.write_text(
                "LIBERTIX_INSTALL_SUCCESS=false\n"
                "LIBERTIX_INSTALL_RC=1\n",
                encoding="utf-8",
            )
            with self.assertRaises(runner.HarnessError):
                runner.wait_for_mini_iso_install_result(log, timeout_seconds=0.1)

            # Verify console.drain() is pumped on each poll iteration when provided.
            log.write_text("", encoding="utf-8")
            drain_calls = []

            class _FakeConsole:
                def drain(self, _timeout_s):
                    drain_calls.append(1)
                    if len(drain_calls) == 2:
                        log.write_text(
                            "LIBERTIX_INSTALL_STAGE=installer-success\nLIBERTIX_INSTALL_RC=0\n",
                            encoding="utf-8",
                        )

            ok3, _matched3, missing3 = runner.wait_for_mini_iso_install_result(
                log, timeout_seconds=2.0, console=_FakeConsole(), poll_interval=0.05
            )
            self.assertTrue(ok3)
            self.assertEqual(missing3, [])
            self.assertEqual(len(drain_calls), 2)

    def test_patch_grub_for_lab_serial_boot(self):
        cfg = (
            "set timeout=-1\n"
            "menuentry 'Linux Mint' {\n"
            "  linux /boot/vmlinuz-6.8 root=UUID=1234 ro quiet splash\n"
            "}\n"
        )
        patched = runner._patch_grub_cfg_for_lab_serial(cfg)
        self.assertIn("set timeout=1\n", patched)
        self.assertIn("console=ttyS0,115200n8", patched)
        # Idempotent on repeated application.
        self.assertEqual(runner._patch_grub_cfg_for_lab_serial(patched), patched)

        default_grub = (
            "GRUB_DEFAULT=0\n"
            "GRUB_TIMEOUT=-1\n"
            "GRUB_RECORDFAIL_TIMEOUT=-1\n"
            'GRUB_CMDLINE_LINUX=""\n'
        )
        patched_def = runner._patch_default_grub_for_lab_serial(default_grub)
        self.assertIn("GRUB_TIMEOUT=1\n", patched_def)
        self.assertIn("GRUB_RECORDFAIL_TIMEOUT=1\n", patched_def)
        self.assertIn('GRUB_CMDLINE_LINUX="console=ttyS0,115200n8"\n', patched_def)
        self.assertEqual(runner._patch_default_grub_for_lab_serial(patched_def), patched_def)


class FirstBootSettleResetTests(unittest.TestCase):
    def test_allowed_windows_settle_resets_requires_strict_ordered_proof(self):
        valid = "\n".join([
            "GASLUX_FIRSTBOOT_SETTLE=rearmed reasons=computername_minwinpc",
            "GASLUX_FIRSTBOOT_SETTLE=settled",
            "GASLUX_COLLECTOR_START=baseline",
        ])
        self.assertEqual(runner.allowed_windows_settle_resets(valid, "baseline"), 1)
        self.assertEqual(runner.allowed_windows_settle_resets(valid, "return"), 0)
        self.assertEqual(runner.allowed_windows_settle_resets("GASLUX_COLLECTOR_START=baseline\n", "baseline"), 0)
        # Missing settled proof must fail closed to 0 resets.
        no_settled = "GASLUX_FIRSTBOOT_SETTLE=rearmed reasons=computername_minwinpc\nGASLUX_COLLECTOR_START=baseline\n"
        self.assertEqual(runner.allowed_windows_settle_resets(no_settled, "baseline"), 0)
        # Incomplete proof must fail closed to 0 resets.
        incomplete = valid + "\nGASLUX_FIRSTBOOT_SETTLE=incomplete reasons=oobe_in_progress\n"
        self.assertEqual(runner.allowed_windows_settle_resets(incomplete, "baseline"), 0)
        # Out-of-order or duplicated markers must fail closed to 0 resets.
        reversed_order = "\n".join([
            "GASLUX_FIRSTBOOT_SETTLE=settled",
            "GASLUX_FIRSTBOOT_SETTLE=rearmed reasons=computername_minwinpc",
            "GASLUX_COLLECTOR_START=baseline",
        ])
        self.assertEqual(runner.allowed_windows_settle_resets(reversed_order, "baseline"), 0)
        duplicated = valid + "\nGASLUX_FIRSTBOOT_SETTLE=rearmed reasons=computername_minwinpc\n"
        self.assertEqual(runner.allowed_windows_settle_resets(duplicated, "baseline"), 0)
        # One additional pre-baseline reboot during active TiWorker/TrustedInstaller
        # servicing allows exactly 2 resets when wait_servicing=active is between
        # the two settled markers and strictly before baseline starts.
        servicing_reboot = "\n".join([
            "GASLUX_FIRSTBOOT_SETTLE=rearmed reasons=system_setup_in_progress",
            "GASLUX_FIRSTBOOT_SETTLE=settled",
            "GASLUX_REBOOT_DIAG=wait_servicing=active procs=TiWorker,TrustedInstaller",
            "GASLUX_FIRSTBOOT_SETTLE=settled",
            "GASLUX_REBOOT_DIAG=wait_servicing=clear",
            "GASLUX_COLLECTOR_START=baseline",
        ])
        self.assertEqual(runner.allowed_windows_settle_resets(servicing_reboot, "baseline"), 2)
        self.assertEqual(runner.allowed_windows_settle_resets(servicing_reboot, "return"), 0)
        # Two settled markers WITHOUT active servicing proof fail closed to 0.
        unproven_double_settled = "\n".join([
            "GASLUX_FIRSTBOOT_SETTLE=rearmed reasons=system_setup_in_progress",
            "GASLUX_FIRSTBOOT_SETTLE=settled",
            "GASLUX_FIRSTBOOT_SETTLE=settled",
            "GASLUX_COLLECTOR_START=baseline",
        ])
        self.assertEqual(runner.allowed_windows_settle_resets(unproven_double_settled, "baseline"), 0)
        # Three settled markers exceed the bound and fail closed to 0.
        triple_settled = "\n".join([
            "GASLUX_FIRSTBOOT_SETTLE=rearmed reasons=system_setup_in_progress",
            "GASLUX_FIRSTBOOT_SETTLE=settled",
            "GASLUX_REBOOT_DIAG=wait_servicing=active procs=TiWorker,TrustedInstaller",
            "GASLUX_FIRSTBOOT_SETTLE=settled",
            "GASLUX_REBOOT_DIAG=wait_servicing=active procs=TiWorker,TrustedInstaller",
            "GASLUX_FIRSTBOOT_SETTLE=settled",
            "GASLUX_COLLECTOR_START=baseline",
        ])
        self.assertEqual(runner.allowed_windows_settle_resets(triple_settled, "baseline"), 0)

    def test_confirm_guest_shutdown_enforces_allowed_guest_resets_bound(self):
        def make_monitor(events):
            class _Sock:
                def settimeout(self, _value):
                    pass

            class _Reader:
                def __init__(self, rows):
                    self._rows = iter(rows)

                def readline(self):
                    return next(self._rows, "")

            return _Sock(), _Reader([json.dumps(evt) + "\n" for evt in events])

        class _Proc:
            def wait(self, timeout=None):
                return 0

        guest_reset = {"event": "RESET", "data": {"guest": True, "reason": "guest-reset"}}
        host_reset = {"event": "RESET", "data": {"guest": False, "reason": "host-reset"}}
        clean_shutdown = {"event": "SHUTDOWN", "data": {"guest": True, "reason": "guest-shutdown"}}

        # Default (0 allowed): rejects RESET.
        with self.assertRaises(runner.HarnessError):
            runner.confirm_guest_shutdown(_Proc(), make_monitor([guest_reset, clean_shutdown]))
        # 1 allowed: accepts exactly 1 guest-initiated RESET followed by clean SHUTDOWN.
        evt = runner.confirm_guest_shutdown(
            _Proc(), make_monitor([guest_reset, clean_shutdown]), allowed_guest_resets=1,
        )
        self.assertEqual(evt["event"], "SHUTDOWN")
        # 2 guest resets when only 1 allowed: rejects.
        with self.assertRaises(runner.HarnessError):
            runner.confirm_guest_shutdown(
                _Proc(), make_monitor([guest_reset, guest_reset, clean_shutdown]),
                allowed_guest_resets=1,
            )
        # Non-guest reset: always rejects.
        with self.assertRaises(runner.HarnessError):
            runner.confirm_guest_shutdown(
                _Proc(), make_monitor([host_reset, clean_shutdown]), allowed_guest_resets=1,
            )


class BcdCleanupSemanticVerificationTests(unittest.TestCase):
    @staticmethod
    def _utf16z(text: str) -> bytes:
        return (text + "\0").encode("utf-16le")

    @staticmethod
    def _guid_list(guids: list[str]) -> bytes:
        return ("".join(g + "\0" for g in guids) + "\0").encode("utf-16le")

    def _base_tree(self) -> dict:
        bootmgr = "{9dea862c-5cdd-4e70-acc1-f32b344d4795}"
        win_guid = "{aaaaaaaa-bbbb-cccc-dddd-000000000001}"
        temp_guid = "{aaaaaaaa-bbbb-cccc-dddd-000000000099}"
        return {
            "values": {},
            "children": {
                "Description": {"values": {"KeyName": (1, self._utf16z("BCD00000000"))}, "children": {}},
                "Objects": {
                    "values": {},
                    "children": {
                        bootmgr: {
                            "values": {},
                            "children": {
                                "Elements": {
                                    "values": {},
                                    "children": {
                                        "24000001": {
                                            "values": {"Element": (7, self._guid_list([win_guid, temp_guid]))},
                                            "children": {},
                                        },
                                        "24000002": {
                                            "values": {"Element": (7, self._guid_list([temp_guid]))},
                                            "children": {},
                                        },
                                        "25000004": {
                                            "values": {"Element": (4, b"\x1e\x00\x00\x00")},
                                            "children": {},
                                        },
                                    },
                                },
                            },
                        },
                        win_guid: {
                            "values": {},
                            "children": {
                                "Elements": {
                                    "values": {},
                                    "children": {
                                        "12000004": {"values": {"Element": (1, self._utf16z("Windows 11"))}, "children": {}},
                                        "12000002": {"values": {"Element": (1, self._utf16z(r"\Windows\system32\winload.efi"))}, "children": {}},
                                    },
                                },
                            },
                        },
                        temp_guid: {
                            "values": {},
                            "children": {
                                "Elements": {
                                    "values": {},
                                    "children": {
                                        "12000004": {
                                            "values": {"Element": (1, self._utf16z("Libertix UEFI Installer 0123456789abcdef0123456789abcdef"))},
                                            "children": {},
                                        },
                                        "12000002": {
                                            "values": {"Element": (1, self._utf16z(r"\EFI\LibertixInstaller\BOOTX64.EFI"))},
                                            "children": {},
                                        },
                                    },
                                },
                            },
                        },
                    },
                },
            },
        }

    def _authorized_active_tree(self) -> dict:
        import copy

        bootmgr = "{9dea862c-5cdd-4e70-acc1-f32b344d4795}"
        win_guid = "{aaaaaaaa-bbbb-cccc-dddd-000000000001}"
        temp_guid = "{aaaaaaaa-bbbb-cccc-dddd-000000000099}"
        active = copy.deepcopy(self._base_tree())
        del active["children"]["Objects"]["children"][temp_guid]
        bm_elems = active["children"]["Objects"]["children"][bootmgr]["children"]["Elements"]["children"]
        bm_elems["24000001"]["values"]["Element"] = (7, self._guid_list([win_guid]))
        del bm_elems["24000002"]
        return active

    def test_accepts_only_authorized_temporary_entry_cleanup(self):
        removed = runner.verify_bcd_cleanup_diff(self._base_tree(), self._authorized_active_tree())
        self.assertEqual(removed, ["{aaaaaaaa-bbbb-cccc-dddd-000000000099}"])

    def test_rejects_unauthorized_timeout_or_windows_entry_change(self):
        bootmgr = "{9dea862c-5cdd-4e70-acc1-f32b344d4795}"
        win_guid = "{aaaaaaaa-bbbb-cccc-dddd-000000000001}"

        # Unauthorized BOOTMGR timeout change.
        active = self._authorized_active_tree()
        active["children"]["Objects"]["children"][bootmgr]["children"]["Elements"]["children"]["25000004"]["values"]["Element"] = (4, b"\x00\x00\x00\x00")
        with self.assertRaisesRegex(runner.HarnessError, "25000004"):
            runner.verify_bcd_cleanup_diff(self._base_tree(), active)

        # Unauthorized Windows entry modification.
        active = self._authorized_active_tree()
        active["children"]["Objects"]["children"][win_guid]["children"]["Elements"]["children"]["12000002"]["values"]["Element"] = (1, self._utf16z(r"\Windows\system32\evil.efi"))
        with self.assertRaisesRegex(runner.HarnessError, win_guid):
            runner.verify_bcd_cleanup_diff(self._base_tree(), active)

    def test_rejects_added_object_and_non_temporary_deletion(self):
        win_guid = "{aaaaaaaa-bbbb-cccc-dddd-000000000001}"
        # Added unauthorized object.
        active = self._authorized_active_tree()
        active["children"]["Objects"]["children"]["{11111111-1111-1111-1111-111111111111}"] = {"values": {}, "children": {}}
        with self.assertRaisesRegex(runner.HarnessError, "added"):
            runner.verify_bcd_cleanup_diff(self._base_tree(), active)

        # Deleting Windows entry is forbidden.
        active = self._authorized_active_tree()
        del active["children"]["Objects"]["children"][win_guid]
        with self.assertRaisesRegex(runner.HarnessError, "Unauthorized BCD object deleted"):
            runner.verify_bcd_cleanup_diff(self._base_tree(), active)

    def test_rejects_displayorder_reorder_or_leftover_empty_bootsequence(self):
        bootmgr = "{9dea862c-5cdd-4e70-acc1-f32b344d4795}"
        active = self._authorized_active_tree()
        bm_elems = active["children"]["Objects"]["children"][bootmgr]["children"]["Elements"]["children"]
        bm_elems["24000002"] = {"values": {"Element": (7, self._guid_list([]))}, "children": {}}
        with self.assertRaisesRegex(runner.HarnessError, "should be absent"):
            runner.verify_bcd_cleanup_diff(self._base_tree(), active)

        # Unchanged tree fails because no authorized temporary entry was deleted.
        with self.assertRaisesRegex(runner.HarnessError, "without deleting"):
            runner.verify_bcd_cleanup_diff(self._base_tree(), self._base_tree())


class BcdCleanupFwBootMgrTests(unittest.TestCase):
    """Validate FWBOOTMGR cleanup: positive + adversarial + unrelated preservation."""

    @staticmethod
    def _utf16z(text: str) -> bytes:
        return (text + "\0").encode("utf-16le")

    @staticmethod
    def _guid_list(guids: list[str]) -> bytes:
        return ("".join(g + "\0" for g in guids) + "\0").encode("utf-16le")

    BOOTMGR = "{9dea862c-5cdd-4e70-acc1-f32b344d4795}"
    FWBOOTMGR = "{a5a30fa2-3d06-4e9f-b5f4-a01df9d1fcba}"
    WIN_GUID = "{aaaaaaaa-bbbb-cccc-dddd-000000000001}"
    TEMP_GUID = "{aaaaaaaa-bbbb-cccc-dddd-000000000099}"
    OTHER_GUID = "{aaaaaaaa-bbbb-cccc-dddd-000000000002}"

    def _manager_node(self, guids_display, guids_boot, guids_tools=None):
        if guids_tools is None:
            guids_tools = []
        children = {
            "24000001": {"values": {"Element": (7, self._guid_list(guids_display))}, "children": {}},
        }
        if guids_boot:
            children["24000002"] = {"values": {"Element": (7, self._guid_list(guids_boot))}, "children": {}}
        if guids_tools:
            children["24000010"] = {"values": {"Element": (7, self._guid_list(guids_tools))}, "children": {}}
        children["25000004"] = {"values": {"Element": (4, b"\x1e\x00\x00\x00")}, "children": {}}
        return {"values": {}, "children": {"Elements": {"values": {}, "children": children}}}

    def _base_tree(self, *, fw_present=True, temp_in_fw=True, temp_in_bm=True):
        children = {
            self.BOOTMGR: self._manager_node(
                [self.WIN_GUID, self.TEMP_GUID] if temp_in_bm else [self.WIN_GUID, self.OTHER_GUID],
                [self.TEMP_GUID] if temp_in_bm else [],
            ),
            self.WIN_GUID: {
                "values": {},
                "children": {
                    "Elements": {
                        "values": {},
                        "children": {
                            "12000004": {"values": {"Element": (1, self._utf16z("Windows 11"))}, "children": {}},
                            "12000002": {"values": {"Element": (1, self._utf16z(r"\Windows\system32\winload.efi"))}, "children": {}},
                        },
                    },
                },
            },
            self.TEMP_GUID: {
                "values": {},
                "children": {
                    "Elements": {
                        "values": {},
                        "children": {
                            "12000004": {"values": {"Element": (1, self._utf16z("Libertix UEFI Installer 0123456789abcdef0123456789abcdef"))}, "children": {}},
                            "12000002": {"values": {"Element": (1, self._utf16z(r"\EFI\LibertixInstaller\BOOTX64.EFI"))}, "children": {}},
                        },
                    },
                },
            },
            self.OTHER_GUID: {
                "values": {},
                "children": {
                    "Elements": {
                        "values": {},
                        "children": {
                            "12000004": {"values": {"Element": (1, self._utf16z("Other Entry"))}, "children": {}},
                            "12000002": {"values": {"Element": (1, self._utf16z(r"\other.efi"))}, "children": {}},
                        },
                    },
                },
            },
        }
        if fw_present:
            fw_display = [self.WIN_GUID, self.TEMP_GUID] if temp_in_fw else [self.WIN_GUID, self.OTHER_GUID]
            fw_boot = [self.TEMP_GUID] if temp_in_fw else []
            children[self.FWBOOTMGR] = self._manager_node(fw_display, fw_boot)
        return {
            "values": {},
            "children": {
                "Description": {"values": {"KeyName": (1, self._utf16z("BCD00000000"))}, "children": {}},
                "Objects": {"values": {}, "children": children},
            },
        }

    def _authorized_active_tree(self, base):
        import copy
        active = copy.deepcopy(base)
        objs = active["children"]["Objects"]["children"]
        del objs[self.TEMP_GUID]
        # filter bootmgr
        bm = objs[self.BOOTMGR]["children"]["Elements"]["children"]
        bm["24000001"]["values"]["Element"] = (7, self._guid_list([self.WIN_GUID]))
        if "24000002" in bm:
            del bm["24000002"]
        # filter fwbootmgr if present
        if self.FWBOOTMGR in objs:
            fm = objs[self.FWBOOTMGR]["children"]["Elements"]["children"]
            fm["24000001"]["values"]["Element"] = (7, self._guid_list([self.WIN_GUID]))
            if "24000002" in fm:
                del fm["24000002"]
        return active

    def test_fwbootmgr_present_cleanup_accepted(self):
        base = self._base_tree(fw_present=True, temp_in_fw=True, temp_in_bm=True)
        active = self._authorized_active_tree(base)
        removed = runner.verify_bcd_cleanup_diff(base, active)
        self.assertEqual(removed, [self.TEMP_GUID])

    def test_fwbootmgr_absent_cleanup_accepted(self):
        base = self._base_tree(fw_present=False, temp_in_bm=True)
        active = self._authorized_active_tree(base)
        removed = runner.verify_bcd_cleanup_diff(base, active)
        self.assertEqual(removed, [self.TEMP_GUID])

    def test_temp_only_in_bootmgr_fwbootmgr_unchanged_accepted(self):
        base = self._base_tree(fw_present=True, temp_in_fw=False, temp_in_bm=True)
        active = self._authorized_active_tree(base)
        # fwbootmgr had no temp, so its lists unchanged; but _authorized_active_tree filtered fwbootmgr anyway.
        # Revert fwbootmgr to unchanged to reflect real cleanup (no filtering needed).
        import copy
        active2 = copy.deepcopy(base)
        objs = active2["children"]["Objects"]["children"]
        del objs[self.TEMP_GUID]
        bm = objs[self.BOOTMGR]["children"]["Elements"]["children"]
        bm["24000001"]["values"]["Element"] = (7, self._guid_list([self.WIN_GUID]))
        if "24000002" in bm:
            del bm["24000002"]
        # fwbootmgr left exactly as base (unchanged) because no temp ref there.
        removed = runner.verify_bcd_cleanup_diff(base, active2)
        self.assertEqual(removed, [self.TEMP_GUID])

    def test_temp_only_in_fwbootmgr_bootmgr_unchanged_accepted(self):
        base = self._base_tree(fw_present=True, temp_in_fw=True, temp_in_bm=False)
        import copy
        active = copy.deepcopy(base)
        objs = active["children"]["Objects"]["children"]
        del objs[self.TEMP_GUID]
        # bootmgr unchanged (no temp ref)
        fm = objs[self.FWBOOTMGR]["children"]["Elements"]["children"]
        fm["24000001"]["values"]["Element"] = (7, self._guid_list([self.WIN_GUID]))
        if "24000002" in fm:
            del fm["24000002"]
        removed = runner.verify_bcd_cleanup_diff(base, active)
        self.assertEqual(removed, [self.TEMP_GUID])

    def test_fwbootmgr_unrelated_entry_change_rejected(self):
        base = self._base_tree(fw_present=True, temp_in_fw=True, temp_in_bm=True)
        active = self._authorized_active_tree(base)
        fm_entry = active["children"]["Objects"]["children"][self.OTHER_GUID]
        fm_entry["children"]["Elements"]["children"]["12000002"]["values"]["Element"] = (
            1, self._utf16z(r"\evil.efi")
        )
        with self.assertRaisesRegex(runner.HarnessError, self.OTHER_GUID):
            runner.verify_bcd_cleanup_diff(base, active)

    def test_fwbootmgr_boot_order_change_rejected(self):
        base = self._base_tree(fw_present=True, temp_in_fw=True, temp_in_bm=True)
        active = self._authorized_active_tree(base)
        fm_elems = active["children"]["Objects"]["children"][self.FWBOOTMGR]["children"]["Elements"]["children"]
        # Reorder: put OTHER before WIN (not authorized; cleanup preserves relative order of survivors)
        fm_elems["24000001"]["values"]["Element"] = (
            7, self._guid_list([self.OTHER_GUID, self.WIN_GUID])
        )
        with self.assertRaisesRegex(runner.HarnessError, "GUID list"):
            runner.verify_bcd_cleanup_diff(base, active)

    def test_fwbootmgr_unauthorized_value_change_rejected(self):
        base = self._base_tree(fw_present=True, temp_in_fw=True, temp_in_bm=True)
        active = self._authorized_active_tree(base)
        fw = active["children"]["Objects"]["children"][self.FWBOOTMGR]
        fw["children"]["Elements"]["children"]["25000004"]["values"]["Element"] = (4, b"\x00\x00\x00\x00")
        with self.assertRaisesRegex(runner.HarnessError, "25000004"):
            runner.verify_bcd_cleanup_diff(base, active)

    def test_fwbootmgr_deletion_rejected(self):
        base = self._base_tree(fw_present=True, temp_in_fw=True, temp_in_bm=True)
        active = self._authorized_active_tree(base)
        del active["children"]["Objects"]["children"][self.FWBOOTMGR]
        with self.assertRaisesRegex(runner.HarnessError, "deleted"):
            runner.verify_bcd_cleanup_diff(base, active)

    def test_no_temp_entry_fails_without_deleting(self):
        base = self._base_tree(fw_present=True, temp_in_fw=False, temp_in_bm=False)
        # no temp anywhere; active identical to base
        import copy
        active = copy.deepcopy(base)
        with self.assertRaisesRegex(runner.HarnessError, "without deleting"):
            runner.verify_bcd_cleanup_diff(base, active)

    def test_unrelated_top_level_change_rejected(self):
        base = self._base_tree(fw_present=True, temp_in_fw=True, temp_in_bm=True)
        active = self._authorized_active_tree(base)
        active["children"]["Description"]["values"]["KeyName"] = (1, self._utf16z("CHANGED"))
        with self.assertRaisesRegex(runner.HarnessError, "top-level"):
            runner.verify_bcd_cleanup_diff(base, active)

    def test_unrelated_object_added_rejected(self):
        base = self._base_tree(fw_present=True, temp_in_fw=True, temp_in_bm=True)
        active = self._authorized_active_tree(base)
        active["children"]["Objects"]["children"]["{11111111-1111-1111-1111-111111111111}"] = {"values": {}, "children": {}}
        with self.assertRaisesRegex(runner.HarnessError, "added") as ctx:
            runner.verify_bcd_cleanup_diff(base, active)
        self.assertEqual(ctx.exception.code, "bcd_added_other1_e0k0d0p0t0")
        self.assertEqual(runner.phase_error_code(ctx.exception), "bcd_added_other1_e0k0d0p0t0")

    def test_added_windows_firmware_sync_libertix_accepted(self):
        base = self._base_tree(fw_present=True, temp_in_fw=True, temp_in_bm=True)
        active = self._authorized_active_tree(base)
        new_guid = "{11111111-1111-1111-1111-111111111111}"
        active["children"]["Objects"]["children"][new_guid] = {
            "values": {},
            "children": {
                "Description": {
                    "values": {"Type": (4, (0x101FFFFF).to_bytes(4, "little"))},
                    "children": {},
                },
                "Elements": {"values": {}, "children": {}},
            },
        }
        fm_elems = active["children"]["Objects"]["children"][self.FWBOOTMGR]["children"]["Elements"]["children"]
        fm_elems["24000001"]["values"]["Element"] = (
            7, self._guid_list([new_guid, self.WIN_GUID])
        )
        removed = runner.verify_bcd_cleanup_diff(base, active)
        self.assertEqual(removed, [self.TEMP_GUID])

    def test_windows_firmware_sync_appended_after_existing_entry_accepted(self):
        base = self._base_tree(fw_present=True, temp_in_fw=True, temp_in_bm=True)
        active = self._authorized_active_tree(base)
        new_guid = "{11111111-1111-1111-1111-111111111111}"
        active["children"]["Objects"]["children"][new_guid] = {
            "values": {},
            "children": {
                "Description": {
                    "values": {"Type": (4, (0x101FFFFF).to_bytes(4, "little"))},
                    "children": {},
                },
                "Elements": {"values": {}, "children": {}},
            },
        }
        fm_elems = active["children"]["Objects"]["children"][self.FWBOOTMGR]["children"]["Elements"]["children"]
        fm_elems["24000001"]["values"]["Element"] = (
            7, self._guid_list([self.WIN_GUID, new_guid])
        )
        removed = runner.verify_bcd_cleanup_diff(base, active)
        self.assertEqual(removed, [self.TEMP_GUID])

    def test_windows_firmware_sync_reordered_existing_entry_rejected(self):
        base = self._base_tree(fw_present=True, temp_in_fw=False, temp_in_bm=True)
        active = self._authorized_active_tree(base)
        new_guid = "{11111111-1111-1111-1111-111111111111}"
        active["children"]["Objects"]["children"][new_guid] = {
            "values": {},
            "children": {
                "Description": {
                    "values": {"Type": (4, (0x101FFFFF).to_bytes(4, "little"))},
                    "children": {},
                },
                "Elements": {"values": {}, "children": {}},
            },
        }
        fm_elems = active["children"]["Objects"]["children"][self.FWBOOTMGR]["children"]["Elements"]["children"]
        fm_elems["24000001"]["values"]["Element"] = (
            7, self._guid_list([new_guid, self.OTHER_GUID, self.WIN_GUID])
        )
        with self.assertRaisesRegex(runner.HarnessError, "GUID list") as ctx:
            runner.verify_bcd_cleanup_diff(base, active)
        self.assertEqual(
            ctx.exception.code,
            "bcd_fwbootmgr_element_24000001_guidlist_reordered_neworder",
        )

    def test_windows_firmware_sync_without_temp_bcd_object_accepted(self):
        base = self._base_tree(fw_present=True, temp_in_fw=True, temp_in_bm=True)
        del base["children"]["Objects"]["children"][self.TEMP_GUID]
        import copy
        active = copy.deepcopy(base)
        new_guid = "{11111111-1111-1111-1111-111111111111}"
        objs = active["children"]["Objects"]["children"]
        objs[new_guid] = {
            "values": {},
            "children": {
                "Description": {
                    "values": {"Type": (4, (0x101FFFFF).to_bytes(4, "little"))},
                    "children": {},
                },
                "Elements": {"values": {}, "children": {}},
            },
        }
        bm = objs[self.BOOTMGR]["children"]["Elements"]["children"]
        bm["24000001"]["values"]["Element"] = (7, self._guid_list([self.WIN_GUID]))
        if "24000002" in bm:
            del bm["24000002"]
        fm = objs[self.FWBOOTMGR]["children"]["Elements"]["children"]
        fm["24000001"]["values"]["Element"] = (
            7, self._guid_list([new_guid, self.WIN_GUID])
        )
        if "24000002" in fm:
            del fm["24000002"]
        removed = runner.verify_bcd_cleanup_diff(base, active)
        self.assertEqual(removed, [])

    def test_stale_temp_object_with_firmware_sync_rejected(self):
        base = self._base_tree(fw_present=True, temp_in_fw=True, temp_in_bm=True)
        active = self._authorized_active_tree(base)
        new_guid = "{11111111-1111-1111-1111-111111111111}"
        active["children"]["Objects"]["children"][new_guid] = {
            "values": {},
            "children": {
                "Description": {
                    "values": {"Type": (4, (0x101FFFFF).to_bytes(4, "little"))},
                    "children": {},
                },
                "Elements": {"values": {}, "children": {}},
            },
        }
        active["children"]["Objects"]["children"][self.TEMP_GUID] = (
            base["children"]["Objects"]["children"][self.TEMP_GUID]
        )
        fm_elems = active["children"]["Objects"]["children"][self.FWBOOTMGR]["children"]["Elements"]["children"]
        fm_elems["24000001"]["values"]["Element"] = (
            7, self._guid_list([new_guid, self.WIN_GUID])
        )
        with self.assertRaisesRegex(runner.HarnessError, "without deleting") as ctx:
            runner.verify_bcd_cleanup_diff(base, active)
        self.assertEqual(ctx.exception.code, "bcd_no_removed_object")

    def test_added_libertix_without_firmware_displayorder_rejected(self):
        base = self._base_tree(fw_present=True, temp_in_fw=True, temp_in_bm=True)
        active = self._authorized_active_tree(base)
        active["children"]["Objects"]["children"]["{11111111-1111-1111-1111-111111111111}"] = {
            "values": {},
            "children": {"Elements": {"values": {}, "children": {
                "12000004": {"values": {"Element": (1, self._utf16z("Libertix"))}, "children": {}},
                "12000002": {"values": {"Element": (1, self._utf16z(r"\EFI\Libertix\shimx64.efi"))}, "children": {}},
            }}},
        }
        with self.assertRaisesRegex(runner.HarnessError, "GUID list") as ctx:
            runner.verify_bcd_cleanup_diff(base, active)
        self.assertEqual(
            ctx.exception.code,
            "bcd_fwbootmgr_element_24000001_guidlist_missing1_nonew",
        )

    def test_fwbootmgr_extra_guid_diagnostic_code(self):
        base = self._base_tree(fw_present=True, temp_in_fw=True, temp_in_bm=True)
        active = self._authorized_active_tree(base)
        fm_elems = active["children"]["Objects"]["children"][self.FWBOOTMGR]["children"]["Elements"]["children"]
        fm_elems["24000001"]["values"]["Element"] = (
            7, self._guid_list([self.WIN_GUID, self.OTHER_GUID])
        )
        with self.assertRaisesRegex(runner.HarnessError, "GUID list") as ctx:
            runner.verify_bcd_cleanup_diff(base, active)
        self.assertEqual(
            ctx.exception.code,
            "bcd_fwbootmgr_element_24000001_guidlist_extra1",
        )
