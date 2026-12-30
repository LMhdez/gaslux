#!/usr/bin/env python3
"""Offline negative-first tests for auto_tests/tools/gaslux_qemu_checkpoint_controller.py."""
from __future__ import annotations

import dataclasses
import io
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
import unittest
from unittest import mock

from auto_tests.tools import gaslux_qemu_checkpoint_controller as controller
from auto_tests.tools import gaslux_qmp_probe as probe
from auto_tests.tools import gaslux_vm_lifecycle_runner as runner

HAS_TOOLS = all(shutil.which(tool) for tool in ("ssh-keygen",))


def fake_clock():
    now = [0.0]

    def sleep(seconds):
        now[0] += seconds

    return (lambda: now[0]), sleep


def qcow_header(backing: Path | str | None, *, virtual_size: int = 16 * 1024 * 1024) -> bytes:
    data = bytearray(512)
    data[:4] = b"QFI\xfb"
    struct.pack_into(">I", data, 4, 3)
    struct.pack_into(">I", data, 20, 9)
    struct.pack_into(">Q", data, 24, virtual_size)
    struct.pack_into(">I", data, 100, 104)
    if backing is not None:
        name = os.fsencode(str(backing))
        struct.pack_into(">Q", data, 8, 256)
        struct.pack_into(">I", data, 16, len(name))
        struct.pack_into(">II", data, 104, 0xE2792ACA, 5)
        data[112:117] = b"qcow2"
        data[256:256 + len(name)] = name
    return bytes(data)


class ControllerTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name).resolve()
        self.workspace = self.root / "ws"
        os.mkdir(self.workspace, 0o700)
        self.process = controller.ProcessIdentity(
            pid=os.getpid(), uid=os.getuid(), start_time_ticks=controller.proc_start_time_ticks(os.getpid())
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    # -- fixtures -------------------------------------------------------
    def make_chain(self) -> tuple[Path, Path]:
        backing = self.workspace / "base.qcow2"
        overlay = self.workspace / "overlay.qcow2"
        backing.write_bytes(qcow_header(None))
        overlay.write_bytes(qcow_header(backing))
        return overlay, backing

    def make_ovmf(self) -> tuple[Path, Path]:
        code = self.root / "OVMF_CODE.fd"
        code.write_bytes(b"code" * 1024)
        vars_copy = self.root / "OVMF_VARS.fd"
        vars_copy.write_bytes(b"vars" * 1024)
        return code, vars_copy

    def capture(self, *, source_sha256: str | None = "a" * 64, transport=None,
                checkpoint_dir: Path | None = None, head: str = "b" * 40,
                transaction_id: str | None = None):
        overlay, _ = self.make_chain()
        code, vars_copy = self.make_ovmf()
        return controller.capture_pre_linux_checkpoint(
            transaction_id=transaction_id,
            overlay=overlay,
            checkpoint_dir=checkpoint_dir or (self.root / "cp"),
            run_id="run-1",
            candidate_head=head,
            platform="windows11-uefi-gpt",
            distro="mint",
            iso_sha256="c" * 64,
            ovmf_vars=vars_copy,
            ovmf_code=code,
            process=self.process,
            transport=transport or {
                "qmp": {"peer_pid": os.getpid(), "peer_uid": os.getuid()},
                "vnc": {"used": False},
                "ssh": {"used": False},
            },
            source_sha256=source_sha256,
        )

    def verify(self, checkpoint, **overrides):
        kwargs = dict(run_id="run-1", candidate_head="b" * 40,
                      platform="windows11-uefi-gpt", distro="mint", iso_sha256="c" * 64)
        kwargs.update(overrides)
        return controller.verify_pre_linux_checkpoint(checkpoint, **kwargs)

    # -- process identity ----------------------------------------------
    def test_peer_pid_reuse_and_uid_mismatch_fail_closed(self):
        live = controller.read_process_identity(os.getpid())
        self.assertEqual(live.pid, os.getpid())
        with mock.patch.object(controller, "proc_start_time_ticks", return_value=live.start_time_ticks + 1):
            with self.assertRaisesRegex(controller.CheckpointError, "process_pid_reused"):
                controller.assert_process_identity(live)
        with mock.patch.object(controller, "proc_start_time_ticks", return_value=live.start_time_ticks):
            with mock.patch.object(controller.os, "getuid", return_value=os.getuid() + 1):
                with self.assertRaises(controller.CheckpointError) as ctx:
                    controller.assert_process_identity(live)
                self.assertEqual(ctx.exception.reason, "process_identity_uid_mismatch")

        sock = mock.Mock()
        sock.getsockopt.return_value = struct.pack("3i", os.getpid() + 1, os.getuid(), 0)
        with self.assertRaises(controller.CheckpointError) as ctx:
            controller.assert_peer_credentials(sock, live)
        self.assertEqual(ctx.exception.reason, "peer_pid_mismatch")
        sock.getsockopt.return_value = b"short"
        with self.assertRaises(controller.CheckpointError) as ctx:
            controller.assert_peer_credentials(sock, live)
        self.assertEqual(ctx.exception.reason, "peer_credentials_unavailable")

    def test_qmp_rejects_wrong_peer_and_bad_socket_path(self):
        qmp = controller.QmpEndpoint(socket_path=self.workspace / "qmp.sock", workspace=self.workspace)
        qmp.validate()
        relative = controller.QmpEndpoint(socket_path=Path("qmp.sock"), workspace=self.workspace)
        with self.assertRaises(controller.CheckpointError) as ctx:
            relative.validate()
        self.assertEqual(ctx.exception.reason, "qmp_path_invalid")
        outside = controller.QmpEndpoint(socket_path=self.root / "qmp.sock", workspace=self.workspace)
        with self.assertRaises(controller.CheckpointError) as ctx:
            outside.validate()
        self.assertEqual(ctx.exception.reason, "qmp_path_outside_workspace")
        with self.assertRaises(controller.CheckpointError) as ctx:
            with controller.qmp_connect(qmp, self.process, timeout=0.2):
                self.fail("missing QMP socket accepted")
        self.assertEqual(ctx.exception.reason, "qmp_connect_timeout")

    # -- loopback ownership --------------------------------------------
    def test_loopback_listener_must_belong_to_qemu(self):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            port = listener.getsockname()[1]
            inode = controller.verify_loopback_listener_owner("127.0.0.1", port, self.process)
            self.assertIsInstance(inode, int)
            other = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(20)"])
            try:
                foreign = controller.read_process_identity(other.pid)
                with self.assertRaises(controller.CheckpointError) as ctx:
                    controller.verify_loopback_listener_owner("127.0.0.1", port, foreign)
                self.assertEqual(ctx.exception.reason, "endpoint_not_owned_by_qemu")
            finally:
                other.kill()
                other.wait(timeout=5)
        with self.assertRaises(controller.CheckpointError) as ctx:
            controller.verify_loopback_listener_owner("0.0.0.0", port, self.process)
        self.assertEqual(ctx.exception.reason, "endpoint_not_loopback")
        closed = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        closed.bind(("127.0.0.1", 0))
        free_port = closed.getsockname()[1]
        closed.close()
        with self.assertRaises(controller.CheckpointError) as ctx:
            controller.verify_loopback_listener_owner("127.0.0.1", free_port, self.process)
        self.assertEqual(ctx.exception.reason, "endpoint_not_listening")

    # -- VNC ------------------------------------------------------------
    def test_vnc_endpoint_rejects_wildcard_and_foreign_socket(self):
        with self.assertRaises(controller.CheckpointError) as ctx:
            controller.assert_vnc_endpoint_allowed(
                controller.VncEndpoint(kind="tcp", address="0.0.0.0", port=5901)
            )
        self.assertEqual(ctx.exception.reason, "vnc_not_loopback")
        self.assertEqual(controller.loopback_vnc_endpoint(5901).qemu_args(), ["-vnc", "127.0.0.1:1"])
        outside = controller.VncEndpoint(kind="unix", address=str(self.root / "v.sock"),
                                         workspace=self.workspace)
        with self.assertRaises(controller.CheckpointError) as ctx:
            controller.assert_vnc_endpoint_allowed(outside)
        self.assertEqual(ctx.exception.reason, "vnc_path_outside_workspace")

        path = self.workspace / "vnc.sock"
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        server.bind(str(path))
        server.listen(1)
        other = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(20)"])
        try:
            foreign = controller.read_process_identity(other.pid)
            core = threading.Thread(target=lambda: server.accept()[0].close(), daemon=True)
            core.start()
            with self.assertRaises(controller.CheckpointError) as ctx:
                controller.verify_vnc_peer(
                    controller.unix_vnc_endpoint(self.workspace), foreign, timeout=5
                )
            self.assertEqual(ctx.exception.reason, "peer_pid_mismatch")
        finally:
            server.close()
            other.kill()
            other.wait(timeout=5)

    def test_vnc_handshake_accepts_only_unauthenticated_rfb(self):
        path = self.workspace / "vnc.sock"
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        server.bind(str(path))
        server.listen(1)
        seen: list[dict] = []

        def serve(listener, version: bytes, types: bytes, name: bytes = b"gaslux") -> None:
            try:
                _serve_once(listener, version, types, name)
            except OSError:
                return

        def _serve_once(listener, version: bytes, types: bytes, name: bytes) -> None:
            peer, _ = listener.accept()
            with peer:
                peer.sendall(version)
                peer.recv(12)
                if version == b"RFB 003.008\n":
                    peer.sendall(bytes([len(types)]) + types)
                    chosen = peer.recv(1)
                else:
                    chosen = b""
                peer.sendall(struct.pack(">I", 0 if types and types[0] == 1 else 2))
                seen.append({"chosen": chosen})
                if types and types[0] == 1:
                    peer.recv(1)
                    peer.sendall(struct.pack(">HH", 1024, 768) + bytes(16)
                                 + struct.pack(">I", len(name)) + name)
                    peer.recv(8)
                    seen[-1]["pointer"] = True

        thread = threading.Thread(
            target=serve, args=(server, b"RFB 003.008\n", b"\x01"), daemon=True
        )
        thread.start()
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.connect(str(path))
            info = controller.vnc_handshake(client, timeout=5)
            controller.vnc_send_pointer(client, 10, 20)
            self.assertFalse(info["framebuffer_trusted"])
        thread.join(timeout=5)
        self.assertEqual(info["width"], 1024)
        self.assertTrue(seen and seen[0]["pointer"])

        shutil.rmtree(self.workspace)
        os.mkdir(self.workspace, 0o700)
        server2 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        server2.bind(str(path))
        server2.listen(1)
        thread = threading.Thread(
            target=serve, args=(server2, b"RFB 003.008\n", b"\x02"), daemon=True
        )
        thread.start()
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.connect(str(path))
            with self.assertRaises(controller.CheckpointError) as ctx:
                controller.vnc_handshake(client, timeout=5)
            self.assertEqual(ctx.exception.reason, "vnc_security_none")
        thread.join(timeout=5)
        server.close()
        server2.close()

    # -- SSH -----------------------------------------------------------
    @unittest.skipUnless(HAS_TOOLS, "ssh-keygen is required")
    def test_ssh_host_key_fingerprint_and_pinning(self):
        keys = self.root / "keys"
        os.mkdir(keys, 0o700)
        private, public = controller.generate_run_host_key(keys)
        fingerprint = controller.host_key_fingerprint(public)
        self.assertTrue(controller.SSH_FINGERPRINT_RE.fullmatch(fingerprint))
        known = keys / "known_hosts"
        controller.write_pinned_known_hosts(known, port=2222, public_key=public,
                                            fingerprint=fingerprint)
        controller.assert_pinned_known_hosts(known, fingerprint=fingerprint, port=2222)
        with self.assertRaises(controller.CheckpointError) as ctx:
            controller.assert_pinned_known_hosts(known, fingerprint="SHA256:" + "A" * 43, port=2222)
        self.assertEqual(ctx.exception.reason, "ssh_host_key_unknown")
        with self.assertRaises(controller.CheckpointError) as ctx:
            controller.assert_pinned_known_hosts(known, fingerprint=fingerprint, port=2223)
        self.assertEqual(ctx.exception.reason, "ssh_known_hosts_host_mismatch")
        endpoint = controller.SshEndpoint(
            port=2222, host_key=private, known_hosts=known, client_key=private
        )
        argv = controller.ssh_command(endpoint, "true")
        self.assertIn("StrictHostKeyChecking=yes", argv)
        self.assertIn("PasswordAuthentication=no", argv)
        self.assertIn("PreferredAuthentications=publickey", argv)
        self.assertIn(f"UserKnownHostsFile={known}", argv)
        args = endpoint.qemu_args()
        self.assertIn("hostfwd=tcp:127.0.0.1:2222-:22", " ".join(args))
        self.assertNotIn("0.0.0.0", " ".join(args))

        for insecure in (
            ["ssh", "-oStrictHostKeyChecking=no", "host"],
            ["ssh", "-o", "StrictHostKeyChecking=accept-new", "host"],
            ["ssh", "-oPreferredAuthentications=password", "host"],
            ["ssh", "-oUserKnownHostsFile=/dev/null", "host"],
            ["ssh", "-oPasswordAuthentication=yes", "host"],
        ):
            with self.subTest(argv=insecure):
                with self.assertRaises(controller.CheckpointError) as ctx:
                    controller.validate_ssh_options(insecure)
                self.assertEqual(ctx.exception.reason, "ssh_insecure_option")
        with self.assertRaises(controller.CheckpointError) as ctx:
            controller.validate_ssh_options(["ssh", "-o"])
        self.assertEqual(ctx.exception.reason, "ssh_option_incomplete")

        # An unknown host key must be rejected even when the pin is well formed.
        other_keys = self.root / "keys2"
        os.mkdir(other_keys, 0o700)
        _, other_public = controller.generate_run_host_key(other_keys)
        other_fingerprint = controller.host_key_fingerprint(other_public)
        self.assertNotEqual(fingerprint, other_fingerprint)
        controller.write_pinned_known_hosts(
            keys / "known2", port=2222, public_key=other_public,
            fingerprint=other_fingerprint,
        )
        with self.assertRaises(controller.CheckpointError) as ctx:
            controller.assert_pinned_known_hosts(keys / "known2", fingerprint=fingerprint,
                                                 port=2222)
        self.assertEqual(ctx.exception.reason, "ssh_host_key_unknown")

    @unittest.skipUnless(HAS_TOOLS, "ssh-keygen is required")
    def test_ssh_guest_auth_requires_pinned_host_key_and_per_run_client_key(self):
        keys = self.root / "guest-auth-keys"
        os.mkdir(keys, 0o700)
        host_key, host_public = controller.generate_run_host_key(keys)
        client_key, client_public = controller.generate_run_client_key(keys)
        self.assertNotEqual(client_key, host_key)
        fingerprint = controller.host_key_fingerprint(host_public)
        known = keys / "known_hosts"
        controller.write_pinned_known_hosts(
            known, port=2222, public_key=host_public, fingerprint=fingerprint)
        endpoint = controller.SshEndpoint(
            port=2222, host_key=host_key, known_hosts=known,
            client_key=client_key, fingerprint=fingerprint,
        )
        endpoint.validate()
        self.assertTrue(endpoint.receipt()["fingerprint_pinned"])
        self.assertEqual(endpoint.receipt()["host_key_fingerprint"], fingerprint)

        wrong_pin = controller.SshEndpoint(
            port=2222, host_key=host_key, known_hosts=known,
            client_key=client_key, fingerprint="SHA256:" + "A" * 43,
        )
        with self.assertRaises(controller.CheckpointError) as ctx:
            wrong_pin.validate()
        self.assertEqual(ctx.exception.reason, "ssh_host_key_unknown")

        unpinned = controller.SshEndpoint(
            port=2222, host_key=host_key, known_hosts=known, client_key=client_key)
        with self.assertRaises(controller.CheckpointError) as ctx:
            controller.prove_ssh_guest_authenticated(
                unpinned, user="gaslux", expected_token="tok-1", run_id="run-1")
        self.assertEqual(ctx.exception.reason, "ssh_guest_auth_unprepared")

        completed = subprocess.CompletedProcess(
            ["ssh"], 0,
            stdout="GASLUX_SSH_AUTH=tok-1:run-1:gaslux\n", stderr="")
        with mock.patch.object(controller, "ssh_exec", return_value=completed) as call:
            proof = controller.prove_ssh_guest_authenticated(
                endpoint, user="gaslux", expected_token="tok-1", run_id="run-1")
        self.assertEqual(call.call_args.args[0], endpoint)
        self.assertIn("GASLUX_SSH_AUTH", call.call_args.args[1])
        argv = controller.ssh_command(endpoint, call.call_args.args[1], user="gaslux")
        self.assertIn("StrictHostKeyChecking=yes", argv)
        self.assertIn("PreferredAuthentications=publickey", argv)
        self.assertIn("PasswordAuthentication=no", argv)
        self.assertTrue(proof["authenticated"])
        self.assertTrue(proof["fingerprint_pinned"])
        self.assertEqual(proof["host_key_fingerprint"], fingerprint)
        self.assertFalse(proof["trust_on_first_use_used"])

        for stdout, rc, reason in (
            ("GASLUX_SSH_AUTH=tok-1:run-1:mint\n", 0, "other user"),
            ("GASLUX_SSH_AUTH=tok-1:run-2:gaslux\n", 0, "other run"),
            ("GASLUX_SSH_AUTH=tok-1:run-1:gaslux\n", 255, "ssh rejected host key"),
        ):
            with self.subTest(reason=reason), mock.patch.object(
                controller, "ssh_exec",
                return_value=subprocess.CompletedProcess(["ssh"], rc, stdout=stdout, stderr="x"),
            ), self.assertRaises(controller.CheckpointError) as ctx:
                controller.prove_ssh_guest_authenticated(
                    endpoint, user="gaslux", expected_token="tok-1", run_id="run-1")
            self.assertEqual(ctx.exception.reason, "ssh_guest_authentication_failed")

        overlay, _ = self.make_chain()
        captured: list[list[str]] = []
        real_run = subprocess.run

        def fake_run(argv, **kwargs):
            if argv and argv[0] == "virt-customize":
                captured.append(list(argv))
                return subprocess.CompletedProcess(argv, 0)
            return real_run(argv, **kwargs)

        with mock.patch.object(controller.shutil, "which", return_value="/usr/bin/virt-customize"), \
             mock.patch.object(controller.subprocess, "run", side_effect=fake_run):
            receipt = controller.inject_guest_ssh_access(
                overlay, host_key, host_public, client_public, user="gaslux")
        self.assertEqual(len(captured), 1)
        joined = " ".join(captured[0])
        self.assertIn("/etc/ssh/ssh_host_ed25519_key", joined)
        self.assertIn("/home/gaslux/.ssh/authorized_keys", joined)
        self.assertIn("chown -R gaslux /home/gaslux/.ssh", joined)
        self.assertNotIn("PasswordAuthentication yes", joined)
        self.assertEqual(receipt["host_key_fingerprint"], fingerprint)
        with self.assertRaises(controller.CheckpointError) as ctx:
            controller.inject_guest_ssh_access(
                overlay, host_key, host_public, client_public, user="Bad User")
        self.assertEqual(ctx.exception.reason, "ssh_user_invalid")

    # -- checkpoint capture and verification ---------------------------
    def test_capture_writes_chain_manifest_and_verifies(self):
        checkpoint = self.capture()
        self.assertTrue(controller.SHA256_RE.fullmatch(checkpoint.checkpoint_id))
        self.assertEqual(checkpoint.computed_id(), checkpoint.checkpoint_id)
        self.assertEqual([layer.role for layer in checkpoint.layers], ["overlay", "backing-1"])
        self.assertEqual(checkpoint.layers[0].backing_path,
                         str(self.workspace / "base.qcow2"))
        for name in ("layer-0.qcow2", "layer-1.qcow2", "OVMF_VARS.fd", "manifest.json"):
            self.assertTrue((self.root / "cp" / name).is_file(), name)
        loaded = controller.load_verified_checkpoint(self.root / "cp")
        self.assertEqual(loaded.checkpoint_id, checkpoint.checkpoint_id)
        self.assertEqual(self.verify(loaded)["checkpoint_id"], checkpoint.checkpoint_id)

    def test_capture_rejects_relative_symlink_missing_and_bad_chain(self):
        overlay, backing = self.make_chain()
        code, vars_copy = self.make_ovmf()
        common = dict(run_id="run-1", candidate_head="b" * 40,
                      platform="windows11-uefi-gpt", distro="mint",
                      iso_sha256="c" * 64, ovmf_code=code, process=self.process,
                      transport={"qmp": {"peer_pid": os.getpid()}, "vnc": {"used": False},
                                 "ssh": {"used": False}})

        link = self.workspace / "link.qcow2"
        link.symlink_to(overlay)
        with self.assertRaises(controller.CheckpointError) as ctx:
            controller.capture_pre_linux_checkpoint(
                overlay=link, checkpoint_dir=self.root / "cp1", ovmf_vars=vars_copy, **common
            )
        self.assertEqual(ctx.exception.reason, "checkpoint_symlink")

        with self.assertRaises(controller.CheckpointError) as ctx:
            controller.capture_pre_linux_checkpoint(
                overlay=Path("overlay.qcow2"), checkpoint_dir=self.root / "cp2",
                ovmf_vars=vars_copy, **common
            )
        self.assertEqual(ctx.exception.reason, "checkpoint_relative_path")

        missing = self.workspace / "missing.qcow2"
        with self.assertRaises(controller.CheckpointError) as ctx:
            controller.capture_pre_linux_checkpoint(
                overlay=missing, checkpoint_dir=self.root / "cp3",
                ovmf_vars=vars_copy, **common
            )
        self.assertEqual(ctx.exception.reason, "checkpoint_file_missing")

        relative_backing = self.workspace / "rel.qcow2"
        relative_backing.write_bytes(qcow_header("base.qcow2"))
        with self.assertRaises(controller.CheckpointError) as ctx:
            controller.capture_pre_linux_checkpoint(
                overlay=relative_backing, checkpoint_dir=self.root / "cp4",
                ovmf_vars=vars_copy, **common
            )
        self.assertEqual(ctx.exception.reason, "checkpoint_chain_relative")

        cut = self.capture(checkpoint_dir=self.root / "cp5")
        (self.root / "cp5" / "layer-1.qcow2").write_bytes(b"tampered")
        with self.assertRaises(controller.CheckpointError) as ctx:
            self.verify(cut)
        self.assertEqual(ctx.exception.reason, "checkpoint_layer_changed")

        (self.root / "cp5" / "layer-1.qcow2").unlink()
        with self.assertRaises(controller.CheckpointError) as ctx:
            self.verify(cut)
        self.assertEqual(ctx.exception.reason, "checkpoint_layer_missing")

    def test_capture_refuses_an_exited_process_unless_the_caller_states_it(self):
        overlay, _ = self.make_chain()
        code, vars_copy = self.make_ovmf()
        dead_pid = 4194303
        self.assertFalse(Path(f"/proc/{dead_pid}").exists())
        retired = controller.ProcessIdentity(
            pid=dead_pid, uid=os.getuid(), start_time_ticks=12345)
        common = dict(
            overlay=overlay, checkpoint_dir=self.root / "cp-exited",
            run_id="run-1", candidate_head="b" * 40,
            platform="windows11-uefi-gpt", distro="mint",
            iso_sha256="c" * 64, ovmf_code=code, ovmf_vars=vars_copy,
            process=retired, source_sha256="a" * 64,
            transport={"qmp": {"peer_pid": dead_pid}, "vnc": {"used": False},
                       "ssh": {"used": False}},
        )
        with self.assertRaises(controller.CheckpointError) as ctx:
            controller.capture_pre_linux_checkpoint(**common)
        self.assertEqual(ctx.exception.reason, "process_unavailable")

        checkpoint = controller.capture_pre_linux_checkpoint(
            allow_exited_process=True, **common)
        self.assertTrue(checkpoint.process["exited_at_capture"])
        self.assertEqual(checkpoint.process["pid"], dead_pid)
        loaded = controller.load_verified_checkpoint(self.root / "cp-exited")
        self.assertEqual(loaded.checkpoint_id, checkpoint.checkpoint_id)
        self.assertEqual(self.verify(loaded)["checkpoint_id"], checkpoint.checkpoint_id)

    def test_capture_records_a_live_process_at_capture(self):
        checkpoint = self.capture(checkpoint_dir=self.root / "cp-live")
        self.assertFalse(checkpoint.process["exited_at_capture"])

    def test_overlay_and_ovmf_writes_after_cut_fail_closed(self):
        cut = self.capture()
        overlay = Path(cut.layers[0].source_path)
        with overlay.open("ab") as handle:
            handle.write(b"post-cut write")
        with self.assertRaises(controller.CheckpointError) as ctx:
            self.verify(cut)
        self.assertEqual(ctx.exception.reason, "checkpoint_overlay_changed_after_cut")

        shutil.rmtree(self.root / "ws")
        os.mkdir(self.root / "ws", 0o700)
        cut2 = self.capture(checkpoint_dir=self.root / "cp2")
        (self.root / "cp2" / "OVMF_VARS.fd").write_bytes(b"changed vars")
        with self.assertRaises(controller.CheckpointError) as ctx:
            self.verify(cut2)
        self.assertEqual(ctx.exception.reason, "checkpoint_ovmf_changed")

        os.unlink(self.root / "cp2" / "OVMF_VARS.fd")
        with self.assertRaises(controller.CheckpointError) as ctx:
            self.verify(cut2)
        self.assertEqual(ctx.exception.reason, "checkpoint_ovmf_missing")

    def test_divergent_source_and_binding_fail_closed(self):
        cut = self.capture(source_sha256=None)
        with self.assertRaises(controller.CheckpointError) as ctx:
            self.verify(cut)
        self.assertEqual(ctx.exception.reason, "checkpoint_source_unauthenticated")
        with self.assertRaises(controller.CheckpointError) as ctx:
            self.capture(checkpoint_dir=self.root / "cp2", source_sha256="not-a-digest")
        self.assertEqual(ctx.exception.reason, "checkpoint_source_hash_invalid")

        shutil.rmtree(self.root / "ws")
        os.mkdir(self.root / "ws", 0o700)
        cut2 = self.capture(checkpoint_dir=self.root / "cp3")
        for override, reason in (
            ({"run_id": "run-2"}, "checkpoint_run_mismatch"),
            ({"candidate_head": "d" * 40}, "checkpoint_candidate_mismatch"),
            ({"platform": "windows10-uefi-gpt"}, "checkpoint_platform_mismatch"),
            ({"distro": "zorin"}, "checkpoint_distro_mismatch"),
            ({"iso_sha256": "e" * 64}, "checkpoint_iso_mismatch"),
        ):
            with self.subTest(override=override), self.assertRaises(controller.CheckpointError) as ctx:
                self.verify(cut2, **override)
            self.assertEqual(ctx.exception.reason, reason)

    def test_manifest_tampering_and_incomplete_transport_fail_closed(self):
        cut = self.capture()
        manifest_path = self.root / "cp" / "manifest.json"
        raw = json.loads(manifest_path.read_text())
        raw["run_id"] = "run-2"
        manifest_path.write_text(json.dumps(raw))
        with self.assertRaises(controller.CheckpointError) as ctx:
            controller.load_verified_checkpoint(self.root / "cp")
        self.assertEqual(ctx.exception.reason, "checkpoint_id_mismatch")

        manifest_path.unlink()
        with self.assertRaises(controller.CheckpointError) as ctx:
            controller.load_verified_checkpoint(self.root / "cp")
        self.assertEqual(ctx.exception.reason, "checkpoint_file_missing")

        transport = {
            "qmp": {"peer_pid": os.getpid()},
            "vnc": {"used": True, "verified": False},
            "ssh": {"used": False},
        }
        shutil.rmtree(self.root / "ws")
        os.mkdir(self.root / "ws", 0o700)
        cut2 = self.capture(checkpoint_dir=self.root / "cp2", transport=transport)
        with self.assertRaises(controller.CheckpointError) as ctx:
            self.verify(cut2)
        self.assertEqual(ctx.exception.reason, "checkpoint_endpoint_unverified")

        shutil.rmtree(self.root / "ws")
        os.mkdir(self.root / "ws", 0o700)
        cut3 = self.capture(checkpoint_dir=self.root / "cp3")
        mismatched = dataclasses.replace(
            cut3,
            transport={"qmp": {"peer_pid": os.getpid() + 1}, "vnc": {"used": False},
                       "ssh": {"used": False}},
            checkpoint_id="",
        )
        mismatched = dataclasses.replace(mismatched,
                                         checkpoint_id=mismatched.computed_id())
        with self.assertRaises(controller.CheckpointError) as ctx:
            self.verify(mismatched)
        self.assertEqual(ctx.exception.reason, "checkpoint_transport_incomplete")

    # -- child overlay -------------------------------------------------
    def _fake_qemu_img(self, backing_for_child):
        def run(argv, **kwargs):
            target = Path(argv[-1])
            parent = backing_for_child or Path(argv[argv.index("-b") + 1])
            target.write_bytes(qcow_header(parent, virtual_size=32 * 1024 * 1024))
            return subprocess.CompletedProcess(argv, 0)
        return run

    def test_child_overlay_must_reference_checkpoint_copy(self):
        cut = self.capture()
        child = self.workspace / "child.qcow2"
        wrong = self.workspace / "other.qcow2"
        wrong.write_bytes(qcow_header(None))
        with mock.patch.object(controller.shutil, "which", return_value="/bin/qemu-img"), \
             mock.patch.object(controller.subprocess, "run",
                               side_effect=self._fake_qemu_img(wrong)):
            with self.assertRaises(controller.CheckpointError) as ctx:
                controller.create_linux_child_overlay(cut, child)
        self.assertEqual(ctx.exception.reason, "linux_child_backing_mismatch")

        child.unlink(missing_ok=True)
        with mock.patch.object(controller.shutil, "which", return_value="/bin/qemu-img"), \
             mock.patch.object(controller.subprocess, "run",
                               side_effect=self._fake_qemu_img(None)):
            with self.assertRaises(controller.CheckpointError) as ctx:
                controller.create_linux_child_overlay(cut, child)
        self.assertEqual(ctx.exception.reason, "linux_child_size_mismatch")

        child.unlink(missing_ok=True)
        parent = cut.directory / cut.layers[0].copy_name

        def correct(argv, **kwargs):
            Path(argv[-1]).write_bytes(qcow_header(parent))
            return subprocess.CompletedProcess(argv, 0)

        with mock.patch.object(controller.shutil, "which", return_value="/bin/qemu-img"), \
             mock.patch.object(controller.subprocess, "run", side_effect=correct):
            overlay = controller.create_linux_child_overlay(cut, child)
        controller.verify_linux_child_overlay(overlay, cut)
        (cut.directory / cut.layers[0].copy_name).write_bytes(
            qcow_header(parent.parent / "elsewhere.qcow2")
        )
        with self.assertRaises(controller.CheckpointError):
            controller.verify_linux_child_overlay(overlay, cut)

    # -- media gate and shutdown ---------------------------------------
    def test_guest_media_requires_verified_checkpoint(self):
        iso = self.root / "mint.iso"
        iso.write_bytes(b"iso")
        live_efi = self.root / "live.img"
        live_efi.write_bytes(b"efi")
        overlay = self.root / "overlay.qcow2"
        overlay.write_bytes(b"placeholder")
        ovmf_code = self.root / "CODE.fd"
        ovmf_vars_copy = self.root / "VARS.fd"
        ovmf_code.write_bytes(b"code")
        ovmf_vars_copy.write_bytes(b"vars")
        ovmf = {"ovmf_code": ovmf_code, "ovmf_vars_copy": ovmf_vars_copy}
        with self.assertRaisesRegex(runner.HarnessError, "guest_media_before_checkpoint"):
            runner.build_phase_qemu_command(
                overlay=overlay, firmware="uefi-gpt", kvm_available=False, memory_mb=1024,
                cpus=1, serial_log=self.root / "serial.log", iso_path=iso,
                live_efi_disk=live_efi, boot_from_cdrom=True,
                require_pre_linux_checkpoint=True, **ovmf,
            )
        with mock.patch.object(runner, "validate_regular_file_path"):
            argv = runner.build_phase_qemu_command(
                overlay=overlay, firmware="uefi-gpt", kvm_available=False, memory_mb=1024,
                cpus=1, serial_log=self.root / "serial.log", iso_path=iso,
                live_efi_disk=live_efi, boot_from_cdrom=True,
                pre_linux_checkpoint=object(), require_pre_linux_checkpoint=True, **ovmf,
            )
        self.assertIn(str(iso), " ".join(argv))
        # An ACK is coordination only: without the cut the media gate stays shut.
        with self.assertRaises(controller.CheckpointError) as ctx:
            controller.assert_guest_media_gated(
                ["qemu-system-x86_64", f"file={iso}"], [iso], checkpoint_verified=False
            )
        self.assertEqual(ctx.exception.reason, "guest_media_before_checkpoint")
        controller.assert_guest_media_gated([], [iso], checkpoint_verified=False)

    def test_shutdown_requires_guest_shutdown_and_zero_exit(self):
        def monitor(stream):
            return mock.Mock(), io.BytesIO(stream)

        proc = mock.Mock()
        proc.wait.return_value = 0
        event = (b'{"return":{}}\n'
                 b'{"event":"SHUTDOWN","data":{"guest":true,"reason":"guest-shutdown"}}\n')
        seen = controller.request_clean_shutdown(proc, monitor(event), self.process, timeout_seconds=5)
        self.assertEqual(seen["data"]["reason"], "guest-shutdown")

        for stream, reason in (
            (b'{"return":{}}\n{"event":"SHUTDOWN","data":{"guest":false,'
             b'"reason":"host-signal"}}\n', "shutdown_not_guest_initiated"),
            (b'{"return":{}}\n{"event":"RESET"}\n', "qmp_disconnected_before_shutdown"),
        ):
            with self.subTest(reason=reason), self.assertRaises(controller.CheckpointError) as ctx:
                controller.request_clean_shutdown(proc, monitor(stream), self.process,
                                                 timeout_seconds=5)
            self.assertEqual(ctx.exception.reason, reason)

        with self.assertRaises(controller.CheckpointError) as ctx:
            controller.request_clean_shutdown(proc, monitor(b'{"return":{}}\n'),
                                              self.process, timeout_seconds=0)
        self.assertEqual(ctx.exception.reason, "guest_clean_shutdown_unverified")

        proc.wait.return_value = 1
        with self.assertRaises(controller.CheckpointError) as ctx:
            controller.request_clean_shutdown(proc, monitor(event), self.process, timeout_seconds=5)
        self.assertEqual(ctx.exception.reason, "shutdown_exit_nonzero")

        proc.wait.side_effect = subprocess.TimeoutExpired("qemu", 1)
        with self.assertRaises(controller.CheckpointError) as ctx:
            controller.request_clean_shutdown(proc, monitor(event), self.process, timeout_seconds=5)
        self.assertEqual(ctx.exception.reason, "guest_clean_shutdown_unverified")

    def test_shutdown_uses_acpi_only_without_a_clean_channel(self):
        proc = mock.Mock()
        proc.wait.return_value = 0
        event = (b'{"return":{}}\n'
                 b'{"event":"SHUTDOWN","data":{"guest":true,"reason":"guest-shutdown"}}\n')

        acpi = mock.Mock()
        controller.request_clean_shutdown(proc, (acpi, io.BytesIO(event)), self.process,
                                          timeout_seconds=5)
        self.assertIn(b"system_powerdown", acpi.sendall.call_args[0][0])

        clean = mock.Mock()
        controller.request_clean_shutdown(proc, (clean, io.BytesIO(event)), self.process,
                                          timeout_seconds=5, clean_shutdown_requested=True)
        self.assertFalse(clean.sendall.called)

    def test_shutdown_read_timeout_is_a_typed_qmp_error(self):
        class SlowReader:
            def readline(self, *_args):
                raise TimeoutError("timed out")

        proc = mock.Mock()
        with self.assertRaises(controller.CheckpointError) as ctx:
            controller.qmp_send(mock.Mock(), SlowReader(), "query-status", timeout=0.1)
        self.assertEqual(ctx.exception.reason, "qmp_read_timeout")

        with self.assertRaises(controller.CheckpointError) as ctx:
            controller.request_clean_shutdown(proc, (mock.Mock(), SlowReader()), self.process,
                                              timeout_seconds=5, clean_shutdown_requested=True)
        self.assertEqual(ctx.exception.reason, "guest_clean_shutdown_unverified")
        self.assertIn("no guest-shutdown event", str(ctx.exception))

    def test_console_poweroff_types_the_clean_shutdown_over_vnc(self):
        sent: list[bytes] = []
        sock = mock.Mock()
        sock.sendall.side_effect = sent.append
        with mock.patch.object(controller.time, "sleep"):
            receipt = controller.request_console_poweroff(sock, settle_seconds=1)
        self.assertEqual(receipt["channel"], "vnc-text-console")
        self.assertFalse(receipt["acpi_used"])

        typed = "".join(
            chr(int.from_bytes(payload[6:10], "big"))
            for payload in sent
            if len(payload) == 8 and payload[0] == 4 and payload[1] == 1
            and int.from_bytes(payload[6:10], "big") < 128
        )
        self.assertIn("mint", typed)
        self.assertIn("sudo systemctl poweroff", typed)
        self.assertNotIn("poweroff -f", typed)
        self.assertNotIn("kill", typed)

        with self.assertRaises(controller.CheckpointError) as ctx:
            controller.vnc_keysym("\u00e9")
        self.assertEqual(ctx.exception.reason, "vnc_keysym_unsupported")

    def test_serial_console_poweroff_logs_in_and_powers_off(self):
        clock, sleep = fake_clock()
        text = ["Linux version 6.8.0\n\nlinux login: "]
        sent: list[bytes] = []

        def send(payload: bytes) -> None:
            sent.append(payload)
            if payload == b"mint\r":
                text.append("mint\r\nPassword: ")
            elif payload == b"\r":
                text.append("\r\nmint@linux:~$ ")

        receipt = controller.serial_console_poweroff(
            send, lambda: "".join(text), clock=clock, sleep=sleep)
        self.assertTrue(receipt["login_prompt_seen"])
        self.assertTrue(receipt["password_prompt_seen"])
        self.assertTrue(receipt["shell_prompt_seen"])
        self.assertTrue(receipt["poweroff_command_sent"])
        self.assertFalse(receipt["acpi_used"])
        self.assertEqual(receipt["attempts"], 1)
        self.assertEqual(sent, [b"mint\r", b"\r", b"sudo systemctl poweroff\r"])
        # The empty password is sent after a delay, not in the same instant.
        self.assertGreaterEqual(clock(), 2.0)

    def test_serial_console_poweroff_never_types_before_the_login_prompt(self):
        clock, sleep = fake_clock()
        sent: list[bytes] = []
        receipt = controller.serial_console_poweroff(
            sent.append, lambda: "GNU GRUB\nLinux version 6.8.0\n",
            clock=clock, sleep=sleep)
        self.assertFalse(receipt["login_prompt_seen"])
        self.assertFalse(receipt["poweroff_command_sent"])
        self.assertEqual(sent, [])

    def test_serial_console_poweroff_retries_once_then_stops(self):
        clock, sleep = fake_clock()
        text = ["linux login: "]
        sent: list[bytes] = []

        def send(payload: bytes) -> None:
            sent.append(payload)
            if payload == b"mint\r":
                text.append("mint\r\nPassword: ")
            else:
                text.append("Login incorrect\nlinux login: ")

        receipt = controller.serial_console_poweroff(
            send, lambda: "".join(text), clock=clock, sleep=sleep)
        self.assertFalse(receipt["shell_prompt_seen"])
        self.assertFalse(receipt["poweroff_command_sent"])
        self.assertEqual(receipt["attempts"], 2)
        self.assertEqual(sent.count(b"mint\r"), 2)
        self.assertNotIn(b"sudo systemctl poweroff\r", sent)

    def test_serial_console_poweroff_retries_after_an_empty_password_is_refused(self):
        clock, sleep = fake_clock()
        text = ["linux login: "]
        sent: list[bytes] = []
        replies = ["Login incorrect\nlinux login: ", "\r\nmint@linux:~$ "]

        def send(payload: bytes) -> None:
            sent.append(payload)
            if payload == b"mint\r":
                text.append("mint\r\nPassword: ")
            elif payload == b"\r":
                text.append(replies.pop(0))

        receipt = controller.serial_console_poweroff(
            send, lambda: "".join(text), clock=clock, sleep=sleep)
        self.assertTrue(receipt["shell_prompt_seen"])
        self.assertTrue(receipt["poweroff_command_sent"])
        self.assertEqual(receipt["attempts"], 2)
        self.assertEqual(sent, [b"mint\r", b"\r", b"mint\r", b"\r",
                                b"sudo systemctl poweroff\r"])

    def test_serial_console_poweroff_accepts_a_shell_without_a_password(self):
        clock, sleep = fake_clock()
        text = ["linux login: "]
        sent: list[bytes] = []

        def send(payload: bytes) -> None:
            sent.append(payload)
            if payload == b"mint\r":
                text.append("mint\r\nmint@linux:~$ ")

        receipt = controller.serial_console_poweroff(
            send, lambda: "".join(text), clock=clock, sleep=sleep)
        self.assertTrue(receipt["shell_prompt_seen"])
        self.assertTrue(receipt["poweroff_command_sent"])
        self.assertFalse(receipt["password_prompt_seen"])
        self.assertEqual(sent, [b"mint\r", b"sudo systemctl poweroff\r"])

    def test_qmp_reader_survives_a_read_timeout(self):
        left, right = socket.socketpair()
        try:
            left.settimeout(0.05)
            reader = controller.QmpLineReader(left)
            with self.assertRaises(controller.CheckpointError) as ctx:
                controller._qmp_read_line(left, reader, command="wait")
            self.assertEqual(ctx.exception.reason, "qmp_read_timeout")
            right.sendall(b'{"event":"SHUTDOWN"}\n')
            left.settimeout(1)
            self.assertEqual(reader.readline(), b'{"event":"SHUTDOWN"}\n')
        finally:
            left.close()
            right.close()

    def test_acpi_fallback_works_after_a_qmp_read_timeout(self):
        proc = mock.Mock()
        proc.wait.return_value = 0
        left, right = socket.socketpair()
        commands: list[bytes] = []

        def peer() -> None:
            data = b""
            while b"\n" not in data:
                chunk = right.recv(4096)
                if not chunk:
                    return
                data += chunk
            commands.append(data)
            right.sendall(b'{"return":{}}\n'
                          b'{"event":"SHUTDOWN","data":{"guest":true,'
                          b'"reason":"guest-shutdown"}}\n')

        worker = threading.Thread(target=peer, daemon=True)
        worker.start()
        try:
            left.settimeout(0.1)
            receipt = controller.request_clean_shutdown(
                proc, (left, controller.QmpLineReader(left)), self.process,
                timeout_seconds=5, clean_shutdown_requested=True,
                acpi_fallback_after_seconds=0.05)
            self.assertTrue(receipt["acpi_fallback_used"])
            self.assertEqual(len(commands), 1)
            self.assertIn(b"system_powerdown", commands[0])
        finally:
            worker.join(timeout=2)
            left.close()
            right.close()

    def test_boot_menu_enter_selects_the_default_entry(self):
        sent: list[bytes] = []
        sock = mock.Mock()
        sock.sendall.side_effect = sent.append
        receipt = controller.vnc_boot_default_entry(sock)
        self.assertTrue(receipt["menu_enter_sent"])
        self.assertEqual([payload[1] for payload in sent], [1, 0])
        self.assertTrue(all(int.from_bytes(p[6:10], "big") == 0xFF0D for p in sent))

    def test_acpi_is_only_the_alternative_after_the_console_request(self):
        proc = mock.Mock()
        proc.wait.return_value = 0
        event = (b'{"return":{}}\n'
                 b'{"event":"SHUTDOWN","data":{"guest":true,"reason":"guest-shutdown"}}\n')

        class SilentReader:
            def readline(self, *_args):
                return b'{"return":{}}\n'

        sock = mock.Mock()
        with self.assertRaises(controller.CheckpointError) as ctx:
            controller.request_clean_shutdown(
                proc, (sock, SilentReader()), self.process,
                timeout_seconds=0.3, clean_shutdown_requested=True,
                acpi_fallback_after_seconds=0.05)
        self.assertEqual(ctx.exception.reason, "guest_clean_shutdown_unverified")
        acpi = [call for call in sock.sendall.call_args_list
                if b"system_powerdown" in call[0][0]]
        self.assertEqual(len(acpi), 1)

        clean = mock.Mock()
        with self.assertRaises(controller.CheckpointError):
            controller.request_clean_shutdown(
                proc, (clean, SilentReader()), self.process,
                timeout_seconds=0.1, clean_shutdown_requested=True)
        self.assertFalse(clean.sendall.called)

        seen = controller.request_clean_shutdown(
            proc, (mock.Mock(), io.BytesIO(event)), self.process,
            timeout_seconds=5, clean_shutdown_requested=True)
        self.assertFalse(seen["acpi_fallback_used"])

        with self.assertRaises(controller.CheckpointError) as ctx:
            controller.request_clean_shutdown(
                proc, (mock.Mock(), io.BytesIO(event)), self.process,
                timeout_seconds=5, clean_shutdown_requested=True,
                acpi_fallback_after_seconds=0)
        self.assertEqual(ctx.exception.reason, "acpi_fallback_invalid")

    def test_host_plan_transaction_binding_stays_closed(self):
        self.assertFalse(controller.host_plan_binds_transaction(None, "txn"))
        self.assertFalse(controller.host_plan_binds_transaction({}, "txn"))
        self.assertFalse(controller.host_plan_binds_transaction(
            {"transactionId": "other"}, "txn"))
        self.assertTrue(controller.host_plan_binds_transaction({"transactionId": "txn"}, "txn"))
        self.assertTrue(controller.host_plan_binds_transaction({"planId": "txn"}, "txn"))

    def test_host_transaction_binding_needs_the_plan_state_ack_and_captured_checkpoint(self):
        plan_id = "0123456789abcdef0123456789abcdef"
        cut = self.capture(checkpoint_dir=self.root / "cp-bind", transaction_id=plan_id)
        run_id = "run-1"
        plan = {"planId": plan_id}
        state = {"planId": plan_id}
        ack = {"schemaVersion": 1, "sequence": 3, "transactionId": plan_id,
               "checkpointId": cut.checkpoint_id}

        report = controller.host_transaction_binding(
            plan, state, ack, checkpoint=cut, run_id=run_id)
        self.assertTrue(report["verified"])
        self.assertTrue(report["checkpoint_verified"])
        self.assertEqual(report["checkpoint_id"], cut.checkpoint_id)
        self.assertEqual(controller.host_transaction_id(plan, state, ack), plan_id)
        self.assertIsNone(controller.host_transaction_id(plan, state, {**ack, "transactionId": "b" * 32}))

        for broken_plan, broken_state, broken_ack, reason in (
            (None, state, ack, "missing plan"),
            ({"planId": "not-hex"}, state, ack, "invalid plan id"),
            (plan, {"planId": "b" * 32}, ack, "state diverges"),
            (plan, None, ack, "missing state"),
            (plan, state, None, "missing ack"),
            (plan, state, {"transactionId": "b" * 32, "checkpointId": cut.checkpoint_id},
             "ack diverges"),
        ):
            with self.subTest(reason=reason):
                self.assertFalse(
                    controller.host_transaction_binding(
                        broken_plan, broken_state, broken_ack,
                        checkpoint=cut, run_id=run_id)["verified"])

    def test_host_transaction_binding_rejects_a_well_formed_but_unproven_checkpoint(self):
        plan_id = "0123456789abcdef0123456789abcdef"
        cut = self.capture(checkpoint_dir=self.root / "cp-bind2", transaction_id=plan_id)
        plan = {"planId": plan_id}
        state = {"planId": plan_id}
        forged = "a" * 64
        valid_ack = {"transactionId": plan_id, "checkpointId": cut.checkpoint_id}

        # A valid 64-hex checkpointId is not proof without the captured checkpoint.
        no_checkpoint = controller.host_transaction_binding(
            plan, state, valid_ack, run_id="run-1")
        self.assertFalse(no_checkpoint["verified"])
        self.assertFalse(no_checkpoint["checkpoint_verified"])
        self.assertIn("captured_checkpoint_missing", no_checkpoint["checkpoint_binding_errors"])

        ack_mismatch = controller.host_transaction_binding(
            plan, state, {"transactionId": plan_id, "checkpointId": forged},
            checkpoint=cut, run_id="run-1")
        self.assertFalse(ack_mismatch["verified"])
        self.assertIn("ack_checkpoint_mismatch", ack_mismatch["checkpoint_binding_errors"])

        other_run = controller.host_transaction_binding(
            plan, state, valid_ack, checkpoint=cut, run_id="run-2")
        self.assertFalse(other_run["verified"])
        self.assertIn("captured_checkpoint_run_mismatch", other_run["checkpoint_binding_errors"])

        # A checkpoint captured without a transaction id never binds.
        untagged = self.capture(checkpoint_dir=self.root / "cp-bind3")
        untagged_binding = controller.host_transaction_binding(
            plan, state, {"transactionId": plan_id, "checkpointId": untagged.checkpoint_id},
            checkpoint=untagged, run_id="run-1")
        self.assertFalse(untagged_binding["verified"])
        self.assertIn("captured_checkpoint_transaction_mismatch",
                      untagged_binding["checkpoint_binding_errors"])

        no_id = controller.host_transaction_binding(
            plan, state, {"transactionId": plan_id}, checkpoint=cut, run_id="run-1")
        self.assertFalse(no_id["verified"])
        self.assertFalse(no_id["checkpoint_verified"])

        bad_checkpoint = controller.host_transaction_binding(
            plan, state, {"transactionId": plan_id, "checkpointId": "abc"},
            checkpoint=cut, run_id="run-1")
        self.assertFalse(bad_checkpoint["checkpoint_verified"])

        # The capture and verification refuse a malformed transaction id.
        with self.assertRaises(controller.CheckpointError) as ctx:
            self.capture(checkpoint_dir=self.root / "cp-bad-txn", transaction_id="not-hex")
        self.assertEqual(ctx.exception.reason, "checkpoint_transaction_invalid")
        with self.assertRaises(controller.CheckpointError) as ctx:
            self.verify(cut, transaction_id="b" * 32)
        self.assertEqual(ctx.exception.reason, "checkpoint_transaction_mismatch")
        with self.assertRaises(controller.CheckpointError) as ctx:
            self.verify(untagged, transaction_id=plan_id)
        self.assertEqual(ctx.exception.reason, "checkpoint_transaction_missing")


class ProbeBootTests(unittest.TestCase):
    """The probe sends no key before it sees the kernel and the login prompt."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.serial = Path(self._tmp.name) / "serial.log"
        self.serial.write_text("GNU GRUB version 2.12\n")
        self.sent: list[bytes] = []
        self.sock = mock.Mock()
        self.sock.sendall.side_effect = self.sent.append

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def make_key(self, path: Path) -> Path:
        path.write_text("key")
        os.chmod(path, 0o600)
        return path

    def fake_clock(self):
        now = [0.0]

        def sleep(seconds):
            now[0] += seconds

        return (lambda: now[0]), sleep

    def writer(self):
        written = []
        return written, written.append

    def test_kernel_seen_sends_no_key(self):
        self.serial.write_text("Linux version 6.8.0-generic\n")
        clock, sleep = self.fake_clock()
        stage = probe._wait_for_kernel(self.serial, clock=clock, sleep=sleep)
        self.assertTrue(stage["kernel_seen"])
        self.assertEqual(stage["enter_attempts"], 0)

    def test_live_bootstrap_boots_the_iso_kernel_with_a_serial_console(self):
        cfg = runner.build_live_boot_grub_cfg(
            "mint", kernel="casper/vmlinuz", initrd="casper/initrd.lz",
            boot_args="boot=casper live-media-path=/casper")
        self.assertIn("serial --unit=0 --speed=115200", cfg)
        self.assertIn("terminal_input serial", cfg)
        self.assertIn("terminal_output serial", cfg)
        self.assertIn("set timeout=0", cfg)
        self.assertIn("console=tty0 console=ttyS0,115200n8", cfg)
        self.assertIn("systemd.wants=serial-getty@ttyS0.service", cfg)
        self.assertIn("linux ($source)/casper/vmlinuz", cfg)
        self.assertIn("initrd ($source)/casper/initrd.lz", cfg)

    def test_live_bootstrap_disables_the_casper_medium_prompt(self):
        cfg = runner.build_live_boot_grub_cfg(
            "mint", kernel="casper/vmlinuz", initrd="casper/initrd.lz",
            boot_args="boot=casper live-media-path=/casper "
                       + probe.LIVE_BOOT_EXTRA_ARGS)
        self.assertIn("noprompt", cfg)
        with self.assertRaises(runner.HarnessError):
            runner.build_live_boot_efi_disk(
                "mint", Path(self._tmp.name) / "mint.iso", Path(self._tmp.name),
                extra_boot_args="noprompt; rm -rf /")

    def test_boot_wait_keeps_periodic_screen_evidence(self):
        clock, sleep = self.fake_clock()
        seen = []
        with self.assertRaises(probe.controller.CheckpointError):
            probe._wait_for_kernel(self.serial, clock=clock, sleep=sleep,
                                   on_poll=seen.append)
        self.assertGreater(len(seen), 1)
        self.assertEqual(seen[0], 1)

    def test_vnc_update_request_is_a_framebuffer_request(self):
        sent: list[bytes] = []
        sock = mock.Mock()
        sock.sendall.side_effect = sent.append
        controller.vnc_request_update(sock, 1280, 800)
        self.assertEqual(len(sent), 1)
        self.assertEqual(len(sent[0]), 10)
        self.assertEqual(sent[0][0], 3)
        self.assertEqual(sent[0][1], 1)
        self.assertEqual(struct.unpack(">HH", sent[0][6:10]), (1280, 800))
        with self.assertRaises(controller.CheckpointError) as ctx:
            controller.vnc_request_update(sock, 0, 800)
        self.assertEqual(ctx.exception.reason, "vnc_framebuffer_size_invalid")

    def test_missing_kernel_is_a_boot_timeout_with_no_key(self):
        clock, sleep = self.fake_clock()
        with self.assertRaises(probe.controller.CheckpointError) as ctx:
            probe._wait_for_kernel(self.serial, clock=clock, sleep=sleep)
        self.assertEqual(ctx.exception.reason, "guest_boot_timeout")
        self.assertEqual(clock(), probe.BOOT_TIMEOUT_SECONDS)

    def test_serial_port_is_a_bidirectional_chardev(self):
        argv = self.build_argv()
        chardev = argv[argv.index("-chardev") + 1]
        self.assertIn("socket,id=serial0", chardev)
        self.assertTrue(chardev.endswith("source-serial.sock,server=on,wait=off"))
        self.assertEqual(argv[argv.index("-serial") + 1], "chardev:serial0")
        self.assertFalse(any(item.startswith("file:") for item in argv))

    def test_login_prompt_gates_the_poweroff_keys(self):
        clock, sleep = self.fake_clock()
        self.assertFalse(
            probe._wait_for_login(self.serial, clock=clock, sleep=sleep)
            ["login_prompt_seen"])
        self.serial.write_text("Linux version 6.8.0\n\nlinux login: ")
        self.assertTrue(
            probe._wait_for_login(self.serial, clock=clock, sleep=sleep)
            ["login_prompt_seen"])

    def build_argv(self):
        workspace = Path(self._tmp.name).resolve()
        os.chmod(workspace, 0o700)
        return probe._boot_argv(
            overlay=workspace / "overlay.qcow2", iso=workspace / "mint.iso",
            live_efi=workspace / "live-efi-mint.img",
            serial_socket=workspace / "source-serial.sock",
            ovmf_code=workspace / "CODE.fd",
            ovmf_vars=workspace / "VARS.fd",
            qmp=controller.QmpEndpoint(socket_path=workspace / "qmp.sock", workspace=workspace),
            vnc=controller.VncEndpoint(kind="unix", address=str(workspace / "vnc.sock")),
            ssh=controller.SshEndpoint(port=2222, host_key=self.make_key(workspace / "k"),
                                       known_hosts=self.make_key(workspace / "kh")),
        )

    def test_boot_argv_reserves_memory_for_the_live_session(self):
        argv = self.build_argv()
        self.assertEqual(argv[argv.index("-m") + 1], "4096")

    def test_boot_argv_boots_the_bootstrap_disk_before_the_iso(self):
        argv = self.build_argv()
        live = argv[argv.index("ide-hd,drive=liveefi,bus=ide.3,bootindex=1") - 2]
        self.assertEqual(live, "if=none,id=liveefi,file=" + str(Path(self._tmp.name).resolve()
                         / "live-efi-mint.img") + ",format=raw,snapshot=on")
        self.assertIn("ide-cd,drive=installiso,bus=ide.1,bootindex=2", argv)
        self.assertIn("ide-hd,drive=osdisk,bus=ide.0,bootindex=3", argv)


if __name__ == "__main__":
    unittest.main()
