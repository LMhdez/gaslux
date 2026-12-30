"""Contracts and real QEMU tests for portable checkpoint export/import, R2 quota, and retention."""
from __future__ import annotations

import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile
import unittest

from auto_tests.tools import gaslux_vm_lifecycle_runner as runner

controller = runner.checkpoint_controller
boot = runner.boot_harness


def _write_private_tar(target: Path, members: list[tuple[str, bytes, int | None]]) -> None:
    with tarfile.open(target, mode="w", format=tarfile.PAX_FORMAT) as archive:
        for name, data, mtype in members:
            ti = tarfile.TarInfo(name=name)
            if mtype is not None:
                ti.type = mtype
                ti.linkname = "/etc/passwd"
                ti.size = 0
                archive.addfile(ti)
            else:
                ti.size = len(data)
                ti.mode = 0o600
                archive.addfile(ti, io.BytesIO(data))
    os.chmod(target, 0o600)


class R2QuotaAndRetentionTests(unittest.TestCase):
    def test_r2_quota_budget_accepts_within_free_tier_and_rejects_overflow(self):
        ok = controller.evaluate_r2_quota_budget(
            existing_bytes=1_500_000_000,
            bundle_bytes=1_000_000_000,
            retention_days=3.0,
            max_retained=2,
            class_a_ops_used=100,
            class_b_ops_used=500,
        )
        self.assertTrue(ok["within_free_tier"])
        self.assertEqual(ok["additional_cost_usd"], 0.0)
        self.assertEqual(ok["projected_storage_bytes"], 3_500_000_000)
        self.assertEqual(ok["remaining_headroom_bytes"], 4_500_000_000)
        self.assertAlmostEqual(ok["estimated_gb_month_increment"], 0.2, places=6)

        with self.assertRaisesRegex(controller.CheckpointError, "r2_quota_exceeded"):
            controller.evaluate_r2_quota_budget(
                existing_bytes=6_500_000_000,
                bundle_bytes=2_000_000_000,
                max_retained=1,
            )
        with self.assertRaisesRegex(controller.CheckpointError, "r2_quota_exceeded"):
            controller.evaluate_r2_quota_budget(
                existing_bytes=0,
                bundle_bytes=100,
                class_a_ops_used=800_000,
                estimated_class_a_ops=1,
            )
        with self.assertRaisesRegex(controller.CheckpointError, "r2_quota_exceeded"):
            controller.evaluate_r2_quota_budget(
                existing_bytes=0,
                bundle_bytes=100,
                class_b_ops_used=8_000_000,
                estimated_class_b_ops=1,
            )
        with self.assertRaisesRegex(controller.CheckpointError, "r2_quota_input_invalid"):
            controller.evaluate_r2_quota_budget(existing_bytes=-1, bundle_bytes=100)

    def test_retention_protects_windows_images_and_bounds_checkpoints(self):
        now = 1_800_000_000
        day = 86400
        objects = [
            # Original Windows images MUST never be selected for deletion.
            {"key": "windows/win11-base.qcow2.zst", "size_bytes": 5_000_000_000, "last_modified_unix": now - 90 * day},
            {"key": "gaslux-checkpoints/windows-backup.tar.zst", "size_bytes": 1_000, "last_modified_unix": now - 90 * day},
            {"key": "gaslux-checkpoints/../win11.tar.zst", "size_bytes": 1_000, "last_modified_unix": now - 90 * day},
            {"key": "gaslux-checkpoints/golden/item.tar.zst", "size_bytes": 1_000, "last_modified_unix": now - 90 * day},
            {"key": "other/mint.iso", "size_bytes": 3_000_000_000, "last_modified_unix": now - 90 * day},
            # Eligible checkpoint bundles:
            {"key": "gaslux-checkpoints/run-newest.tar.zst", "size_bytes": 500, "last_modified_unix": now - 1 * day},
            {"key": "gaslux-checkpoints/run-second.tar.zst", "size_bytes": 600, "last_modified_unix": now - 2 * day},
            {"key": "gaslux-checkpoints/run-third.tar.zst", "size_bytes": 700, "last_modified_unix": now - 3 * day},
            {"key": "gaslux-checkpoints/run-expired.tar.zst", "size_bytes": 800, "last_modified_unix": now - 10 * day},
        ]
        plan = controller.plan_checkpoint_retention(
            objects, max_count=2, max_age_seconds=7 * day, now_unix=now,
        )
        self.assertEqual([o["key"] for o in plan["keep"]], [
            "gaslux-checkpoints/run-newest.tar.zst",
            "gaslux-checkpoints/run-second.tar.zst",
        ])
        self.assertEqual(
            {o["key"]: o["reason"] for o in plan["delete"]},
            {
                "gaslux-checkpoints/run-third.tar.zst": "exceeds_max_count",
                "gaslux-checkpoints/run-expired.tar.zst": "expired_age",
            },
        )
        self.assertEqual(len(plan["skipped_non_checkpoint"]), 5)
        self.assertEqual(plan["remaining_bytes"], 1100)
        self.assertEqual(plan["freed_bytes"], 1500)


class PortableArchiveSecurityTests(unittest.TestCase):
    def test_import_rejects_traversal_and_symlink_members(self):
        for name, mtype in (("../escape.qcow2", None), ("sub/layer-0.qcow2", None), ("layer-0.qcow2", tarfile.SYMTYPE)):
            with self.subTest(name=name, mtype=mtype):
                with tempfile.TemporaryDirectory(prefix="glport-", dir="/tmp") as tmp:
                    root = Path(tmp)
                    os.chmod(root, 0o700)
                    bundle = root / "bad.tar"
                    _write_private_tar(bundle, [(name, b"x", mtype)])
                    bundle_sha = controller.sha256_file(bundle)
                    dest = root / "dest"
                    os.mkdir(dest, 0o700)
                    with self.assertRaisesRegex(
                        controller.CheckpointError,
                        "portable_member_(?:disallowed|not_regular)",
                    ):
                        controller.import_portable_checkpoint(
                            bundle, dest,
                            expected_bundle_sha256=bundle_sha,
                            expected_content_id="0" * 64,
                        )

    def test_import_rejects_archive_size_bomb_cap(self):
        with tempfile.TemporaryDirectory(prefix="glport-", dir="/tmp") as tmp:
            root = Path(tmp)
            os.chmod(root, 0o700)
            bundle = root / "big.tar"
            _write_private_tar(bundle, [("manifest.json", b"a" * 2048, None)])
            bundle_sha = controller.sha256_file(bundle)
            dest = root / "dest"
            os.mkdir(dest, 0o700)
            with self.assertRaisesRegex(controller.CheckpointError, "portable_archive_too_large"):
                controller.import_portable_checkpoint(
                    bundle, dest,
                    expected_bundle_sha256=bundle_sha,
                    expected_content_id="0" * 64,
                    max_extracted_bytes=1024,
                )


@unittest.skipUnless(
    os.name == "posix" and all(shutil.which(name) for name in (
        "qemu-system-x86_64", "qemu-img", "qemu-io", "zstd",
    )),
    "requires Linux QEMU and zstd",
)
class PortableCheckpointRealQemuTests(unittest.TestCase):
    def _launch_paused(self, root: Path, disk: Path, code: Path, variables: Path, name: str):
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
                    self.assertTrue(any(
                        device.get("inserted", {}).get("file") == str(disk)
                        for device in block
                    ))
                    controller.qmp_send(*monitor, "quit")
                self.assertEqual(process.wait(timeout=15), 0)
            finally:
                if process.poll() is None:
                    process.kill()
            return identity

    def test_export_transfer_import_and_real_qemu_resume_with_fresh_inodes(self):
        with tempfile.TemporaryDirectory(prefix="glcross-", dir="/tmp") as tmp:
            root = Path(tmp)
            os.chmod(root, 0o700)
            runner_a = root / "runner-a"
            runner_b = root / "runner-b"
            transfer = root / "transfer"
            for d in (runner_a, runner_b, transfer):
                os.mkdir(d, 0o700)

            backing = runner_a / "base.qcow2"
            overlay = runner_a / "overlay.qcow2"
            subprocess.run(["qemu-img", "create", "-f", "qcow2", str(backing), "64M"], check=True)
            runner.create_owned_overlay(overlay, backing)
            code_a = runner_a / "OVMF_CODE.fd"
            vars_a = runner_a / "OVMF_VARS.fd"
            for target, candidates in (
                (code_a, boot.DEFAULT_OVMF_CODE_CANDIDATES),
                (vars_a, boot.DEFAULT_OVMF_VARS_CANDIDATES),
            ):
                shutil.copyfile(boot.find_ovmf_file(None, candidates, target.name), target)

            identity = self._launch_paused(runner_a, overlay, code_a, vars_a, "source")
            binding = {
                "run_id": "cross-runner-contract",
                "candidate_head": "3" * 40,
                "platform": "uefi-test",
                "distro": "zorin",
                "iso_sha256": "c" * 64,
                "transaction_id": "f" * 32,
            }
            source_sha = controller.sha256_file(backing)
            ovmf_code_sha = controller.sha256_file(code_a)
            cut_dir_a = runner_a / "cut"
            cut_a = controller.capture_pre_linux_checkpoint(
                overlay=overlay, checkpoint_dir=cut_dir_a,
                ovmf_vars=vars_a, ovmf_code=code_a,
                process=identity,
                transport={"qmp": {"peer_pid": identity.pid},
                           "vnc": {"used": False}, "ssh": {"used": False}},
                source_sha256=source_sha, allow_exited_process=True, **binding,
            )

            # Export compressed portable bundle from Runner A.
            bundle = transfer / "checkpoint.tar.zst"
            export_receipt = controller.export_portable_checkpoint(cut_a, bundle, compression="zstd")
            self.assertEqual(export_receipt["original_checkpoint_id"], cut_a.checkpoint_id)
            self.assertTrue(bundle.exists())
            self.assertLess(export_receipt["bundle_size_bytes"], export_receipt["uncompressed_bytes"])

            # Verify R2 free-tier quota guard accepts this bundle at zero additional cost.
            quota = controller.evaluate_r2_quota_budget(
                existing_bytes=0,
                bundle_bytes=export_receipt["bundle_size_bytes"],
                retention_days=1.0,
                max_retained=1,
            )
            self.assertTrue(quota["within_free_tier"])
            self.assertEqual(quota["additional_cost_usd"], 0.0)

            # Copy OVMF_CODE to Runner B and COMPLETELY REMOVE Runner A to simulate a distinct runner.
            code_b = runner_b / "OVMF_CODE.fd"
            shutil.copyfile(code_a, code_b)
            original_layer0_ino = cut_a.layers[0].ino
            shutil.rmtree(runner_a)
            self.assertFalse(runner_a.exists())

            # Import into Runner B with strict content authentication and binding checks.
            cut_dir_b = runner_b / "imported-cut"
            os.mkdir(cut_dir_b, 0o700)

            # Negative checks before valid import:
            for bad_kwargs, reason in (
                ({"expected_bundle_sha256": "0" * 64}, "portable_bundle_sha256_mismatch"),
                ({"expected_content_id": "0" * 64}, "portable_expected_content_id_mismatch"),
                ({"expected_transaction_id": "0" * 32}, "checkpoint_transaction_mismatch"),
                ({"expected_candidate_head": "9" * 40}, "checkpoint_candidate_mismatch"),
                ({"expected_distro": "mint"}, "checkpoint_distro_mismatch"),
                ({"expected_iso_sha256": "0" * 64}, "checkpoint_iso_mismatch"),
                ({"expected_source_sha256": "0" * 64}, "checkpoint_source_mismatch"),
                ({"expected_ovmf_code_sha256": "0" * 64}, "checkpoint_ovmf_code_mismatch"),
            ):
                with self.subTest(reason=reason):
                    bad_dir = runner_b / f"bad-{reason}"
                    os.mkdir(bad_dir, 0o700)
                    kwargs = {
                        "expected_bundle_sha256": export_receipt["bundle_sha256"],
                        "expected_content_id": export_receipt["content_id"],
                        "expected_transaction_id": binding["transaction_id"],
                        "expected_candidate_head": binding["candidate_head"],
                        "expected_platform": binding["platform"],
                        "expected_distro": binding["distro"],
                        "expected_iso_sha256": binding["iso_sha256"],
                        "expected_source_sha256": source_sha,
                        "expected_ovmf_code_sha256": ovmf_code_sha,
                    }
                    kwargs.update(bad_kwargs)
                    with self.assertRaisesRegex(controller.CheckpointError, reason):
                        controller.import_portable_checkpoint(bundle, bad_dir, **kwargs)

            cut_b, import_receipt = controller.import_portable_checkpoint(
                bundle, cut_dir_b,
                expected_bundle_sha256=export_receipt["bundle_sha256"],
                expected_content_id=export_receipt["content_id"],
                expected_transaction_id=binding["transaction_id"],
                expected_candidate_head=binding["candidate_head"],
                expected_platform=binding["platform"],
                expected_distro=binding["distro"],
                expected_iso_sha256=binding["iso_sha256"],
                expected_source_sha256=source_sha,
                expected_ovmf_code_sha256=ovmf_code_sha,
            )
            self.assertTrue(import_receipt["fresh_local_identity_established"])
            self.assertTrue(import_receipt["original_source_inodes_preserved_as_provenance"])
            self.assertEqual(cut_b.checkpoint_id, cut_a.checkpoint_id)
            self.assertEqual(cut_b.transaction_id, binding["transaction_id"])
            # Provenance preserved: original manifest still carries Runner A's source inode.
            self.assertEqual(cut_b.layers[0].ino, original_layer0_ino)
            # Fresh local identity binds Runner B's newly extracted file inode.
            local_layer0 = next(f for f in import_receipt["local_files"] if f["copy_name"] == "layer-0.qcow2")
            self.assertNotEqual(local_layer0["ino"], original_layer0_ino)

            # Same-runner verification MUST fail because Runner A's source path is gone.
            with self.assertRaisesRegex(controller.CheckpointError, "checkpoint_file_missing"):
                controller.verify_pre_linux_checkpoint(cut_b, **binding)

            # Portable verification succeeds with fresh local identity binding.
            verified = controller.verify_pre_linux_checkpoint_portable(cut_b, **binding)
            self.assertTrue(verified["local_identity_verified"])
            self.assertEqual(verified["content_id"], export_receipt["content_id"])

            # Create derived child overlay on Runner B (backed by locally rebased chain) and boot in REAL QEMU/QMP.
            child = controller.create_portable_child_overlay(cut_b, runner_b / "child.qcow2")
            rebased_header = controller.read_qcow2_header(cut_dir_b / "local-layer-0.qcow2")
            self.assertEqual(rebased_header["backing_path"], str(cut_dir_b / "layer-1.qcow2"))
            child_vars = runner_b / "child-OVMF_VARS.fd"
            shutil.copyfile(cut_dir_b / controller.CHECKPOINT_OVMF_VARS_NAME, child_vars)
            self._launch_paused(runner_b, child.path, code_b, child_vars, "resumed-on-b")
            subprocess.run(
                ["qemu-io", "-f", "qcow2", "-c", "write -P 42 0 512", str(child.path)],
                check=True, stdout=subprocess.DEVNULL,
            )
            controller.verify_portable_child_overlay(child, cut_b, after_guest_writes=True)
            # Checkpoint layer copy on Runner B remained untouched.
            controller.verify_pre_linux_checkpoint_portable(cut_b, **binding)

            # Replacing an imported file on a new inode AFTER import MUST fail closed!
            layer0_path = cut_dir_b / "layer-0.qcow2"
            backup = runner_b / "layer-0.bak"
            layer0_path.rename(backup)
            shutil.copyfile(backup, layer0_path)
            with self.assertRaisesRegex(controller.CheckpointError, "checkpoint_local_identity_changed"):
                controller.verify_pre_linux_checkpoint_portable(cut_b, **binding)
            backup.replace(layer0_path)

            # Tampering with bundle bytes before import fails closed.
            tampered_bundle = transfer / "tampered.tar.zst"
            raw = bytearray(bundle.read_bytes())
            raw[-1] ^= 0xFF
            tampered_bundle.write_bytes(bytes(raw))
            os.chmod(tampered_bundle, 0o600)
            bad_tampered = runner_b / "bad-tampered"
            os.mkdir(bad_tampered, 0o700)
            with self.assertRaisesRegex(controller.CheckpointError, "portable_bundle_sha256_mismatch"):
                controller.import_portable_checkpoint(
                    tampered_bundle, bad_tampered,
                    expected_bundle_sha256=export_receipt["bundle_sha256"],
                    expected_content_id=export_receipt["content_id"],
                )
