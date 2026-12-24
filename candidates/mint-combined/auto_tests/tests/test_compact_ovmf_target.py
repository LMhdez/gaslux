"""Compact QEMU target ownership and capacity guard regression tests."""
from __future__ import annotations

import importlib.util
import json
import os
import tempfile
import unittest
from contextlib import ExitStack, contextmanager, redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1] / "tools/compact_ovmf_target.py"
SPEC = importlib.util.spec_from_file_location("compact_ovmf_target", SCRIPT)
assert SPEC and SPEC.loader
mod = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(mod)

POSIX_CONFINEMENT = (
    os.name == "posix"
    and hasattr(os, "getuid")
    and hasattr(os, "O_NOFOLLOW")
    and hasattr(os, "O_DIRECTORY")
    and os.open in os.supports_dir_fd
    and os.stat in os.supports_dir_fd
    and os.stat in os.supports_follow_symlinks
)


@contextmanager
def changed_directory(path):
    previous = Path.cwd()
    os.chdir(path)
    try:
        yield
    finally:
        os.chdir(previous)


class CompactOvmfTargetTests(unittest.TestCase):
    def test_compact_topology_is_below_85_gib(self):
        plan = mod.plan(available_bytes=85 * mod.GIB)
        self.assertEqual(plan["status"], "CAPACITY_ONLY_OK")
        self.assertEqual(plan["planned_peak_bytes"], 80 * mod.GIB)
        self.assertEqual(plan["virtual_disk_bytes"], 60 * mod.GIB)
        self.assertFalse(plan["lab_writer_admitted"])
        self.assertFalse(plan["mint_guest_installed"])
        self.assertFalse(plan["windows_recovery_verified"])

    def test_insufficient_capacity_denied(self):
        p = mod.plan(available_bytes=79 * mod.GIB)
        self.assertEqual(p["status"], "BLOCKED_STORAGE")
        self.assertEqual(p["deficit_bytes"], mod.GIB)
        self.assertFalse(p["lab_writer_admitted"])

    def test_oversized_budget_denied(self):
        with self.assertRaisesRegex(ValueError, "85-GiB"):
            mod.plan(available_bytes=100 * mod.GIB, disk_gib=70)

    def test_bad_numeric_inputs_denied(self):
        for x in (True, 1.5, -1, None, 2**64):
            with self.subTest(x=x), self.assertRaises(ValueError):
                mod.plan(available_bytes=x)
        for value in (True, 0, -1, 90):
            with self.subTest(value=value), self.assertRaises(ValueError):
                mod.plan(available_bytes=90 * mod.GIB, disk_gib=value)

    def test_symlink_workspace_denied(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            real = root / "real"
            real.mkdir()
            alias = root / "alias"
            alias.symlink_to(real, target_is_directory=True)
            with self.assertRaisesRegex(ValueError, "symlink"):
                mod.trusted_parent(alias)

    def test_untrusted_relative_or_file_workspace_denied(self):
        with self.assertRaisesRegex(ValueError, "absolute"):
            mod.trusted_parent(Path("relative"))
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "file"
            p.write_text("data")
            with self.assertRaisesRegex(ValueError, "not a directory"):
                mod.trusted_parent(p)

    def test_hard_deny_host_device_paths(self):
        with self.assertRaises(ValueError):
            mod.trusted_parent(Path("/"))

    def test_reject_backing_file_chain(self):
        with tempfile.TemporaryDirectory() as tmp:
            disk = Path(tmp) / "disk.qcow2"
            disk.write_bytes(b"dummy")
            qemu = {
                "format": "qcow2",
                "virtual-size": mod.VIRTUAL_GIB * mod.GIB,
                "actual-size": 65536,
                "backing-filename": "base.qcow2",
            }
            with patch.object(mod.subprocess, "run") as proc:
                proc.return_value.stdout = json.dumps(qemu)
                with self.assertRaisesRegex(ValueError, "Backing"):
                    mod.inspect_qcow2(disk)
                self.assertEqual(proc.call_args.args[0][1], "info")

    def test_wrong_size_and_preallocation_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            disk = Path(tmp) / "disk.qcow2"
            disk.write_bytes(b"dummy")
            for item in (
                {"format": "raw", "virtual-size": mod.VIRTUAL_GIB * mod.GIB},
                {"format": "qcow2", "virtual-size": 50 * mod.GIB},
                {"format": "qcow2", "virtual-size": mod.VIRTUAL_GIB * mod.GIB,
                 "actual-size": 129 * 1024**2},
            ):
                with self.subTest(item=item), patch.object(mod.subprocess, "run") as proc:
                    proc.return_value.stdout = json.dumps(item)
                    with self.assertRaises(ValueError):
                        mod.inspect_qcow2(disk)

    def test_failed_creation_cleans_private_workspace(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with patch.object(mod.shutil, "disk_usage") as free:
                free.return_value.free = 85 * mod.GIB
                with patch.object(mod.subprocess, "run", side_effect=RuntimeError("qemu failed")), \
                     self.assertRaisesRegex(RuntimeError, "qemu failed"):
                    mod.provision(root)
            self.assertFalse(any(root.iterdir()))

    def test_low_capacity_never_invokes_qemu_img(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with patch.object(mod.shutil, "disk_usage") as free:
                free.return_value.free = 4 * mod.GIB
                with patch.object(mod.subprocess, "run") as proc:
                    p = mod.provision(root)
                    self.assertEqual(p["status"], "BLOCKED_STORAGE")
                    proc.assert_not_called()
            self.assertFalse(any(root.iterdir()))

    def test_qcow2_no_backing_and_no_writer_on_success(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            metadata = {
                "format": "qcow2", "virtual-size": mod.VIRTUAL_GIB * mod.GIB,
                "actual-size": 196608, "backing-filename": None,
            }
            def fake_run(args, **kwargs):
                if args[1] == "create":
                    Path(args[-2]).write_bytes(b"test")
                return type("Process", (), {"stdout": json.dumps(metadata)})()
            with patch.object(mod.shutil, "disk_usage") as free:
                free.return_value.free = 85 * mod.GIB
                with patch.object(mod.subprocess, "run", side_effect=fake_run):
                    result = mod.provision(root)
            self.assertTrue(Path(result["disk_path"]).is_file())
            self.assertFalse(result["lab_writer_admitted"])
            self.assertFalse(result["writer_enabled"])
            self.assertFalse(result["qemu_img"]["backing_file_present"])


    def test_restore_identity_rejects_foreign_baseline(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            baseline = root / "baseline.qcow2"
            overlay = root / "overlay.qcow2"
            baseline.write_bytes(b"base")
            overlay.write_bytes(b"overlay")
            metadata = [
                {"format": "qcow2", "virtual-size": 16 * 1024**2,
                 "full-backing-filename": str(root / "wrong.qcow2")},
                {"format": "qcow2", "virtual-size": 16 * 1024**2,
                 "filename": str(root / "wrong.qcow2")},
            ]
            with patch.object(mod, "_run_qemu", return_value=json.dumps(metadata)), \
                 self.assertRaisesRegex(ValueError, "backing identity"):
                mod._assert_overlay_backing(overlay, baseline)

    def test_restore_owned_file_rejects_symlink_and_hardlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            base = root / "source.qcow2"
            base.write_bytes(b"owned")
            mod._owned_regular(base, root)
            alias = root / "alias.qcow2"
            alias.symlink_to(base)
            with self.assertRaisesRegex(ValueError, "unowned"):
                mod._owned_regular(alias, root)
            alias.unlink()
            import os
            os.link(base, alias)
            with self.assertRaisesRegex(ValueError, "unowned"):
                mod._owned_regular(base, root)

    def test_corrupt_qcow2_detected_as_raw_is_not_accepted_as_qcow2(self):
        with tempfile.TemporaryDirectory() as tmp:
            corrupt = Path(tmp) / "corrupt.qcow2"
            corrupt.write_bytes(b"not-a-qcow2")
            with patch.object(mod.subprocess, "run") as proc:
                proc.return_value.returncode = 0
                proc.return_value.stdout = b'{"format":"raw","virtual-size":12}'
                mod._require_corrupt_image_rejected(corrupt, qemu_img="qemu-img")

    def test_corrupt_qcow2_false_validity_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            corrupt = Path(tmp) / "corrupt.qcow2"
            corrupt.write_bytes(b"not-a-qcow2")
            with patch.object(mod.subprocess, "run") as proc:
                proc.return_value.returncode = 0
                proc.return_value.stdout = b'{"format":"qcow2","virtual-size":12}'
                with self.assertRaisesRegex(ValueError, "accepted as QCOW2"):
                    mod._require_corrupt_image_rejected(corrupt, qemu_img="qemu-img")

    def test_missing_ovmf_vars_stops_before_writes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with self.assertRaises(FileNotFoundError):
                mod.prove_restore_fixture(root, root / "missing.fd")
            self.assertEqual(list(root.iterdir()), [])

    def test_report_rejects_paths_outside_evidence(self):
        for path in (Path("outside.json"), Path("evidence/../outside.json"),
                     Path("evidence/nested/report.json"), Path("/outside.json")):
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, "directly"), \
                 mod._exclusive_report(path):
                self.fail("unsafe report accepted")

    @unittest.skipIf(POSIX_CONFINEMENT, "POSIX confinement is available")
    def test_report_fails_closed_without_posix_confinement(self):
        with self.assertRaisesRegex(RuntimeError, "no-follow"), \
             mod._exclusive_report(Path("evidence/report.json")):
            self.fail("unsupported platform accepted")

    @unittest.skipIf(POSIX_CONFINEMENT, "POSIX confinement is available")
    def test_existing_hardlinked_report_fails_closed_before_provision(self):
        with tempfile.TemporaryDirectory() as tmp, changed_directory(tmp):
            root = Path(tmp)
            (root / "evidence").mkdir()
            sentinel = root / "sentinel"
            sentinel.write_bytes(b"untouched")
            os.link(sentinel, root / "evidence" / "report.json")
            args = ["compact", "--workspace", str(root), "--create",
                    "--report", "evidence/report.json"]
            with patch("sys.argv", args), patch.object(mod, "provision") as provision, \
                 self.assertRaisesRegex(RuntimeError, "no-follow"):
                mod.main()
            provision.assert_not_called()
            self.assertEqual(sentinel.read_bytes(), b"untouched")

    @unittest.skipIf(POSIX_CONFINEMENT, "POSIX confinement is available")
    def test_firmware_fixture_fails_closed_before_workspace_or_qemu(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "source.fd"
            source.write_bytes(b"A" * (64 * 1024))
            with patch.object(mod, "_run_qemu") as run, \
                 self.assertRaisesRegex(RuntimeError, "no-follow"):
                mod.prove_restore_fixture(root, source)
            run.assert_not_called()
            self.assertEqual(list(root.iterdir()), [source])

    @unittest.skipUnless(POSIX_CONFINEMENT, "requires POSIX directory-relative no-follow APIs")
    def test_report_denies_existing_links_and_files_before_provision(self):
        with tempfile.TemporaryDirectory() as tmp, changed_directory(tmp):
            root = Path(tmp)
            evidence = root / "evidence"
            evidence.mkdir(mode=0o700)
            sentinel = root / "sentinel"
            sentinel.write_bytes(b"untouched")
            for kind in ("hardlink", "symlink", "regular"):
                report = evidence / f"{kind}.json"
                if kind == "hardlink":
                    os.link(sentinel, report)
                elif kind == "symlink":
                    report.symlink_to(sentinel)
                else:
                    report.write_bytes(b"existing")
                args = ["compact", "--workspace", str(root), "--create",
                        "--report", f"evidence/{kind}.json"]
                with self.subTest(kind=kind), patch("sys.argv", args), \
                     patch.object(mod, "provision") as provision:
                    with self.assertRaises(FileExistsError):
                        mod.main()
                    provision.assert_not_called()
                self.assertEqual(sentinel.read_bytes(), b"untouched")
                if kind == "regular":
                    self.assertEqual(report.read_bytes(), b"existing")

    @unittest.skipUnless(POSIX_CONFINEMENT, "requires POSIX directory-relative no-follow APIs")
    def test_report_rejects_symlinked_evidence_directory(self):
        with tempfile.TemporaryDirectory() as tmp, changed_directory(tmp):
            root = Path(tmp)
            outside = root / "outside"
            outside.mkdir()
            (root / "evidence").symlink_to(outside, target_is_directory=True)
            with self.assertRaises(OSError), mod._exclusive_report(Path("evidence/report.json")):
                self.fail("symlinked evidence accepted")
            self.assertEqual(list(outside.iterdir()), [])

    @unittest.skipUnless(POSIX_CONFINEMENT, "requires POSIX directory-relative no-follow APIs")
    def test_report_rejects_world_writable_evidence_directory(self):
        with tempfile.TemporaryDirectory() as tmp, changed_directory(tmp):
            evidence = Path(tmp) / "evidence"
            evidence.mkdir()
            evidence.chmod(0o777)
            with self.assertRaisesRegex(ValueError, "directory"), \
                 mod._exclusive_report(Path("evidence/report.json")):
                self.fail("world-writable evidence accepted")
            self.assertEqual(list(evidence.iterdir()), [])

    @unittest.skipUnless(POSIX_CONFINEMENT, "requires POSIX directory-relative no-follow APIs")
    def test_report_swap_after_reservation_is_rejected_before_write(self):
        with tempfile.TemporaryDirectory() as tmp, changed_directory(tmp):
            root = Path(tmp)
            evidence = root / "evidence"
            evidence.mkdir(mode=0o700)
            sentinel = root / "sentinel"
            sentinel.write_bytes(b"untouched")
            report = evidence / "report.json"
            original_plan = mod.plan
            def swapped_plan(**kwargs):
                report.rename(evidence / "held.json")
                report.symlink_to(sentinel)
                return original_plan(**kwargs)
            args = ["compact", "--workspace", str(root), "--report", "evidence/report.json"]
            with patch("sys.argv", args), patch.object(mod, "plan", side_effect=swapped_plan), \
                 self.assertRaises(ValueError):
                mod.main()
            self.assertEqual(sentinel.read_bytes(), b"untouched")
            self.assertEqual((evidence / "held.json").read_bytes(), b"")

    @unittest.skipUnless(POSIX_CONFINEMENT, "requires POSIX directory-relative no-follow APIs")
    def test_report_writes_once_to_owned_evidence(self):
        with tempfile.TemporaryDirectory() as tmp, changed_directory(tmp):
            root = Path(tmp)
            (root / "evidence").mkdir(mode=0o700)
            args = ["compact", "--workspace", str(root), "--report", "evidence/report.json"]
            with patch("sys.argv", args), redirect_stdout(StringIO()):
                self.assertEqual(mod.main(), 0)
                with self.assertRaises(FileExistsError):
                    mod.main()
            report = root / "evidence" / "report.json"
            self.assertEqual(report.stat().st_mode & 0o777, 0o600)
            self.assertFalse(json.loads(report.read_text())["lab_writer_admitted"])

    @unittest.skipUnless(POSIX_CONFINEMENT, "requires POSIX directory-relative no-follow APIs")
    def test_firmware_copy_refuses_occupied_destinations_without_external_write(self):
        with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
            root = Path(tmp)
            work = root / "work"
            work.mkdir(mode=0o700)
            sentinel = root / "sentinel"
            sentinel.write_bytes(b"untouched")
            source = root / "source.fd"
            source.write_bytes(b"A" * (64 * 1024))
            source_fd = os.open(source, os.O_RDONLY)
            stack.callback(os.close, source_fd)
            work_fd = os.open(work, mod._directory_flags())
            stack.callback(os.close, work_fd)
            for name, kind in (("ovmf-vars-baseline.fd", "symlink"),
                               ("ovmf-vars-working.fd", "hardlink"),
                               ("occupied.fd", "regular")):
                dest = work / name
                if kind == "symlink":
                    dest.symlink_to(sentinel)
                elif kind == "hardlink":
                    os.link(sentinel, dest)
                else:
                    dest.write_bytes(b"existing")
                with self.subTest(name=name), self.assertRaises(FileExistsError):
                    mod._copy_firmware_to_new_file(source_fd, work_fd, name)
                self.assertEqual(sentinel.read_bytes(), b"untouched")
                if kind == "regular":
                    self.assertEqual(dest.read_bytes(), b"existing")

    @unittest.skipUnless(POSIX_CONFINEMENT, "requires POSIX directory-relative no-follow APIs")
    def test_firmware_swap_after_open_is_rejected_before_copy(self):
        with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
            root = Path(tmp)
            work = root / "work"
            work.mkdir(mode=0o700)
            source = root / "source.fd"
            source.write_bytes(b"A" * (64 * 1024))
            sentinel = root / "sentinel"
            sentinel.write_bytes(b"untouched")
            source_fd = os.open(source, os.O_RDONLY)
            stack.callback(os.close, source_fd)
            work_fd = os.open(work, mod._directory_flags())
            stack.callback(os.close, work_fd)
            original_create = mod._create_owned_file
            for name in ("ovmf-vars-baseline.fd", "ovmf-vars-working.fd"):
                def swapped(dir_fd, filename):
                    fd = original_create(dir_fd, filename)
                    (work / filename).rename(work / (filename + ".held"))
                    (work / filename).symlink_to(sentinel)
                    return fd
                with self.subTest(name=name), patch.object(mod, "_create_owned_file",
                                                          side_effect=swapped), \
                     self.assertRaises(ValueError):
                    mod._copy_firmware_to_new_file(source_fd, work_fd, name)
                self.assertEqual(sentinel.read_bytes(), b"untouched")
                self.assertEqual((work / (name + ".held")).read_bytes(), b"")

    @unittest.skipUnless(POSIX_CONFINEMENT, "requires POSIX directory-relative no-follow APIs")
    def test_firmware_reset_rejects_replaced_working_path(self):
        with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
            root = Path(tmp)
            work = root / "work"
            work.mkdir(mode=0o700)
            source = root / "source.fd"
            source.write_bytes(b"A" * (64 * 1024))
            sentinel = root / "sentinel"
            sentinel.write_bytes(b"untouched")
            source_fd = os.open(source, os.O_RDONLY)
            stack.callback(os.close, source_fd)
            work_fd = os.open(work, mod._directory_flags())
            stack.callback(os.close, work_fd)
            name = "ovmf-vars-working.fd"
            working_fd = mod._copy_firmware_to_new_file(source_fd, work_fd, name)
            stack.callback(os.close, working_fd)
            os.lseek(working_fd, 0, os.SEEK_SET)
            mod._write_all(working_fd, b"B")
            (work / name).rename(work / "held.fd")
            (work / name).symlink_to(sentinel)
            with self.assertRaises(ValueError):
                mod._restore_firmware(source_fd, work_fd, name, working_fd)
            self.assertEqual(sentinel.read_bytes(), b"untouched")
            self.assertEqual((work / "held.fd").read_bytes()[:1], b"B")

    @unittest.skipUnless(POSIX_CONFINEMENT, "requires POSIX directory-relative no-follow APIs")
    def test_firmware_copy_and_reset_use_private_descriptors(self):
        with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
            root = Path(tmp)
            work = root / "work"
            work.mkdir(mode=0o700)
            source = root / "source.fd"
            source.write_bytes(b"A" * (64 * 1024))
            source_fd = os.open(source, os.O_RDONLY)
            stack.callback(os.close, source_fd)
            work_fd = os.open(work, mod._directory_flags())
            stack.callback(os.close, work_fd)
            base_fd = mod._copy_firmware_to_new_file(source_fd, work_fd, "ovmf-vars-baseline.fd")
            stack.callback(os.close, base_fd)
            working_fd = mod._copy_firmware_to_new_file(base_fd, work_fd, "ovmf-vars-working.fd")
            stack.callback(os.close, working_fd)
            os.lseek(working_fd, 0, os.SEEK_SET)
            mod._write_all(working_fd, b"B")
            self.assertNotEqual(mod._hash_fd(working_fd), mod._hash_fd(base_fd))
            mod._restore_firmware(base_fd, work_fd, "ovmf-vars-working.fd", working_fd)
            self.assertEqual(mod._hash_fd(working_fd), mod._hash_fd(source_fd))

    def test_firmware_content_copy_and_reset_preserve_source(self):
        with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
            root = Path(tmp)
            source = root / "source.fd"
            target = root / "target.fd"
            source.write_bytes(b"A" * (64 * 1024))
            source_fd = os.open(source, os.O_RDONLY)
            stack.callback(os.close, source_fd)
            target_fd = os.open(target, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
            stack.callback(os.close, target_fd)
            mod._copy_firmware_contents(source_fd, target_fd)
            os.lseek(target_fd, 0, os.SEEK_SET)
            mod._write_all(target_fd, b"B")
            self.assertNotEqual(mod._hash_fd(target_fd), mod._hash_fd(source_fd))
            mod._copy_firmware_contents(source_fd, target_fd)
            self.assertEqual(mod._hash_fd(target_fd), mod._hash_fd(source_fd))
            self.assertEqual(source.read_bytes(), b"A" * (64 * 1024))

    def test_firmware_content_rejects_unexpected_destination_size_before_write(self):
        with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
            root = Path(tmp)
            source = root / "source.fd"
            target = root / "target.fd"
            source.write_bytes(b"A" * (64 * 1024))
            target.write_bytes(b"untouched")
            source_fd = os.open(source, os.O_RDONLY)
            stack.callback(os.close, source_fd)
            target_fd = os.open(target, os.O_RDWR)
            stack.callback(os.close, target_fd)
            with self.assertRaisesRegex(ValueError, "destination size"):
                mod._copy_firmware_contents(source_fd, target_fd)
            self.assertEqual(target.read_bytes(), b"untouched")


if __name__ == "__main__":
    unittest.main()
