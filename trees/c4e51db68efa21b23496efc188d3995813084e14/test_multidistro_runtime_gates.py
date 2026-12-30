#!/usr/bin/env python3
"""Execution-level regression tests for RUNTIME-757-01, RUNTIME-757-02, and RELEASE-757-01."""

from __future__ import annotations

import os
import pathlib
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

import yaml

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
LIVE_DIR = REPO_ROOT / "assets" / "live"
if str(LIVE_DIR) not in sys.path:
    sys.path.insert(0, str(LIVE_DIR))

try:
    from gaslux_backend_provisioning import resolve_backend_profile  # noqa: E402
except ModuleNotFoundError:
    resolve_backend_profile = None  # Linux-only fcntl dependency


class MultidistroRuntimeGateTests(unittest.TestCase):
    def test_runtime_757_01_admission_precedes_all_destructive_steps(self) -> None:
        script = (LIVE_DIR / "libertix-install-main.sh").read_text(encoding="utf-8")
        admit_idx = script.index("Admitted backend profile before destructive steps:")
        prewrite_dispatch = script[admit_idx:].split("\nesac", 1)[0]
        for destructive_marker in (
            "cleanup_windows_live_boot_artifacts",
            "prepare_offline_ntfs_resize_or_die",
            'resizepart "$NEW_PART_NUM"',
            'wipefs -a "$NEW_PART"',
            'mkfs.ext4 -F "$NEW_PART"',
        ):
            self.assertLess(
                admit_idx + len(prewrite_dispatch),
                script.index(destructive_marker),
                f"Backend admission must execute before {destructive_marker}",
            )

<<<<<<< HEAD
        # Incomplete backends remain fail-closed in the pre-destructive case block.
        for backend in ("archiso-cachyos", "fedora-atomic"):
            self.assertIn(f"    {backend})\n        die ", script)
        for backend, gate in (
            ("system76", "Pop!_OS native distinst backend requires lab authorization"),
            ("q4os-native", "Q4OS native Calamares-guarded backend requires lab authorization"),
        ):
            self.assertIn(f"    {backend})\n", script)
            self.assertIn(gate, script)
=======
        # Incomplete native backends refuse before writes without reaching die/rollback.
        for backend in ("system76", "q4os-native", "archiso-cachyos", "fedora-atomic"):
            arm = prewrite_dispatch.split(f"\n    {backend})\n", 1)[1].split(";;", 1)[0]
            self.assertIn("trap - ERR EXIT INT TERM", arm)
            self.assertTrue(arm.strip().endswith("exit 1"))
            self.assertNotIn("die ", arm)
        popos_arm = prewrite_dispatch.split("\n    system76)\n", 1)[1].split(";;", 1)[0]
        self.assertIn("trap - ERR EXIT INT TERM", popos_arm)
        self.assertTrue(popos_arm.strip().endswith("exit 1"))
        self.assertNotIn("GASLUX_DISPOSABLE_VM", popos_arm)
        self.assertNotIn("install_popos_target_and_bootloader_or_die", script)
>>>>>>> origin/main
        if resolve_backend_profile is not None:
            for distro, layout, expected in (
                ("mint", "uefi/gpt", "debian-squashfs"),
                ("zorin", "uefi/gpt", "debian-squashfs"),
                ("nobara", "uefi/gpt", "nobara-calamares"),
            ):
                self.assertEqual(resolve_backend_profile(distro, layout)["backend"], expected)
<<<<<<< HEAD
            for distro in ("cachyos", "bazzite"):
                backend = resolve_backend_profile(distro, "uefi/gpt")["backend"]
                self.assertIn(f"    {backend})\n        die ", script)
            for distro, marker in (
                ("popos", "Pop!_OS native distinst backend requires lab authorization"),
                ("q4os", "Q4OS native Calamares-guarded backend requires lab authorization"),
            ):
                backend = resolve_backend_profile(distro, "uefi/gpt")["backend"]
                self.assertIn(f"    {backend})\n", script)
                self.assertIn(marker, script)
=======
            self.assertEqual(resolve_backend_profile("popos", "uefi/gpt")["backend"], "system76")
            for distro, backend in (
                ("q4os", "q4os-native"),
                ("cachyos", "archiso-cachyos"),
                ("bazzite", "fedora-atomic"),
            ):
                self.assertEqual(resolve_backend_profile(distro, "uefi/gpt")["backend"], backend)

    def test_runner_refuses_loaded_popos_context_before_persistent_diagnostics(self) -> None:
        runner = (LIVE_DIR / "libertix-runner-main.sh").read_text(encoding="utf-8")
        startup = runner.index('\n_context_error_file=')
        startup_end = runner.index('\nload_libertix_translations', startup)
        self.assertLess(startup_end, runner.index("\ntrap 'request_graceful_stop TERM' TERM"))
        self.assertLess(startup_end, runner.index("\nsave_early_diagnostics\n"))
        self.assertNotIn("/usr/local/sbin/libertix-copy-logs", runner[:startup_end])

        bash_bin = shutil.which("bash")
        if bash_bin is None:
            self.skipTest("Bash is required to exercise the supervisor startup gate")
        for loaded_id, expected_rc in (("popos", 1), ("mint", 0), ("zorin", 0), ("nobara", 0)):
            with self.subTest(loaded_id=loaded_id):
                script = (
                    "set -u\nLOG_DIR=/run/libertix\nLIBERTIX_FIRMWARE_MODE=uefi\n"
                    "DISTRIBUTION_ID=ignored-input\nGASLUX_DISPOSABLE_VM=I_ACCEPT_DISPOSABLE_VM_ONLY\n"
                    f"load_libertix_live_context_with_retry() {{ DISTRIBUTION_ID={loaded_id}; }}\n"
                    + runner[startup:startup_end]
                    + "\nprintf 'reached diagnostics boundary\\n'\n"
                )
                result = subprocess.run(
                    [bash_bin, "--noprofile", "--norc", "-s"],
                    input=script, capture_output=True, text=True, check=False,
                )
                self.assertEqual(result.returncode, expected_rc, result.stderr)
                if loaded_id == "popos":
                    self.assertEqual(result.stdout, "")
                    self.assertIn("requires a verified native distinst handoff", result.stderr)
                else:
                    self.assertEqual(result.stdout, "reached diagnostics boundary\n")
>>>>>>> origin/main

    def test_runtime_757_02_nobara_isolated_from_debian_flow(self) -> None:
        script = (LIVE_DIR / "libertix-install-main.sh").read_text(encoding="utf-8")
        self.assertIn("install_nobara_target_and_bootloader_or_die", script)
        guard_start = script.index('if [ "$INSTALL_BACKEND" != "nobara-calamares" ]; then')
        self.assertLess(guard_start, script.index("configure_target_system"))
        self.assertLess(guard_start, script.index("install_signed_uefi_bootloader_or_die"))

        # Generic squashfs extraction accepts only debian-squashfs.
        self.assertIn("    debian-squashfs)\n", script)
        self.assertNotIn("debian-squashfs|q4os-native|system76)", script)

    def _run_bash(self, script: str) -> subprocess.CompletedProcess[str]:
        bash_bin = shutil.which("bash")
        if bash_bin is None:
            self.skipTest("Bash is required to exercise the packaged runtime gates")
        return subprocess.run(
            [bash_bin, "--noprofile", "--norc", "-s"],
            input=script, capture_output=True, text=True, check=False,
        )

    def test_installer_refuses_q4os_before_writes_without_rollback(self) -> None:
        script = (LIVE_DIR / "libertix-install-main.sh").read_text(encoding="utf-8")
        admission_start = script.index('case "$INSTALL_BACKEND" in')
        admission = script[admission_start:].split("\nesac", 1)[0] + "\nesac\n"
        self.assertLess(admission_start, script.index("cleanup_windows_live_boot_artifacts\n"))
        self.assertNotIn("GASLUX_DISPOSABLE_VM", script)
        self.assertNotIn("gaslux-q4os-install.sh", script)
        self.assertNotIn("install_q4os_target_and_bootloader_or_die", script)
        # Reuse the real failure handlers so a refusal that reaches them is observable.
        handlers = "".join(
            "\n" + name + "() {" + script.split("\n" + name + "() {", 1)[1].split("\n}\n", 1)[0] + "\n}\n"
            for name in ("die", "on_err", "on_termination_signal", "on_exit")
        )
        for loaded_backend, expected_rc in (("q4os-native", 1), ("debian-squashfs", 0)):
            with self.subTest(backend=loaded_backend), tempfile.TemporaryDirectory() as tmp:
                sentinel = pathlib.Path(tmp).as_posix()
                result = self._run_bash(
                    "set -Eeuo pipefail\n"
                    f"FAIL_FILE='{sentinel}/failure'\nCURRENT_STAGE=010-read-config\n"
                    f"fail_and_exit() {{ : > '{sentinel}/rollback'; exit 99; }}\n"
                    + handlers
                    + "trap on_err ERR\ntrap 'on_termination_signal TERM 143' TERM\n"
                    "trap 'on_termination_signal INT 130' INT\ntrap on_exit EXIT\n"
                    f"INSTALL_BACKEND={loaded_backend}\nDISTRIBUTION_ID=q4os\n"
                    "INSTALL_FIRMWARE_LAYOUT=uefi/gpt\nLIBERTIX_FIRMWARE_MODE=uefi\n"
                    "GASLUX_DISPOSABLE_VM=I_ACCEPT_DISPOSABLE_VM_ONLY\n"
                    + admission
                    + f": > '{sentinel}/destructive-write'\n"
                )
                self.assertEqual(result.returncode, expected_rc, result.stderr)
                self.assertFalse((pathlib.Path(tmp) / "rollback").exists())
                self.assertFalse((pathlib.Path(tmp) / "failure").exists())
                wrote = (pathlib.Path(tmp) / "destructive-write").exists()
                self.assertEqual(wrote, loaded_backend == "debian-squashfs")
                if loaded_backend == "q4os-native":
                    self.assertIn("requires a verified native Q4OS live handoff", result.stderr)

    def test_supervisor_refuses_loaded_q4os_context_before_persistent_diagnostics(self) -> None:
        runner = (LIVE_DIR / "libertix-runner-main.sh").read_text(encoding="utf-8")
        startup = runner.index('\n_context_error_file=')
        startup_end = runner.index('\nload_libertix_translations', startup)
        self.assertLess(startup_end, runner.index("\ntrap 'request_graceful_stop TERM' TERM"))
        self.assertLess(startup_end, runner.index("\nsave_early_diagnostics\n"))
        self.assertLess(startup_end, runner.index("exec /libertix-install.sh"))
        self.assertNotIn("/usr/local/sbin/libertix-copy-logs", runner[:startup_end])
        for loaded_id, expected_rc in (("q4os", 1), ("mint", 0), ("zorin", 0), ("nobara", 0)):
            with self.subTest(loaded_id=loaded_id), tempfile.TemporaryDirectory() as tmp:
                sentinel = pathlib.Path(tmp).as_posix()
                result = self._run_bash(
                    f"set -u\nLOG_DIR='{sentinel}/run'\nLIBERTIX_FIRMWARE_MODE=uefi\n"
                    "DISTRIBUTION_ID=ignored-input\nGASLUX_DISPOSABLE_VM=I_ACCEPT_DISPOSABLE_VM_ONLY\n"
                    f"load_libertix_live_context_with_retry() {{ DISTRIBUTION_ID={loaded_id}; }}\n"
                    f"save_early_diagnostics() {{ : > '{sentinel}/staging-write'; }}\n"
                    + runner[startup:startup_end]
                    + f"\ntrap ': > {sentinel}/handler' TERM\nsave_early_diagnostics\n"
                )
                self.assertEqual(result.returncode, expected_rc, result.stderr)
                reached = (pathlib.Path(tmp) / "staging-write").exists()
                self.assertEqual(reached, loaded_id != "q4os")
                if loaded_id == "q4os":
                    self.assertIn("requires a verified native Q4OS live handoff", result.stderr)

    def test_installer_refuses_cachyos_before_writes_without_rollback(self) -> None:
        script = (LIVE_DIR / "libertix-install-main.sh").read_text(encoding="utf-8")
        admission_start = script.index('case "$INSTALL_BACKEND" in')
        admission = script[admission_start:].split("\nesac", 1)[0] + "\nesac\n"
        self.assertLess(admission_start, script.index("cleanup_windows_live_boot_artifacts\n"))
        self.assertNotIn("GASLUX_DISPOSABLE_VM", script)
        self.assertNotIn("gaslux-cachyos-install.sh", script)
        self.assertNotIn("install_cachyos_target_and_bootloader_or_die", script)
        # Reuse the real failure handlers so a refusal that reaches them is observable.
        handlers = "".join(
            "\n" + name + "() {" + script.split("\n" + name + "() {", 1)[1].split("\n}\n", 1)[0] + "\n}\n"
            for name in ("die", "on_err", "on_termination_signal", "on_exit")
        )
        for loaded_backend, expected_rc in (("archiso-cachyos", 1), ("debian-squashfs", 0)):
            with self.subTest(backend=loaded_backend), tempfile.TemporaryDirectory() as tmp:
                sentinel = pathlib.Path(tmp).as_posix()
                result = self._run_bash(
                    "set -Eeuo pipefail\n"
                    f"FAIL_FILE='{sentinel}/failure'\nCURRENT_STAGE=010-read-config\n"
                    f"fail_and_exit() {{ : > '{sentinel}/rollback'; exit 99; }}\n"
                    + handlers
                    + "trap on_err ERR\ntrap 'on_termination_signal TERM 143' TERM\n"
                    "trap 'on_termination_signal INT 130' INT\ntrap on_exit EXIT\n"
                    f"INSTALL_BACKEND={loaded_backend}\nDISTRIBUTION_ID=cachyos\n"
                    "INSTALL_FIRMWARE_LAYOUT=uefi/gpt\nLIBERTIX_FIRMWARE_MODE=uefi\n"
                    "GASLUX_DISPOSABLE_VM=I_ACCEPT_DISPOSABLE_VM_ONLY\n"
                    + admission
                    + f": > '{sentinel}/destructive-write'\n"
                )
                self.assertEqual(result.returncode, expected_rc, result.stderr)
                self.assertFalse((pathlib.Path(tmp) / "rollback").exists())
                self.assertFalse((pathlib.Path(tmp) / "failure").exists())
                wrote = (pathlib.Path(tmp) / "destructive-write").exists()
                self.assertEqual(wrote, loaded_backend == "debian-squashfs")
                if loaded_backend == "archiso-cachyos":
                    self.assertIn("requires a verified native Archiso handoff", result.stderr)

    def test_supervisor_refuses_loaded_cachyos_context_before_persistent_diagnostics(self) -> None:
        runner = (LIVE_DIR / "libertix-runner-main.sh").read_text(encoding="utf-8")
        startup = runner.index('\n_context_error_file=')
        startup_end = runner.index('\nload_libertix_translations', startup)
        self.assertLess(startup_end, runner.index("\ntrap 'request_graceful_stop TERM' TERM"))
        self.assertLess(startup_end, runner.index("\nsave_early_diagnostics\n"))
        self.assertLess(startup_end, runner.index("exec /libertix-install.sh"))
        self.assertNotIn("/usr/local/sbin/libertix-copy-logs", runner[:startup_end])
        for loaded_id, expected_rc in (("cachyos", 1), ("mint", 0), ("zorin", 0), ("nobara", 0)):
            with self.subTest(loaded_id=loaded_id), tempfile.TemporaryDirectory() as tmp:
                sentinel = pathlib.Path(tmp).as_posix()
                result = self._run_bash(
                    f"set -u\nLOG_DIR='{sentinel}/run'\nLIBERTIX_FIRMWARE_MODE=uefi\n"
                    "DISTRIBUTION_ID=ignored-input\nGASLUX_DISPOSABLE_VM=I_ACCEPT_DISPOSABLE_VM_ONLY\n"
                    f"load_libertix_live_context_with_retry() {{ DISTRIBUTION_ID={loaded_id}; }}\n"
                    f"save_early_diagnostics() {{ : > '{sentinel}/staging-write'; }}\n"
                    + runner[startup:startup_end]
                    + f"\ntrap ': > {sentinel}/handler' TERM\nsave_early_diagnostics\n"
                )
                self.assertEqual(result.returncode, expected_rc, result.stderr)
                reached = (pathlib.Path(tmp) / "staging-write").exists()
                self.assertEqual(reached, loaded_id != "cachyos")
                if loaded_id == "cachyos":
                    self.assertIn("requires a verified native Archiso handoff", result.stderr)

    def test_installer_refuses_bazzite_before_resolver_writes_and_rollback(self) -> None:
        script = (LIVE_DIR / "libertix-install-main.sh").read_text(encoding="utf-8")
        start = script.index('\nload_libertix_live_context "$LIBERTIX_FIRMWARE_MODE"')
        admission_start = script.index('case "$INSTALL_BACKEND" in', start)
        segment = script[start:admission_start] + script[admission_start:].split("\nesac", 1)[0] + "\nesac\n"
        self.assertLess(start, script.index("from gaslux_backend_provisioning import resolve_backend_profile"))
        self.assertLess(admission_start, script.index("cleanup_windows_live_boot_artifacts\n"))
        self.assertNotIn("GASLUX_DISPOSABLE_VM", script)
        self.assertNotIn("gaslux-bazzite-install.sh", script)
        self.assertNotIn("deploy_bazzite_bootc_to_filesystem_or_die", script)
        # Reuse the real failure handlers so a refusal that reaches them is observable.
        handlers = "".join(
            "\n" + name + "() {" + script.split("\n" + name + "() {", 1)[1].split("\n}\n", 1)[0] + "\n}\n"
            for name in ("die", "on_err", "on_termination_signal", "on_exit")
        )
        # The resolver stub mirrors the real profile: Bazzite rejects bios/mbr and maps uefi/gpt to fedora-atomic.
        backends = {"bazzite": "fedora-atomic", "other-atomic": "fedora-atomic", "mint": "debian-squashfs"}
        for loaded_id, mode in (
            ("bazzite", "uefi"), ("bazzite", "bios"), ("other-atomic", "uefi"), ("mint", "uefi"), ("mint", "bios"),
        ):
            with self.subTest(distro=loaded_id, firmware=mode), tempfile.TemporaryDirectory() as tmp:
                sentinel = pathlib.Path(tmp).as_posix()
                result = self._run_bash(
                    "set -Eeuo pipefail\n"
                    f"FAIL_FILE='{sentinel}/failure'\nCURRENT_STAGE=010-read-config\n"
                    f"fail_and_exit() {{ : > '{sentinel}/rollback'; exit 99; }}\n"
                    + handlers
                    + "trap on_err ERR\ntrap 'on_termination_signal TERM 143' TERM\n"
                    "trap 'on_termination_signal INT 130' INT\ntrap on_exit EXIT\n"
                    f"LIBERTIX_FIRMWARE_MODE={mode}\nDISTRIBUTION_ID=ignored-input\n"
                    "GASLUX_DISPOSABLE_VM=I_ACCEPT_DISPOSABLE_VM_ONLY\n"
                    f"load_libertix_live_context() {{ DISTRIBUTION_ID={loaded_id}; }}\n"
                    f"python3() {{ cat >/dev/null; : > '{sentinel}/resolver'\n"
                    '  if [ "$2" = bazzite ] && [ "$3" = bios/mbr ]; then return 1; fi\n'
                    f"  echo {backends[loaded_id]}; }}\n"
                    + segment
                    + f": > '{sentinel}/destructive-write'\n"
                )
                refused = loaded_id != "mint"
                self.assertEqual(result.returncode, 1 if refused else 0, result.stderr)
                self.assertFalse((pathlib.Path(tmp) / "rollback").exists())
                self.assertFalse((pathlib.Path(tmp) / "failure").exists())
                self.assertEqual((pathlib.Path(tmp) / "destructive-write").exists(), not refused)
                self.assertEqual((pathlib.Path(tmp) / "resolver").exists(), loaded_id != "bazzite")
                if refused:
                    self.assertIn("requires a verified native bootc/Btrfs live handoff", result.stderr)

    def test_supervisor_refuses_loaded_bazzite_context_before_persistent_diagnostics(self) -> None:
        runner = (LIVE_DIR / "libertix-runner-main.sh").read_text(encoding="utf-8")
        startup = runner.index('\n_context_error_file=')
        startup_end = runner.index('\nload_libertix_translations', startup)
        self.assertLess(startup_end, runner.index("\ntrap 'request_graceful_stop TERM' TERM"))
        self.assertLess(startup_end, runner.index("\nsave_early_diagnostics\n"))
        self.assertLess(startup_end, runner.index("exec /libertix-install.sh"))
        self.assertNotIn("/usr/local/sbin/libertix-copy-logs", runner[:startup_end])
        for loaded_id, expected_rc in (("bazzite", 1), ("mint", 0), ("zorin", 0), ("nobara", 0)):
            with self.subTest(loaded_id=loaded_id), tempfile.TemporaryDirectory() as tmp:
                sentinel = pathlib.Path(tmp).as_posix()
                result = self._run_bash(
                    f"set -u\nLOG_DIR='{sentinel}/run'\nLIBERTIX_FIRMWARE_MODE=uefi\n"
                    "DISTRIBUTION_ID=ignored-input\nGASLUX_DISPOSABLE_VM=I_ACCEPT_DISPOSABLE_VM_ONLY\n"
                    f"load_libertix_live_context_with_retry() {{ DISTRIBUTION_ID={loaded_id}; }}\n"
                    f"save_early_diagnostics() {{ : > '{sentinel}/staging-write'; }}\n"
                    + runner[startup:startup_end]
                    + f"\ntrap ': > {sentinel}/handler' TERM\nsave_early_diagnostics\n"
                )
                self.assertEqual(result.returncode, expected_rc, result.stderr)
                reached = (pathlib.Path(tmp) / "staging-write").exists()
                self.assertEqual(reached, loaded_id != "bazzite")
                if loaded_id == "bazzite":
                    self.assertIn("requires a verified native bootc/Btrfs live handoff", result.stderr)

    def test_release_757_01_consumer_gate_precedes_publication(self) -> None:
        wf = yaml.safe_load(
            (REPO_ROOT / ".github" / "workflows" / "gaslux-release-metadata.yml").read_text(
                encoding="utf-8"
            )
        )
        jobs = wf["jobs"]
        self.assertIn("stage_and_sign", jobs)
        self.assertIn("verify_release_catalogue", jobs)
        self.assertIn("publish_release", jobs)
        self.assertNotIn("sign_and_publish", jobs)

        stage_text = "\n".join(str(s.get("run", "")) for s in jobs["stage_and_sign"]["steps"])
        self.assertNotIn("publish-release-assets.py", stage_text)

        verify_job = jobs["verify_release_catalogue"]
        self.assertIn("stage_and_sign", verify_job["needs"])
        self.assertTrue(
            any(
                s.get("env", {}).get("USE_EMBEDDED_KEY") == "1"
                for s in verify_job["steps"]
            ),
            "verify_release_catalogue must verify using the embedded application trust key",
        )

        publish_job = jobs["publish_release"]
        self.assertIn("verify_release_catalogue", publish_job["needs"])
        self.assertIn("stage_and_sign", publish_job["needs"])

        publish_run = "\n".join(str(s.get("run", "")) for s in publish_job["steps"])
        mkdir_idx = publish_run.index('mkdir -p "$RUNNER_TEMP/release-metadata"')
        tee_idx = publish_run.index('tee "$RUNNER_TEMP/release-metadata/release-identity.json"')
        self.assertLess(mkdir_idx, tee_idx)

    def test_nobara_executor_boundary_and_auth_contract(self) -> None:
        main_sh = (LIVE_DIR / "libertix-install-main.sh").read_text(encoding="utf-8")
        nobara_sh = (LIVE_DIR / "gaslux-nobara-install.sh").read_text(encoding="utf-8")
        efi_sh = (LIVE_DIR / "gaslux-nobara-efi-adapter.sh").read_text(encoding="utf-8")

        # Main installer owns extraction and guards /mnt/windows unmount.
        self.assertIn("GASLUX_CALLER_OWNS_EXTRACTION=1 install_nobara_target_and_bootloader_or_die", main_sh)
        self.assertIn("if mountpoint -q /mnt/windows; then\n    umount /mnt/windows\nfi", main_sh)

        # Nobara executor defines its rootfs validator and avoids undefined helpers.
        self.assertIn("assert_nobara_rootfs_compatible_or_die() {", nobara_sh)
        self.assertNotIn("verify_nobara_iso_sha256", nobara_sh)
        self.assertIn("mounted_windows_here=false", nobara_sh)
        self.assertIn('if [ "$mounted_windows_here" = true ] && mountpoint -q /mnt/windows; then', nobara_sh)
        self.assertLess(
            nobara_sh.index('complete_installation_state_step "live.distribution-extracted"'),
            nobara_sh.index('start_installation_state_step "target.system-configured"'),
        )

        # Production authorization mode is derived from verified transaction state (never a bare env flag).
        self.assertIn("--apply-authorized-tx", efi_sh)
        self.assertIn("INSTALLATION_STATE_PATH", efi_sh)
        self.assertNotIn("GASLUX_NOBARA_TX_AUTHORIZED", efi_sh)
        self.assertNotIn("GASLUX_NOBARA_TX_AUTHORIZED", nobara_sh)
        self.assertIn('state.get("planId") != plan.get("planId")', efi_sh)
        self.assertIn('state.get("activeStep") != "target.bootloader-installed"', efi_sh)
        self.assertIn('distribution.id must be nobara', efi_sh)
        self.assertIn('efi_apply_flag="--apply-authorized-tx"', nobara_sh)
        self.assertIn('efi_apply_flag="--apply-lab-vm"', nobara_sh)

        # Windows pre-mutation validators reject incomplete backends before disk shrink/reboot.
        cs_validator = (REPO_ROOT / "Installation" / "InstallationPlanValidator.cs").read_text(encoding="utf-8")
        ps_validator = (REPO_ROOT / "Scripts" / "modules" / "Libertix.InstallationPlan.psm1").read_text(encoding="utf-8")
        self.assertIn("AdmittedDistributionIds", cs_validator)
        self.assertIn("is not admitted for installation yet", cs_validator)
        self.assertIn('distribution.id -notin @("mint", "zorin", "nobara")', ps_validator)

        bash_bin = shutil.which("bash")
        if bash_bin is not None:
            for script_name in (
                "libertix-install-main.sh",
                "gaslux-nobara-install.sh",
                "gaslux-nobara-efi-adapter.sh",
            ):
                proc = subprocess.run(
                    [bash_bin, "-n", str(LIVE_DIR / script_name)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, f"bash -n failed for {script_name}: {proc.stderr}")

    def test_nobara_efi_adapter_fails_closed_without_auth_flag(self) -> None:
        bash_bin = shutil.which("bash")
        if bash_bin is None or os.name == "nt":
            self.skipTest("POSIX bash execution test runs on Linux CI")

        adapter = LIVE_DIR / "gaslux-nobara-efi-adapter.sh"
        common_args = [
            bash_bin,
            str(adapter),
            "--root-uuid",
            "11111111-1111-1111-1111-111111111111",
            "--recovery-run-id",
            "2" * 32,
            "--esp-num",
            "1",
            "--esp-guid",
            "33333333-3333-3333-3333-333333333333",
        ]
        env = dict(os.environ)
        env.pop("GASLUX_NOBARA_LAB_VM_WRITE_OPT_IN", None)
        env.pop("INSTALLATION_STATE_PATH", None)

        # Even if a caller injects a bare env flag, --apply-authorized-tx must fail without state.
        res_tx = subprocess.run(
            [*common_args[:2], "--apply-authorized-tx", *common_args[2:]],
            env={**env, "GASLUX_NOBARA_TX_AUTHORIZED": "1"},
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(res_tx.returncode, 0)
        self.assertIn("INSTALLATION_STATE_PATH", res_tx.stderr)

        res_lab = subprocess.run(
            [*common_args[:2], "--apply-lab-vm", *common_args[2:]],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(res_lab.returncode, 0)
        self.assertIn("GASLUX_NOBARA_LAB_VM_WRITE_OPT_IN=1", res_lab.stderr)

    def test_nobara_rootfs_compatibility_helper_execution(self) -> None:
        bash_bin = shutil.which("bash")
        if bash_bin is None or os.name == "nt":
            self.skipTest("POSIX bash execution test runs on Linux CI")

        nobara_sh = LIVE_DIR / "gaslux-nobara-install.sh"
        with tempfile.TemporaryDirectory() as tmp:
            valid = pathlib.Path(tmp) / "valid"
            (valid / "etc").mkdir(parents=True)
            (valid / "usr" / "bin").mkdir(parents=True)
            (valid / "usr" / "sbin").mkdir(parents=True)
            (valid / "etc" / "os-release").write_text('ID="nobara"\nVERSION_ID="44"\n', encoding="utf-8")
            for exe in (
                valid / "usr" / "bin" / "rpm",
                valid / "usr" / "bin" / "dracut",
                valid / "usr" / "sbin" / "grub2-mkconfig",
            ):
                exe.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
                exe.chmod(exe.stat().st_mode | stat.S_IXUSR)

            bad = pathlib.Path(tmp) / "bad"
            (bad / "etc").mkdir(parents=True)
            (bad / "etc" / "os-release").write_text('ID="linuxmint"\n', encoding="utf-8")

            ok_proc = subprocess.run(
                [
                    bash_bin,
                    "-c",
                    f'die() {{ echo "$*" >&2; exit 1; }}; . "{nobara_sh}"; assert_nobara_rootfs_compatible_or_die "{valid}"',
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(ok_proc.returncode, 0, ok_proc.stderr)

            bad_proc = subprocess.run(
                [
                    bash_bin,
                    "-c",
                    f'die() {{ echo "$*" >&2; exit 1; }}; . "{nobara_sh}"; assert_nobara_rootfs_compatible_or_die "{bad}"',
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(bad_proc.returncode, 0)
            self.assertIn("Expected Nobara rootfs", bad_proc.stderr)


if __name__ == "__main__":
    unittest.main()
