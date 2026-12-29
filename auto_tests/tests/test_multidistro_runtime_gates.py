#!/usr/bin/env python3
"""Execution-level regression tests for RUNTIME-757-01, RUNTIME-757-02, and RELEASE-757-01."""

from __future__ import annotations

import pathlib
import sys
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
        for destructive_marker in (
            "cleanup_windows_live_boot_artifacts",
            "prepare_offline_ntfs_resize_or_die",
            'resizepart "$NEW_PART_NUM"',
            'wipefs -a "$NEW_PART"',
            'mkfs.ext4 -F "$NEW_PART"',
        ):
            self.assertLess(
                admit_idx,
                script.index(destructive_marker),
                f"Backend admission must execute before {destructive_marker}",
            )

        # Verify incomplete backends are explicitly rejected in the pre-destructive case block.
        for backend in ("archiso-cachyos", "system76", "q4os-native", "fedora-atomic"):
            self.assertIn(f"    {backend})\n        die ", script)
        if resolve_backend_profile is not None:
            for distro, layout, expected in (
                ("mint", "uefi/gpt", "debian-squashfs"),
                ("zorin", "uefi/gpt", "debian-squashfs"),
                ("nobara", "uefi/gpt", "nobara-calamares"),
            ):
                self.assertEqual(resolve_backend_profile(distro, layout)["backend"], expected)
            for distro in ("cachyos", "popos", "q4os", "bazzite"):
                backend = resolve_backend_profile(distro, "uefi/gpt")["backend"]
                self.assertIn(f"    {backend})\n        die ", script)

    def test_runtime_757_02_nobara_isolated_from_debian_flow(self) -> None:
        script = (LIVE_DIR / "libertix-install-main.sh").read_text(encoding="utf-8")
        self.assertIn("install_nobara_target_and_bootloader_or_die", script)
        guard_start = script.index('if [ "$INSTALL_BACKEND" != "nobara-calamares" ]; then')
        self.assertLess(guard_start, script.index("configure_target_system"))
        self.assertLess(guard_start, script.index("install_signed_uefi_bootloader_or_die"))

        # Generic squashfs extraction accepts only debian-squashfs.
        self.assertIn("    debian-squashfs)\n", script)
        self.assertNotIn("debian-squashfs|q4os-native|system76)", script)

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


if __name__ == "__main__":
    unittest.main()
