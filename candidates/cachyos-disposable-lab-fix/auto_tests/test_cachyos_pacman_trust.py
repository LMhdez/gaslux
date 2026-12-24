"""Read-only policy checks against a synthetic pacman configuration."""
from __future__ import annotations

import hashlib
import importlib.util
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

SOURCE = Path(__file__).resolve().parents[1] / "assets/live/cachyos-pacman-trust.py"
SPEC = importlib.util.spec_from_file_location("cachyos_pacman_trust", SOURCE)
assert SPEC and SPEC.loader
TRUST = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(TRUST)


@unittest.skipUnless(sys.platform.startswith("linux"),
                     "sealed memfd policy snapshot requires Linux")
class PacmanTrustTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.config = Path(self.temp.name).resolve() / "pacman.conf"
        self.config.write_text("[options]\nSigLevel = Required\n", encoding="utf-8")

    def run_with(self, responses, *, mutate_source_after_first=False):
        calls = []

        def run(args, **kwargs):
            self.assertEqual(kwargs["pass_fds"], (int(args[2].rsplit("/", 1)[1]),))
            import fcntl
            fd = kwargs["pass_fds"][0]
            required = (fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW |
                        fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL)
            self.assertEqual(fcntl.fcntl(fd, fcntl.F_GET_SEALS) & required, required)
            calls.append(args)
            if mutate_source_after_first and len(calls) == 1:
                self.config.write_text("[options]\nSigLevel = PackageOptional\n",
                                       encoding="utf-8")
            return SimpleNamespace(returncode=0, stdout=responses[tuple(args[3:])])

        result = TRUST.assess(self.config, run=run)
        return result, calls

    def test_effective_signed_repository_policy(self):
        responses = {
            ("SigLevel",): "Required DatabaseOptional TrustedOnly",
            ("--repo-list",): "core\nextra\ncachyos\n",
            ("--repo", "core", "SigLevel"): "Required DatabaseOptional TrustedOnly",
            ("--repo", "extra", "SigLevel"): "Required DatabaseOptional TrustedOnly",
            ("--repo", "cachyos", "SigLevel"):
                "PackageRequired DatabaseOptional PackageTrustedOnly",
        }
        result, calls = self.run_with(responses)
        self.assertTrue(result["ok"])
        self.assertTrue(result["packageSignaturesMandatory"])
        self.assertTrue(result["packageSignaturesTrustedOnly"])
        self.assertEqual(result["configuredRepositories"], ["cachyos", "core", "extra"])
        self.assertFalse(result["windowsInstallerStable"])
        self.assertEqual(len(calls), 5)

    def test_all_queries_use_same_sealed_captured_config(self):
        original = self.config.read_bytes()
        responses = {
            ("SigLevel",): "Required TrustedOnly",
            ("--repo-list",): "core\nextra\ncachyos\n",
            ("--repo", "core", "SigLevel"): "Required TrustedOnly",
            ("--repo", "extra", "SigLevel"): "Required TrustedOnly",
            ("--repo", "cachyos", "SigLevel"): "PackageRequired PackageTrustedOnly",
        }
        result, calls = self.run_with(responses, mutate_source_after_first=True)
        self.assertEqual(len({call[2] for call in calls}), 1)
        self.assertEqual(result["pacmanConfigSha256"],
                         hashlib.sha256(original).hexdigest())

    def test_preseal_config_mutation_is_detected(self):
        import fcntl

        real_fcntl = fcntl.fcntl

        def mutate_before_seal(fd, operation, argument=0):
            if operation == fcntl.F_ADD_SEALS:
                os.pwrite(fd, b"X", 0)
            return real_fcntl(fd, operation, argument)

        with (
            mock.patch.object(fcntl, "fcntl", side_effect=mutate_before_seal),
            self.assertRaisesRegex(TRUST.PolicyError, "differs from captured bytes"),
        ):
            TRUST.assess(
                self.config,
                run=lambda *_args, **_kwargs:
                    self.fail("pacman-conf must not run after snapshot mutation"),
            )

    def test_package_signature_requires_trusted_key_policy(self):
        responses = {
            ("SigLevel",): "Required TrustedOnly",
            ("--repo-list",): "core\nextra\ncachyos\n",
            ("--repo", "core", "SigLevel"): "Required TrustedOnly",
            ("--repo", "extra", "SigLevel"): "Required TrustedOnly",
            ("--repo", "cachyos", "SigLevel"): "PackageRequired",
        }
        with self.assertRaisesRegex(TRUST.PolicyError, "trusted keys"):
            self.run_with(responses)

    def test_package_optional_policy_fails_closed(self):
        responses = {("SigLevel",): "PackageOptional"}
        with self.assertRaisesRegex(TRUST.PolicyError, "weak or unknown"):
            self.run_with(responses)

    def test_missing_cachyos_repository_fails_closed(self):
        responses = {
            ("SigLevel",): "Required TrustedOnly",
            ("--repo-list",): "core\nextra\ntesting\n",
            ("--repo", "core", "SigLevel"): "Required TrustedOnly",
            ("--repo", "extra", "SigLevel"): "Required TrustedOnly",
            ("--repo", "testing", "SigLevel"): "Required TrustedOnly",
        }
        with self.assertRaisesRegex(TRUST.PolicyError, "CachyOS signed repositories"):
            self.run_with(responses)


class PacmanSnapshotFailClosedTests(unittest.TestCase):
    def test_non_linux_assessment_fails_closed_before_config_access(self):
        with (
            mock.patch.object(TRUST.sys, "platform", "win32"),
            self.assertRaisesRegex(TRUST.PolicyError, "requires immutable Linux"),
        ):
            TRUST.assess(Path("missing-pacman.conf"))

    def test_linux_without_memfd_fails_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory).resolve() / "pacman.conf"
            config.write_text("[options]\nSigLevel = Required TrustedOnly\n",
                              encoding="utf-8")
            with (
                mock.patch.object(TRUST.sys, "platform", "linux"),
                mock.patch.object(TRUST.os, "memfd_create", None, create=True),
                self.assertRaisesRegex(TRUST.PolicyError, "Linux memfd"),
            ):
                TRUST.assess(config)


class PacmanIncludeRefusalTests(unittest.TestCase):
    def test_all_c_whitespace_line_forms_are_refused(self):
        contents = (
            b"[options]\nInclude = /etc/pacman.d/mirrorlist\n",
            b"[options]\vInclude\f=\t/etc/pacman.d/mirrorlist",
            b"[options]\rInclude\r=/etc/pacman.d/mirrorlist",
        )
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory).resolve() / "pacman.conf"
            for content in contents:
                with self.subTest(content=content):
                    config.write_bytes(content)
                    with (
                        mock.patch.object(TRUST.sys, "platform", "linux"),
                        self.assertRaisesRegex(TRUST.PolicyError, "Include directives"),
                    ):
                        TRUST.assess(
                            config,
                            run=lambda *_args, **_kwargs:
                                self.fail("pacman-conf must not run for unsupported Includes"),
                        )


if __name__ == "__main__":
    unittest.main()