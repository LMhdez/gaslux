"""Read-only policy checks against a synthetic pacman configuration."""
from __future__ import annotations

import importlib.util
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

SOURCE = Path(__file__).resolve().parents[1] / "assets/live/cachyos-pacman-trust.py"
SPEC = importlib.util.spec_from_file_location("cachyos_pacman_trust", SOURCE)
assert SPEC and SPEC.loader
TRUST = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(TRUST)


class PacmanTrustTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.config = Path(self.temp.name) / "pacman.conf"
        self.config.write_text("[options]\nSigLevel = Required\n", encoding="utf-8")

    def run_with(self, responses):
        calls = []

        def run(args, **kwargs):
            calls.append(args)
            return SimpleNamespace(returncode=0, stdout=responses[tuple(args[3:])])

        result = TRUST.assess(self.config, run=run)
        return result, calls

    def test_effective_signed_repository_policy(self):
        responses = {
            ("SigLevel",): "Required DatabaseOptional TrustedOnly",
            ("--repo-list",): "core\nextra\ncachyos\n",
            ("--repo", "core", "SigLevel"): "Required DatabaseOptional TrustedOnly",
            ("--repo", "extra", "SigLevel"): "Required DatabaseOptional TrustedOnly",
            ("--repo", "cachyos", "SigLevel"): "PackageRequired DatabaseOptional TrustedOnly",
        }
        result, calls = self.run_with(responses)
        self.assertTrue(result["ok"])
        self.assertTrue(result["packageSignaturesMandatory"])
        self.assertEqual(result["configuredRepositories"], ["cachyos", "core", "extra"])
        self.assertFalse(result["windowsInstallerStable"])
        self.assertEqual(len(calls), 5)

    def test_package_optional_policy_fails_closed(self):
        responses = {("SigLevel",): "PackageOptional"}
        with self.assertRaisesRegex(TRUST.PolicyError, "weak or unknown"):
            self.run_with(responses)

    def test_missing_cachyos_repository_fails_closed(self):
        responses = {
            ("SigLevel",): "Required",
            ("--repo-list",): "core\nextra\ntesting\n",
            ("--repo", "core", "SigLevel"): "Required",
            ("--repo", "extra", "SigLevel"): "Required",
            ("--repo", "testing", "SigLevel"): "Required",
        }
        with self.assertRaisesRegex(TRUST.PolicyError, "CachyOS signed repositories"):
            self.run_with(responses)


if __name__ == "__main__":
    unittest.main()