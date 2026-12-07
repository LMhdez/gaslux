"""Tests for deterministic, fail-closed conflict resolution."""

from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import gaslux_conflict_resolver as resolver  # noqa: E402


class ConflictResolverTests(unittest.TestCase):
    def test_ast_append_merges_disjoint_functions_and_dedupes_identical(self):
        base = b"def base_fn():\n    return 1\n"
        live = base + b"\n\ndef live_fn():\n    return {'installationAuthorized': False}\n"
        source = base + b"\n\ndef cachy_fn():\n    return {'installationAuthorized': False}\n"
        status, updates, strategies = resolver.resolve_patch_set(
            ["assets/live/gaslux_distribution_capabilities.py"],
            base_bytes={"assets/live/gaslux_distribution_capabilities.py": base},
            live_bytes={"assets/live/gaslux_distribution_capabilities.py": live},
            source_bytes={"assets/live/gaslux_distribution_capabilities.py": source},
        )
        self.assertEqual(status, "ready")
        self.assertEqual(strategies["assets/live/gaslux_distribution_capabilities.py"], "resolved_ast")
        merged = updates["assets/live/gaslux_distribution_capabilities.py"].decode()
        self.assertIn("def live_fn():", merged)
        self.assertIn("def cachy_fn():", merged)

    def test_ast_merge_skips_identical_symbol_already_in_live(self):
        base = b"def base_fn():\n    return 1\n"
        live = base + b"\n\ndef shared_fn():\n    return 2\n"
        source = base + b"\n\ndef shared_fn():\n    return 2\n"
        status, updates, _ = resolver.resolve_patch_set(
            ["assets/live/gaslux_q4os_preflight.py"],
            base_bytes={"assets/live/gaslux_q4os_preflight.py": base},
            live_bytes={"assets/live/gaslux_q4os_preflight.py": live},
            source_bytes={"assets/live/gaslux_q4os_preflight.py": source},
        )
        self.assertEqual(status, "present")
        self.assertEqual(updates, {})

    def test_ast_merge_rejects_diverged_same_symbol_and_privilege_escalation(self):
        base = b"def base_fn():\n    return 1\n"
        live = base + b"\n\ndef same_fn():\n    return 2\n"
        source_div = base + b"\n\ndef same_fn():\n    return 3\n"
        status, _, diag = resolver.resolve_patch_set(
            ["assets/live/gaslux_q4os_preflight.py"],
            base_bytes={"assets/live/gaslux_q4os_preflight.py": base},
            live_bytes={"assets/live/gaslux_q4os_preflight.py": live},
            source_bytes={"assets/live/gaslux_q4os_preflight.py": source_div},
        )
        self.assertEqual(status, "conflict")
        self.assertIn("assets/live/gaslux_q4os_preflight.py", diag)

        source_priv = base + b"\n\ndef bad_fn():\n    return {'installationAuthorized': True}\n"
        status2, _, _ = resolver.resolve_patch_set(
            ["assets/live/gaslux_q4os_preflight.py"],
            base_bytes={"assets/live/gaslux_q4os_preflight.py": base},
            live_bytes={"assets/live/gaslux_q4os_preflight.py": live},
            source_bytes={"assets/live/gaslux_q4os_preflight.py": source_priv},
        )
        self.assertEqual(status2, "conflict")

    def test_three_way_merge_resolves_disjoint_line_edits_and_blocks_overlapping(self):
        base = b"# header\nalpha = 1\nbeta = 2\ngamma = 3\ndelta = 4\nepsilon = 5\n"
        live = b"# header\nalpha = 10\nbeta = 2\ngamma = 3\ndelta = 4\nepsilon = 5\n"
        source = b"# header\nalpha = 1\nbeta = 2\ngamma = 3\ndelta = 4\nepsilon = 50\n"
        status, updates, strategies = resolver.resolve_patch_set(
            ["auto_tests/tools/sample_helper.py"],
            base_bytes={"auto_tests/tools/sample_helper.py": base},
            live_bytes={"auto_tests/tools/sample_helper.py": live},
            source_bytes={"auto_tests/tools/sample_helper.py": source},
        )
        self.assertEqual(status, "ready")
        self.assertEqual(strategies["auto_tests/tools/sample_helper.py"], "resolved_three_way")
        merged = updates["auto_tests/tools/sample_helper.py"]
        self.assertIn(b"alpha = 10", merged)
        self.assertIn(b"epsilon = 50", merged)

        conflict_source = b"# header\nalpha = 999\nbeta = 2\ngamma = 3\ndelta = 4\nepsilon = 5\n"
        status_bad, _, _ = resolver.resolve_patch_set(
            ["auto_tests/tools/sample_helper.py"],
            base_bytes={"auto_tests/tools/sample_helper.py": base},
            live_bytes={"auto_tests/tools/sample_helper.py": live},
            source_bytes={"auto_tests/tools/sample_helper.py": conflict_source},
        )
        self.assertEqual(status_bad, "conflict")

    def test_dev_ci_workflow_test_list_union(self):
        base = (
            b"          tests=(\n"
            b"            auto_tests/tests/test_a.py\n"
            b"          )\n"
        )
        live = (
            b"          tests=(\n"
            b"            auto_tests/tests/test_a.py\n"
            b"            auto_tests/tests/test_b.py\n"
            b"          )\n"
        )
        source = (
            b"          tests=(\n"
            b"            auto_tests/tests/test_a.py\n"
            b"            auto_tests/tests/test_c.py\n"
            b"          )\n"
        )
        status, updates, strategies = resolver.resolve_patch_set(
            [resolver.DEV_CI_WORKFLOW],
            base_bytes={resolver.DEV_CI_WORKFLOW: base},
            live_bytes={resolver.DEV_CI_WORKFLOW: live},
            source_bytes={resolver.DEV_CI_WORKFLOW: source},
        )
        self.assertEqual(status, "ready")
        self.assertEqual(strategies[resolver.DEV_CI_WORKFLOW], "resolved_workflow")
        merged = updates[resolver.DEV_CI_WORKFLOW].decode()
        self.assertIn("test_b.py", merged)
        self.assertIn("test_c.py", merged)

    def test_protected_paths_fail_closed(self):
        for path in (
            "release-config.json",
            "BootGuardian/Guard.cs",
            "schemas/release.schema.json",
            ".github/workflows/gaslux-agent-clock.yml",
        ):
            status, _, _ = resolver.resolve_patch_set(
                [path],
                base_bytes={path: b"a"},
                live_bytes={path: b"a"},
                source_bytes={path: b"b"},
            )
            self.assertEqual(status, "conflict")

    def test_product_cs_and_ps1_allowed_with_safety_checks(self):
        cs_ok = b"namespace Libertix.Installation { public static class Helper { public static int Ok() { return 1; } } }\n"
        status, updates, _ = resolver.resolve_patch_set(
            ["Installation/Helper.cs"],
            base_bytes={"Installation/Helper.cs": None},
            live_bytes={"Installation/Helper.cs": None},
            source_bytes={"Installation/Helper.cs": cs_ok},
        )
        self.assertEqual(status, "ready")
        self.assertEqual(updates["Installation/Helper.cs"], cs_ok)

        cs_bad = b"namespace Libertix { class X { bool installationAuthorized = true; } }\n"
        status_bad, _, _ = resolver.resolve_patch_set(
            ["Installation/Helper.cs"],
            base_bytes={"Installation/Helper.cs": None},
            live_bytes={"Installation/Helper.cs": None},
            source_bytes={"Installation/Helper.cs": cs_bad},
        )
        self.assertEqual(status_bad, "conflict")

        ps_ok = b"function Test-HopCatalog { param([string]$Name) return [bool]$Name }\n"
        status_ps, updates_ps, _ = resolver.resolve_patch_set(
            ["Scripts/modules/Gaslux.HopCatalog.psm1"],
            base_bytes={"Scripts/modules/Gaslux.HopCatalog.psm1": None},
            live_bytes={"Scripts/modules/Gaslux.HopCatalog.psm1": None},
            source_bytes={"Scripts/modules/Gaslux.HopCatalog.psm1": ps_ok},
        )
        self.assertEqual(status_ps, "ready")
        self.assertEqual(updates_ps["Scripts/modules/Gaslux.HopCatalog.psm1"], ps_ok)

    def test_dev_ci_workflow_unions_bash_checks_and_tests(self):
        base = (
            b"          bash -n assets/live/a.sh\n"
            b"          tests=(\n"
            b"            auto_tests/tests/test_a.py\n"
            b"          )\n"
        )
        live = (
            b"          bash -n assets/live/a.sh\n"
            b"          bash -n assets/live/b.sh\n"
            b"          tests=(\n"
            b"            auto_tests/tests/test_a.py\n"
            b"            auto_tests/tests/test_b.py\n"
            b"          )\n"
        )
        source = (
            b"          bash -n assets/live/a.sh\n"
            b"          bash -n assets/live/c.sh\n"
            b"          tests=(\n"
            b"            auto_tests/tests/test_a.py\n"
            b"            auto_tests/tests/test_c.py\n"
            b"          )\n"
        )
        status, updates, strategies = resolver.resolve_patch_set(
            [resolver.DEV_CI_WORKFLOW],
            base_bytes={resolver.DEV_CI_WORKFLOW: base},
            live_bytes={resolver.DEV_CI_WORKFLOW: live},
            source_bytes={resolver.DEV_CI_WORKFLOW: source},
        )
        self.assertEqual(status, "ready")
        self.assertEqual(strategies[resolver.DEV_CI_WORKFLOW], "resolved_workflow")
        merged = updates[resolver.DEV_CI_WORKFLOW].decode()
        self.assertIn("bash -n assets/live/b.sh", merged)
        self.assertIn("bash -n assets/live/c.sh", merged)
        self.assertIn("test_b.py", merged)
        self.assertIn("test_c.py", merged)


if __name__ == "__main__":
    unittest.main()
