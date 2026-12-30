"""Verify offline selection excludes the separately gated real-QEMU suite."""

import contextlib
import io
import os
import subprocess
import unittest
from pathlib import Path
from unittest.mock import patch

import yaml

ROOT = Path(__file__).resolve().parents[2]
OFFLINE = ROOT / ".github" / "workflows" / "gaslux-dev-autonomy-ci.yml"
QEMU = ROOT / ".github" / "workflows" / "observer-qemu-real-disk-readonly.yml"
QEMU_TEST = "auto_tests/tests/test_observer_qemu_real_disk_readonly.py"
ORDINARY_TEST = "auto_tests/tests/test_disk_identity_gate.py"
SELECTOR_TEST = "auto_tests/tests/test_gaslux_dev_offline_selector.py"


def load_workflow(path):
    return yaml.load(path.read_text(encoding="utf-8"), Loader=yaml.BaseLoader)


class OfflineSelectionTests(unittest.TestCase):
    def test_qemu_excluded_from_both_selection_paths(self):
        workflow = load_workflow(OFFLINE)
        steps = workflow["jobs"]["gaslux-dev-offline"]["steps"]
        run = next(
            s["run"]
            for s in steps
            if s.get("name") == "Verify experimental backend and recovery contracts"
        )
        script = run.split("python3 - <<'PY'\n", 1)[1].split("\nPY\n", 1)[0]
        original_is_file = Path.is_file
        original_read_text = Path.read_text

        def fake_is_file(path):
            if path.as_posix() == "auto_tests/tools/observer_qemu_real_disk_readonly.py":
                return True
            return original_is_file(path)

        def fake_read_text(path, *args, **kwargs):
            if path.as_posix() == QEMU_TEST:
                return "pass"
            return original_read_text(path, *args, **kwargs)

        for discovered, changed in ((False, True), (True, False), (True, True)):
            with self.subTest(discovered=discovered, changed=changed):
                selected = io.StringIO()
                lines = ([QEMU_TEST] if changed else []) + [ORDINARY_TEST]
                found = [Path(QEMU_TEST)] if discovered else []
                with (
                    patch.dict(os.environ, {"PR_BASE_SHA": "a" * 40}, clear=True),
                    patch.object(subprocess, "check_output", return_value="\n".join(lines)),
                    patch.object(Path, "glob", return_value=found),
                    patch.object(Path, "is_file", fake_is_file),
                    patch.object(Path, "read_text", fake_read_text),
                    contextlib.redirect_stdout(selected),
                ):
                    exec(compile(script, str(OFFLINE), "exec"), {})
                paths = selected.getvalue().splitlines()
                self.assertNotIn(QEMU_TEST, paths)
                self.assertIn(ORDINARY_TEST, paths)
        self.assertIn(SELECTOR_TEST, run)

    def test_dedicated_qemu_workflow_remains_triggered_and_runs_suite(self):
        workflow = load_workflow(QEMU)
        self.assertIn("workflow_call", workflow["on"])
        for event in ("push", "pull_request"):
            paths = workflow["on"][event]["paths"]
            for path in (QEMU_TEST, SELECTOR_TEST, ".github/workflows/gaslux-dev-autonomy-ci.yml"):
                self.assertIn(path, paths)
            self.assertIn("dev", workflow["on"][event]["branches"])
        job = workflow["jobs"]["stopped-qemu-host-disk"]
        self.assertNotIn("if", job)
        self.assertNotIn("continue-on-error", job)
        step = next(s for s in job["steps"] if s.get("name", "").startswith("Launch QEMU"))
        self.assertNotIn("if", step)
        self.assertNotIn("continue-on-error", step)
        self.assertIn(f"python -m pytest -q -s {QEMU_TEST}", step["run"])
        self.assertIn("GASLUX_QEMU_PIN267_ROOT", step["env"])
        self.assertIn("GASLUX_QEMU_PIN286_ROOT", step["env"])

    def test_required_offline_check_fails_closed_without_qemu_success(self):
        jobs = load_workflow(OFFLINE)["jobs"]
        called = jobs["observer-qemu-required"]
        self.assertEqual(called["uses"], "./.github/workflows/observer-qemu-real-disk-readonly.yml")
        self.assertNotIn("if", called)
        self.assertNotIn("continue-on-error", called)
        job = jobs["gaslux-dev-offline"]
        self.assertEqual(job["needs"], "observer-qemu-required")
        self.assertEqual(job["if"], "${{ always() }}")
        guard = job["steps"][0]
        self.assertNotIn("if", guard)
        self.assertNotIn("continue-on-error", guard)
        self.assertEqual(
            guard["env"]["OBSERVER_QEMU_RESULT"], "${{ needs.observer-qemu-required.result }}"
        )
        self.assertEqual(guard["run"], 'test "$OBSERVER_QEMU_RESULT" = success')
