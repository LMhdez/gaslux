#!/usr/bin/env python3
"""Offline adversarial tests for App-approved test-only PR auto-merge on dev."""
from __future__ import annotations

from pathlib import Path
import sys
import unittest
from unittest.mock import patch

TOOLS = Path(__file__).resolve().parents[1] / "tools"
sys.path.insert(0, str(TOOLS))
import gaslux_dev_autonomy as D  # noqa: E402

BASE = "b" * 40
HEAD = "a" * 40


def make_pr(*, number=539, draft=True, base_sha=BASE, head_sha=HEAD, mergeable_state="clean"):
    return {
        "number": number,
        "state": "open",
        "draft": draft,
        "mergeable_state": mergeable_state,
        "base": {"ref": "dev", "sha": base_sha},
        "head": {"ref": f"bot/gaslux-test-zorin-{base_sha[:12]}", "sha": head_sha},
    }


def make_statuses(*, base_sha=BASE, number=539, owner_state="success", safety_state="success",
                  owner_id=361556198, safety_id=361554749):
    summary = {
        "statuses": [
            {
                "id": 1,
                "context": "gaslux-dev/owner-v1",
                "state": owner_state,
                "description": f"GASLUX dev PR={number} role=zorin base={base_sha}",
            },
            {
                "id": 2,
                "context": "gaslux-dev/safety-v1",
                "state": safety_state,
                "description": f"GASLUX dev PR={number} role=zorin base={base_sha}",
            },
        ]
    }
    history = [
        {
            "id": 1,
            "context": "gaslux-dev/owner-v1",
            "state": owner_state,
            "creator": {"id": owner_id, "login": "gaslux-independent-owner[bot]", "type": "Bot"},
        },
        {
            "id": 2,
            "context": "gaslux-dev/safety-v1",
            "state": safety_state,
            "creator": {"id": safety_id, "login": "gaslux-independent-safety[bot]", "type": "Bot"},
        },
    ]
    return summary, history


class AppApprovedAutoMergeTests(unittest.TestCase):
    def _run_integrate(self, *, files, status_kwargs=None, pr_kwargs=None, ci="passed",
                       policy=True, publisher=True, same_repo=True):
        pr_state = make_pr(**(pr_kwargs or {}))
        summary, history = make_statuses(**(status_kwargs or {}))
        merges = []

        def fake_api(method, path, body=None):
            if method == "GET" and path.endswith("/files?per_page=100"):
                return files
            if method == "GET" and path.endswith("/status?per_page=100"):
                return summary
            if method == "GET" and path.endswith("/statuses?per_page=100"):
                return history
            if method == "GET" and path.startswith("/pulls/"):
                return dict(pr_state)
            if method == "PUT" and path.endswith("/merge"):
                merges.append((path, body))
                return {"merged": True, "sha": "c" * 40}
            raise AssertionError(f"Unexpected API call: {method} {path}")

        def fake_run(cmd, **kwargs):
            self.assertEqual(cmd[:3], ["gh", "pr", "ready"])
            pr_state["draft"] = False

        with (
            patch.object(D, "api", side_effect=fake_api),
            patch.object(D, "publisher_created", return_value=publisher),
            patch.object(D, "same_repo", return_value=same_repo),
            patch.object(D, "current_base", return_value=BASE),
            patch.object(D, "ci_state", return_value=ci),
            patch.object(D, "policy_ready", return_value=policy),
            patch.object(D.subprocess, "run", side_effect=fake_run),
            patch.object(D, "report"),
        ):
            ok = D.integrate_app_approved_test_pr(dict(pr_state), BASE)
        return ok, merges

    def test_merges_valid_draft_test_pr(self):
        ok, merges = self._run_integrate(
            files=[{"filename": "auto_tests/tests/test_zorin_helper.py"}]
        )
        self.assertTrue(ok)
        self.assertEqual(
            merges,
            [("/pulls/539/merge", {"sha": HEAD, "merge_method": "merge"})],
        )

    def test_rejects_non_test_paths(self):
        for bad_path in (
            "assets/live/gaslux_zorin.py",
            "Installation/Installer.cs",
            ".github/workflows/ci.yml",
            "auto_tests/notes.md",
        ):
            with self.subTest(bad_path=bad_path):
                ok, merges = self._run_integrate(files=[{"filename": bad_path}])
                self.assertFalse(ok)
                self.assertEqual(merges, [])

    def test_rejects_missing_or_wrong_app_status(self):
        for kwargs in (
            {"owner_state": "failure"},
            {"safety_state": "pending"},
            {"owner_id": 999},
            {"safety_id": 999},
            {"base_sha": "d" * 40},
            {"number": 999},
        ):
            with self.subTest(kwargs=kwargs):
                ok, merges = self._run_integrate(
                    files=[{"filename": "auto_tests/tests/test_zorin_helper.py"}],
                    status_kwargs=kwargs,
                )
                self.assertFalse(ok)
                self.assertEqual(merges, [])

    def test_rejects_stale_base_or_failed_ci(self):
        ok, merges = self._run_integrate(
            files=[{"filename": "auto_tests/tests/test_zorin_helper.py"}],
            pr_kwargs={"base_sha": "d" * 40},
        )
        self.assertFalse(ok)
        self.assertEqual(merges, [])

        ok, merges = self._run_integrate(
            files=[{"filename": "auto_tests/tests/test_zorin_helper.py"}],
            ci="failed",
        )
        self.assertFalse(ok)
        self.assertEqual(merges, [])

    def test_closes_stale_bot_test_prs_only(self):
        calls = []

        def fake_api(method, path, body=None):
            calls.append((method, path, body))
            return {}

        prs = [
            {
                "number": 552,
                "state": "open",
                "base": {"ref": "dev", "sha": "9" * 40},
                "head": {"ref": "bot/gaslux-test-popos-94a5e4bf8d8e"},
            },
            {
                "number": 553,
                "state": "open",
                "base": {"ref": "dev", "sha": BASE},
                "head": {"ref": f"bot/gaslux-test-mint-{BASE[:12]}"},
            },
            {
                "number": 554,
                "state": "open",
                "base": {"ref": "dev", "sha": "9" * 40},
                "head": {"ref": "bot/gaslux-reuse-pr-327-abc-94a5e4bf8d8e"},
            },
        ]
        with (
            patch.object(D, "api", side_effect=fake_api),
            patch.object(D, "publisher_created", return_value=True),
            patch.object(D, "same_repo", return_value=True),
            patch.object(D, "report"),
        ):
            closed = D.close_stale_bot_test_prs(prs, BASE)

        self.assertEqual(closed, [552])
        self.assertEqual(
            [(m, p) for m, p, _ in calls],
            [("POST", "/issues/552/comments"), ("PATCH", "/pulls/552")],
        )

    def test_pins_read_only_product_confinement(self):
        pr_pins = make_pr(number=560, draft=True)
        pr_pins["head"]["ref"] = f"bot/gaslux-pins-zorin-{BASE[:12]}"
        self.assertTrue(
            D.supervised_automerge_files_ok(
                pr_pins,
                [
                    {
                        "filename": "assets/live/gaslux_zorin.py",
                        "patch": "@@ -1 +1,2 @@\n+def compare_pin(a, b):\n+    return a == b\n",
                    }
                ],
            )
        )
        for bad_file in (
            {"filename": "assets/live/sub/x.py", "patch": "@@ -1 +1 @@\n+x = 1\n"},
            {"filename": "Installation/Installer.cs", "patch": "@@ -1 +1 @@\n+// x\n"},
            {"filename": "assets/live/gaslux_zorin.py", "patch": "@@ -1 +1 @@\n+import subprocess\n"},
            {"filename": "assets/live/gaslux_zorin.py", "patch": "@@ -1 +1 @@\n+f = open('/dev/sda')\n"},
            {"filename": "assets/live/gaslux_zorin.py", "patch": ""},
        ):
            with self.subTest(bad_file=bad_file):
                self.assertFalse(D.supervised_automerge_files_ok(pr_pins, [bad_file]))

    def test_closes_stale_bot_pins_pr(self):
        calls = []
        prs = [
            {
                "number": 561,
                "state": "open",
                "base": {"ref": "dev", "sha": "9" * 40},
                "head": {"ref": "bot/gaslux-pins-zorin-94a5e4bf8d8e"},
            }
        ]
        with (
            patch.object(D, "api", side_effect=lambda m, p, b=None: calls.append((m, p)) or {}),
            patch.object(D, "publisher_created", return_value=True),
            patch.object(D, "same_repo", return_value=True),
            patch.object(D, "report"),
        ):
            closed = D.close_stale_bot_test_prs(prs, BASE)
        self.assertEqual(closed, [561])
        self.assertEqual(calls, [("POST", "/issues/561/comments"), ("PATCH", "/pulls/561")])


if __name__ == "__main__":
    unittest.main()
