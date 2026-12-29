#!/usr/bin/env python3
"""Offline adversarial tests for gaslux_main_infra_status."""
from __future__ import annotations

import os
from pathlib import Path
import re
import sys
import unittest
from unittest.mock import patch

TOOLS = Path(__file__).resolve().parents[1] / "tools"
sys.path.insert(0, str(TOOLS))
import gaslux_main_infra_status as M  # noqa: E402

HEAD = "a" * 40
BASE = "b" * 40


def base_env(**overrides):
    env = {
        "GITHUB_REPOSITORY": M.REPO,
        "GITHUB_REF": "refs/heads/main",
        "GITHUB_EVENT_NAME": "workflow_dispatch",
        "GASLUX_MAIN_INFRA_EMIT": "true",
        "GASLUX_MAIN_INFRA_APP_ID": str(M.EXPECTED_APP_ID),
        "GASLUX_MAIN_INFRA_ACTOR_ID": str(M.EXPECTED_ACTOR_ID),
        "GASLUX_MAIN_INFRA_PR": "438",
        "GASLUX_MAIN_INFRA_HEAD": HEAD,
        "GASLUX_MAIN_INFRA_BASE": BASE,
    }
    env.update(overrides)
    return env


def fake_api_factory(*, state="open", base_ref="main", head_sha=HEAD, base_sha=BASE,
                     check_app=15368, check_conclusion="success", actor_id=M.EXPECTED_ACTOR_ID,
                     readback_state="success"):
    calls = []

    def fake_api(method, path, body=None):
        calls.append((method, path, body))
        posted = any(c[0] == "POST" for c in calls)
        if method == "GET" and path.startswith("/pulls/"):
            return {
                "number": 438,
                "state": state,
                "merged": False,
                "base": {"ref": base_ref, "sha": base_sha, "repo": {"full_name": M.REPO}},
                "head": {"sha": head_sha, "repo": {"full_name": M.REPO}},
            }
        if method == "GET" and path.endswith("/check-runs?per_page=100"):
            return {
                "check_runs": [
                    {
                        "id": 999,
                        "name": M.REQUIRED_CHECK_NAME,
                        "status": "completed",
                        "conclusion": check_conclusion,
                        "completed_at": "2026-12-21T20:00:00Z",
                        "app": {"id": check_app},
                    }
                ]
            }
        if method == "POST" and path == f"/statuses/{HEAD}":
            return {
                "id": 777,
                "state": body["state"],
                "context": body["context"],
                "description": body["description"],
                "creator": {"id": actor_id, "type": "Bot", "login": "gaslux-main-infra[bot]"},
            }
        if method == "GET" and path.endswith("/status?per_page=100"):
            if not posted:
                return {"statuses": []}
            return {
                "statuses": [
                    {
                        "id": 777,
                        "context": M.STATUS_CONTEXT,
                        "state": readback_state,
                        "description": f"GASLUX main infra PR=438 base={BASE[:12]}",
                    }
                ]
            }
        raise AssertionError(f"Unexpected call: {method} {path}")

    return fake_api, calls


class MainInfraStatusTests(unittest.TestCase):
    def test_emit_and_verify_success(self):
        with patch.dict(os.environ, base_env(), clear=True):
            cfg = M.validate_context()
        api, calls = fake_api_factory()
        receipt = M.emit_and_verify(cfg, api=api)
        self.assertEqual(receipt["schema"], "gaslux-main-infra-status-v1")
        self.assertEqual(receipt["context"], "gaslux-main/infrastructure-v1")
        self.assertEqual(receipt["actor_id"], M.EXPECTED_ACTOR_ID)
        self.assertEqual(receipt["status_id"], 777)
        self.assertFalse(receipt["merge_authorized"])
        post_calls = [c for c in calls if c[0] == "POST"]
        self.assertEqual(len(post_calls), 1)
        self.assertEqual(post_calls[0][2]["context"], "gaslux-main/infrastructure-v1")
        self.assertEqual(post_calls[0][2]["state"], "success")

    def test_rejects_missing_opt_in_and_wrong_event(self):
        for patch_env in (
            {"GASLUX_MAIN_INFRA_EMIT": "false"},
            {"GITHUB_EVENT_NAME": "schedule"},
            {"GITHUB_REF": "refs/heads/dev"},
            {"GITHUB_REPOSITORY": "other/repo"},
        ):
            with patch.dict(os.environ, base_env(**patch_env), clear=True):
                with self.assertRaises(ValueError):
                    M.validate_context()

    def test_rejects_wrong_or_forbidden_app_ids(self):
        for bad_id in ("5936904", "5936940", "5950656", "5955361", "15368", "0"):
            with patch.dict(os.environ, base_env(GASLUX_MAIN_INFRA_APP_ID=bad_id), clear=True):
                with self.assertRaises(ValueError):
                    M.validate_context()

    def test_rejects_wrong_pr_or_check_run(self):
        with patch.dict(os.environ, base_env(), clear=True):
            cfg = M.validate_context()
        for kwargs in (
            {"state": "closed"},
            {"base_ref": "dev"},
            {"head_sha": "c" * 40},
            {"base_sha": "d" * 40},
            {"check_app": 99999},
            {"check_conclusion": "failure"},
            {"actor_id": 12345},
            {"readback_state": "failure"},
        ):
            api, _ = fake_api_factory(**kwargs)
            with self.assertRaises(ValueError):
                M.emit_and_verify(cfg, api=api)

    def test_idempotent_pre_post_and_multi_row_reconciliation(self):
        with patch.dict(os.environ, base_env(), clear=True):
            cfg = M.validate_context()
        desc = f"GASLUX main infra PR=438 base={BASE[:12]}"

        def make_api(rows, history_rows, *, post_id=888):
            calls = []

            def api(method, path, body=None):
                calls.append((method, path, body))
                if method == "GET" and path.startswith("/pulls/"):
                    return {
                        "number": 438,
                        "state": "open",
                        "merged": False,
                        "base": {"ref": "main", "sha": BASE, "repo": {"full_name": M.REPO}},
                        "head": {"sha": HEAD, "repo": {"full_name": M.REPO}},
                    }
                if method == "GET" and path.endswith("/check-runs?per_page=100"):
                    return {
                        "check_runs": [
                            {
                                "id": 999,
                                "name": M.REQUIRED_CHECK_NAME,
                                "status": "completed",
                                "conclusion": "success",
                                "completed_at": "2026-12-21T20:00:00Z",
                                "app": {"id": 15368},
                            }
                        ]
                    }
                if method == "POST" and path == f"/statuses/{HEAD}":
                    return {
                        "id": post_id,
                        "state": body["state"],
                        "context": body["context"],
                        "description": body["description"],
                        "creator": {"id": M.EXPECTED_ACTOR_ID, "type": "Bot", "login": "gaslux-main-infra[bot]"},
                    }
                if method == "GET" and path.endswith("/status?per_page=100"):
                    return {"statuses": rows}
                if method == "GET" and path.endswith("/statuses?per_page=100"):
                    return history_rows
                raise AssertionError(f"Unexpected call: {method} {path}")

            return api, calls

        # Repeated invocation: valid existing status skips POST entirely (0 POST calls).
        api, calls = make_api(
            [
                {"id": 555, "context": M.STATUS_CONTEXT, "state": "success", "description": desc},
                {"id": 666, "context": M.STATUS_CONTEXT, "state": "success", "description": desc},
            ],
            [
                {"id": 555, "creator": {"id": M.EXPECTED_ACTOR_ID, "type": "Bot", "login": "gaslux-main-infra[bot]"}},
                {"id": 666, "creator": {"id": M.EXPECTED_ACTOR_ID, "type": "Bot", "login": "gaslux-main-infra[bot]"}},
            ],
        )
        receipt = M.emit_and_verify(cfg, api=api)
        self.assertEqual(receipt["status_id"], 666)
        self.assertTrue(receipt["idempotent_reused"])
        self.assertEqual(receipt["effective_status_count"], 2)
        self.assertEqual([c for c in calls if c[0] == "POST"], [])

        # Foreign actor in multi-row history fails closed.
        bad_actor_api, _ = make_api(
            [
                {"id": 555, "context": M.STATUS_CONTEXT, "state": "success", "description": desc},
                {"id": 666, "context": M.STATUS_CONTEXT, "state": "success", "description": desc},
            ],
            [
                {"id": 555, "creator": {"id": M.EXPECTED_ACTOR_ID, "type": "Bot"}},
                {"id": 666, "creator": {"id": 999999, "type": "Bot"}},
            ],
        )
        with self.assertRaises(ValueError):
            M.emit_and_verify(cfg, api=bad_actor_api)

        # Conflicting description (wrong base) fails closed.
        bad_desc_api, _ = make_api(
            [{"id": 555, "context": M.STATUS_CONTEXT, "state": "success", "description": "GASLUX main infra PR=438 base=000000000000"}],
            [{"id": 555, "creator": {"id": M.EXPECTED_ACTOR_ID, "type": "Bot"}}],
        )
        with self.assertRaises(ValueError):
            M.emit_and_verify(cfg, api=bad_desc_api)

        # Eventual-consistency readback after POST returns an earlier identical authorized status.
        ec_state = {"calls": 0}
        base_api, _ = make_api(
            [],
            [{"id": 444, "creator": {"id": M.EXPECTED_ACTOR_ID, "type": "Bot", "login": "gaslux-main-infra[bot]"}}],
        )

        def ec_api(method, path, body=None):
            if method == "GET" and path.endswith("/status?per_page=100"):
                ec_state["calls"] += 1
                if ec_state["calls"] == 1:
                    return {"statuses": []}
                return {"statuses": [{"id": 444, "context": M.STATUS_CONTEXT, "state": "success", "description": desc}]}
            return base_api(method, path, body)

        ec_receipt = M.emit_and_verify(cfg, api=ec_api)
        self.assertEqual(ec_receipt["status_id"], 444)
        self.assertFalse(ec_receipt["idempotent_reused"])
        self.assertTrue(ec_receipt["idempotent_reconciled"])

    def test_workflow_contract(self):
        w = (Path(__file__).resolve().parents[2] / ".github/workflows/gaslux-agent-integrator.yml").read_text()
        self.assertEqual(w.count("  main_infra_status:\n"), 1)
        block = re.split(
            r"\n  [A-Za-z0-9_-]+:[ \t]*\n",
            w.split("  main_infra_status:\n", 1)[1],
            maxsplit=1,
        )[0]
        self.assertIn("environment: gaslux-main-infrastructure-auth", block)
        self.assertIn("inputs.main_infra_emit == true", block)
        self.assertIn("github.event_name == 'workflow_dispatch'", block)
        self.assertIn("refs/heads/main", block)
        self.assertIn("permission-statuses: write", block)
        self.assertNotIn("permission-contents: write", block)
        self.assertNotIn("permission-pull-requests: write", block)
        self.assertIn("gaslux_main_infra_status.py", block)
        self.assertEqual(w.count("secrets.GASLUX_MAIN_INFRA_APP_PRIVATE_KEY"), 1)


if __name__ == "__main__":
    unittest.main()
