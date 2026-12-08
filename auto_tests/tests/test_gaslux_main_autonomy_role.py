"""Unit tests for independent main Safety and Owner role evaluators."""
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location(
    "gaslux_main_autonomy_role",
    Path(__file__).resolve().parents[1] / "tools/gaslux_main_autonomy_role.py",
)
R = importlib.util.module_from_spec(spec)
spec.loader.exec_module(R)


class MainAutonomyRoleTests(unittest.TestCase):
    def setUp(self):
        self.base = "764b8dc0a653cb5c4328a17f4587da3e94cdab47"
        self.head = "953d7a4803c78e1371c81d70d1c22e38f7873978"
        self.tree = "1" * 40
        self.comp = "2" * 40
        self.env_safety = {
            "GITHUB_ACTIONS": "true",
            "RUNNER_ENVIRONMENT": "github-hosted",
            "GITHUB_REPOSITORY": R.REPO,
            "GITHUB_REPOSITORY_ID": str(R.RID),
            "GITHUB_REF": "refs/heads/" + R.AUTHORITY_BRANCH,
            "GITHUB_WORKFLOW_REF": R.WORKFLOW_REF,
            "GITHUB_EVENT_NAME": "schedule",
            "GITHUB_RUN_ATTEMPT": "1",
            "GITHUB_JOB": "independent_main_safety",
        }
        self.files = [
            {"filename": "auto_tests/tools/gaslux_opencode_dev_generator.py", "status": "added", "sha": "4" * 40, "patch": "@@ -0,0 +1 @@\n+x=1"},
            {"filename": "auto_tests/tests/test_gaslux_opencode_dev_generator.py", "status": "added", "sha": "5" * 40, "patch": "@@ -0,0 +1 @@\n+pass"},
        ]
        self.pr = {
            "id": 999503,
            "number": 503,
            "state": "open",
            "merged": False,
            "draft": False,
            "mergeable": True,
            "merge_commit_sha": self.comp,
            "user": {"id": 159291314},
            "base": {"ref": "main", "sha": self.base, "repo": {"id": R.RID}},
            "head": {"ref": "feat/gaslux-opencode-multimodel", "sha": self.head, "repo": {"id": R.RID}},
        }
        self.checks = [
            {"id": 101, "name": "adversarial_contracts", "status": "completed", "conclusion": "success", "app": {"id": 15368}},
            {"id": 103, "name": "contracts", "status": "completed", "conclusion": "success", "app": {"id": 15368}},
        ]

    def test_execution_context_enforced(self):
        R.verify_execution_context("safety", self.env_safety)
        for bad_k, bad_v in (
            ("GITHUB_REF", "refs/heads/main"),
            ("GITHUB_EVENT_NAME", "pull_request"),
            ("GITHUB_JOB", "independent_main_owner"),
            ("GITHUB_RUN_ATTEMPT", "2"),
        ):
            with self.assertRaises(ValueError):
                R.verify_execution_context("safety", {**self.env_safety, bad_k: bad_v})

    def test_ready_pr_publishes_exact_marker_and_draft_only_previews(self):
        posts = []

        def fake_rest(method, path, token, payload=None, *, allow_next=False):
            def ret(val):
                return (val, False) if allow_next else val
            if path == "/apps/gaslux-independent-safety":
                return ret({"id": 5936904, "slug": "gaslux-independent-safety"})
            if path.startswith("/installation/repositories"):
                return ret({"total_count": 1, "repositories": [{"id": R.RID, "full_name": R.REPO}]})
            if path == "/users/gaslux-independent-safety%5Bbot%5D":
                return ret({"id": 361554749, "login": "gaslux-independent-safety[bot]", "type": "Bot"})
            if path == f"/repos/{R.REPO}/git/ref/heads/main":
                return ret({"object": {"sha": self.base}})
            if path.startswith(f"/repos/{R.REPO}/pulls?state=open"):
                return ret([self.pr])
            if path == f"/repos/{R.REPO}/pulls/503":
                return ret(self.pr)
            if path.startswith(f"/repos/{R.REPO}/commits/{self.head}/statuses"):
                return ret([])
            if path.startswith(f"/repos/{R.REPO}/pulls/503/files"):
                return ret(self.files)
            if path.startswith(f"/repos/{R.REPO}/commits/{self.head}/check-runs"):
                return ret({"total_count": len(self.checks), "check_runs": self.checks})
            if path == f"/repos/{R.REPO}/git/commits/{self.head}":
                return ret({"sha": self.head, "tree": {"sha": self.tree}})
            if path == f"/repos/{R.REPO}/git/commits/{self.comp}":
                return ret({"sha": self.comp, "parents": [{"sha": self.base}, {"sha": self.head}]})
            if method == "POST" and path == f"/repos/{R.REPO}/statuses/{self.head}":
                posts.append(payload)
                return ret({"id": 9101, **payload, "creator": {"id": 361554749}})
            raise AssertionError((method, path))

        with patch.object(R, "rest", side_effect=fake_rest):
            rep = R.run_role("safety", "tok", publish=True, env=self.env_safety)
            self.assertEqual(len(rep["published"]), 1)
            self.assertEqual(len(posts), 1)
            self.assertTrue(posts[0]["description"].startswith(f"GASLUX-MAIN-V1:safety:503:{self.base[:12]}:"))
            self.assertTrue(posts[0]["description"].endswith(":success"))

            # Draft PR -> zero POSTs, preview recorded
            posts.clear()
            self.pr = {**self.pr, "draft": True}
            rep_draft = R.run_role("safety", "tok", publish=True, env=self.env_safety)
            self.assertEqual(len(rep_draft["published"]), 0)
            self.assertEqual(len(posts), 0)
            self.assertEqual(rep_draft["inspected"][0]["action"], "draft_ready_preview")

    def test_stale_prior_approval_is_automatically_revoked(self):
        posts = []
        stale_pr = {**self.pr, "base": {"ref": "main", "sha": "0" * 40, "repo": {"id": R.RID}}}

        def fake_rest(method, path, token, payload=None, *, allow_next=False):
            def ret(val):
                return (val, False) if allow_next else val
            if path == "/apps/gaslux-independent-owner":
                return ret({"id": 5936940, "slug": "gaslux-independent-owner"})
            if path.startswith("/installation/repositories"):
                return ret({"total_count": 1, "repositories": [{"id": R.RID, "full_name": R.REPO}]})
            if path == "/users/gaslux-independent-owner%5Bbot%5D":
                return ret({"id": 361556198, "login": "gaslux-independent-owner[bot]", "type": "Bot"})
            if path == f"/repos/{R.REPO}/git/ref/heads/main":
                return ret({"object": {"sha": self.base}})
            if path.startswith(f"/repos/{R.REPO}/pulls?state=open"):
                return ret([stale_pr])
            if path == f"/repos/{R.REPO}/pulls/503":
                return ret(stale_pr)
            if path.startswith(f"/repos/{R.REPO}/commits/{self.head}/statuses"):
                return ret([{"id": 500, "context": "gaslux-main/owner-v1", "state": "success",
                             "description": "old", "creator": {"id": 361556198}}])
            if method == "POST" and path == f"/repos/{R.REPO}/statuses/{self.head}":
                posts.append(payload)
                return ret({"id": 9200, **payload, "creator": {"id": 361556198}})
            raise AssertionError((method, path))

        env_owner = {**self.env_safety, "GITHUB_JOB": "independent_main_owner"}
        with patch.object(R, "rest", side_effect=fake_rest):
            rep = R.run_role("owner", "tok", publish=True, env=env_owner)
            self.assertEqual(len(rep["revoked"]), 1)
            self.assertEqual(posts[0]["state"], "failure")
            self.assertEqual(posts[0]["context"], "gaslux-main/owner-v1")


if __name__ == "__main__":
    unittest.main()
