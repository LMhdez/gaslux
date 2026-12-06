from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import gaslux_dev_autonomy as autonomy  # noqa: E402


class DevAutonomyTests(unittest.TestCase):
    def setUp(self):
        self.base = "a" * 40
        self.head = "b" * 40
        self.pr = {
            "number": 456,
            "state": "open",
            "draft": False,
            "mergeable_state": "clean",
            "base": {"ref": "dev", "sha": self.base},
            "head": {
                "ref": autonomy.candidate_branch(autonomy.TASKS[0], self.base),
                "sha": self.head,
                "repo": {"full_name": autonomy.REPO},
            },
        }

    def test_merge_uses_exact_candidate_and_server_policy(self):
        with (
            patch.object(autonomy, "ci_state", return_value="passed"),
            patch.object(autonomy, "current_base", return_value=self.base),
            patch.object(autonomy, "policy_ready", return_value=True),
            patch.object(autonomy, "api", side_effect=[self.pr, {"merged": True, "sha": "c" * 40}]) as api,
        ):
            self.assertTrue(autonomy.integrate(self.pr, self.base))
        api.assert_called_with(
            "PUT", "/pulls/456/merge", {"sha": self.head, "merge_method": "merge"}
        )

    def test_red_required_ci_never_calls_merge_api(self):
        with (
            patch.object(autonomy, "ci_state", return_value="failed"),
            patch.object(autonomy, "api") as api,
        ):
            self.assertFalse(autonomy.integrate(self.pr, self.base))
            api.assert_not_called()

    def test_check_conclusion_cannot_be_substituted_by_skipped_job(self):
        workflow, names = next(iter(autonomy.WORKFLOWS.items()))
        run = {
            "head_sha": self.head,
            "head_branch": self.pr["head"]["ref"],
            "pull_requests": [{"number": 456, "base": self.pr["base"]}],
            "id": 123,
            "run_attempt": 2,
            "status": "completed",
            "conclusion": "success",
        }
        jobs = {"total_count": len(names), "jobs": [
            {"name": name, "conclusion": "skipped"} for name in names
        ]}
        with (
            patch.object(autonomy, "WORKFLOWS", {workflow: names}),
            patch.object(autonomy, "api", side_effect=[{"workflow_runs": [run]}, jobs]),
        ):
            self.assertEqual(autonomy.ci_state(self.pr), "failed")

    def test_changed_head_never_calls_merge_api(self):
        fresh = {**self.pr, "head": {**self.pr["head"], "sha": "c" * 40}}
        with (
            patch.object(autonomy, "ci_state", return_value="passed"),
            patch.object(autonomy, "api", return_value=fresh) as api,
        ):
            self.assertFalse(autonomy.integrate(self.pr, self.base))
            api.assert_called_once_with("GET", "/pulls/456")

    def test_recipe_resumes_after_unrelated_base_change(self):
        original = {"file": "preimage"}
        changes = {"file": "postimage"}
        self.assertEqual(autonomy.state(changes, original, {**original, "unrelated": "new"}), "ready")
        self.assertEqual(autonomy.state(changes, original, changes), "present")
        self.assertEqual(autonomy.state(changes, original, {"file": "other"}), "diverged")


if __name__ == "__main__":
    unittest.main()
