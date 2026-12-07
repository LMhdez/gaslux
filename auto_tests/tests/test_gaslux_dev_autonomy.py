from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import gaslux_dev_autonomy as autonomy  # noqa: E402
from gaslux_dev_reuse_queue import diagnostics_only  # noqa: E402


SOURCE_TASK = ("pr-99-" + "c" * 40, 99, "c" * 40)


class DevAutonomyTests(unittest.TestCase):
    def setUp(self):
        self.base = "a" * 40
        self.head = "b" * 40
        self.pr = {
            "number": 456,
            "created_at": "2026-12-06T20:47:42Z",
            "state": "open",
            "draft": False,
            "mergeable_state": "clean",
            "user": {"id": autonomy.PUBLISHER_ID, "login": autonomy.PUBLISHER_LOGIN, "type": "Bot"},
            "base": {"ref": "dev", "sha": self.base},
            "head": {
                "ref": autonomy.candidate_branch(SOURCE_TASK, self.base),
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

    def run_record(self, workflow, **overrides):
        return {
            "created_at": "2026-12-06T20:47:45Z",
            "event": "pull_request",
            "path": f".github/workflows/{workflow}",
            "repository": {"full_name": autonomy.REPO},
            "head_repository": {"full_name": autonomy.REPO},
            "head_sha": self.head,
            "head_branch": self.pr["head"]["ref"],
            "pull_requests": [],
            "id": 123,
            "run_attempt": 2,
            "status": "completed",
            "conclusion": "success",
            **overrides,
        }

    def test_accepts_exact_pr_run_without_open_pr_association(self):
        workflow, names = next(iter(autonomy.WORKFLOWS.items()))
        jobs = {"total_count": len(names), "jobs": [
            {"name": name, "conclusion": "success"} for name in names
        ]}
        with (
            patch.object(autonomy, "WORKFLOWS", {workflow: names}),
            patch.object(autonomy, "api", side_effect=[{"workflow_runs": [self.run_record(workflow)]}, jobs]) as api,
        ):
            self.assertEqual(autonomy.ci_state(self.pr), "passed")
        api.assert_called_with("GET", "/actions/runs/123/attempts/2/jobs?per_page=100")

    def test_ignores_runs_for_a_fork_wrong_event_workflow_or_stale_pr(self):
        workflow, names = next(iter(autonomy.WORKFLOWS.items()))
        runs = [self.run_record(workflow, **fields) for fields in (
            {"head_repository": {"full_name": "fork/gaslux"}},
            {"event": "workflow_dispatch"},
            {"path": ".github/workflows/unrelated.yml"},
            {"created_at": "2026-12-06T20:45:00Z"},
        )]
        with (
            patch.object(autonomy, "WORKFLOWS", {workflow: names}),
            patch.object(autonomy, "api", return_value={"workflow_runs": runs}) as api,
        ):
            self.assertEqual(autonomy.ci_state(self.pr), "waiting")
        self.assertEqual(api.call_count, 1)

    def test_check_conclusion_cannot_be_substituted_by_skipped_job(self):
        workflow, names = next(iter(autonomy.WORKFLOWS.items()))
        run = self.run_record(workflow)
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
        self.assertEqual(autonomy.remaining_changes(changes, original, {**original, "unrelated": "new"}),
                         ("ready", changes))
        self.assertEqual(autonomy.remaining_changes(changes, original, changes), ("present", {}))
        self.assertEqual(autonomy.remaining_changes(changes, original, {"file": "other"}), ("diverged", {}))

    def test_factory_replays_only_the_missing_reviewed_paths(self):
        a, b = sorted(autonomy.CAPABILITY_SCOPE)
        original = {a: "before-a", b: "before-b"}
        changes = {a: "after-a", b: "after-b"}
        live = {**original, a: "after-a"}
        with (
            patch.object(autonomy, "current_base", return_value=self.base),
            patch.object(autonomy, "tree", return_value=live),
            patch.object(autonomy, "discover", return_value=[(SOURCE_TASK, original, changes)]),
            patch.object(autonomy, "discovery_test_covered", return_value=True),
            patch.object(autonomy, "policy_ready", return_value=True),
            patch.object(autonomy, "pull_requests", return_value=[]),
            patch.object(autonomy, "publish") as publish,
        ):
            autonomy.tick("factory")
        publish.assert_called_once_with(SOURCE_TASK, self.base, {b: "after-b"})

    def test_partial_replay_rejects_conflicting_remaining_path(self):
        original = {"a": "before-a", "b": "before-b", "c": "before-c"}
        changes = {"a": "after-a", "b": "after-b", "c": "after-c"}
        live = {**original, "a": "after-a", "b": "other-b"}
        self.assertEqual(autonomy.remaining_changes(changes, original, live), ("diverged", {}))

    def test_integrator_can_close_superseded_partial_replay(self):
        original = {"a": "before-a", "b": "before-b"}
        changes = {"a": "after-a", "b": "after-b"}
        current = {**self.pr, "review_comments": 0, "comments": 0}
        with (
            patch.object(autonomy, "current_base", return_value="c" * 40),
            patch.object(autonomy, "tree", side_effect=[{**original, "a": "after-a"}, changes]),
            patch.object(autonomy, "exact_candidate", return_value=True) as exact,
            patch.object(autonomy, "api", side_effect=[current, [], {}]) as api,
        ):
            autonomy.close_superseded([self.pr], SOURCE_TASK, changes, original)
        exact.assert_called_once_with(self.head, self.base, {"b": "after-b"})
        api.assert_called_with("PATCH", "/pulls/456", {"state": "closed"})

    def test_completed_queue_reports_reuse_leads_for_each_distribution(self):
        present = {"a": "reviewed"}
        with (
            patch.object(autonomy, "current_base", return_value=self.base),
            patch.object(autonomy, "tree", return_value=present),
            patch.object(autonomy, "discover", return_value=[]),
            patch.object(autonomy, "pull_requests", return_value=[]),
            patch.object(autonomy.upstream_importer, "discover_imports", return_value=[]),
            patch.object(autonomy, "report") as report,
        ):
            autonomy.tick("lifecycle")
        leads = {call.kwargs["distro"]: call.kwargs for call in report.call_args_list
                 if call.kwargs.get("status") == "reuse_leads"}
        self.assertEqual(set(leads), set(autonomy.ROLES))
        self.assertTrue(all(row["external_sources"] and row["historical_prs"] for row in leads.values()))

    def test_dynamic_queue_requires_the_mandatory_fixture_before_publication(self):
        candidate = ("pr-99-" + self.head, 99, self.head)
        patchset = {path: "after" for path in autonomy.CAPABILITY_SCOPE}
        for covered in (False, True):
            with (
                self.subTest(covered=covered),
                patch.object(autonomy, "current_base", return_value=self.base),
                patch.object(autonomy, "tree", return_value={}),
                patch.object(autonomy, "discover", return_value=[(candidate, {}, patchset)]),
                patch.object(autonomy, "pull_requests", return_value=[]),
                patch.object(autonomy, "policy_ready", return_value=True),
                patch.object(autonomy, "discovery_test_covered", return_value=covered),
                patch.object(autonomy.upstream_importer, "discover_imports", return_value=[]),
                patch.object(autonomy, "publish") as publish,
            ):
                autonomy.tick("factory")
            if covered:
                publish.assert_called_once_with(candidate, self.base, patchset)
            else:
                publish.assert_not_called()

    def test_dynamic_scope_preserves_dispatch_and_rejects_privilege_changes(self):
        protected = b"def validate_capabilities():\n    return False\n\n"
        diagnostics = (
            b"\ndef assess_mint_lifecycle(evidence):\n"
            b"    return {'installationAuthorized': False}\n\n"
            b"def match_mint_223_iso_descriptor(candidate):\n    return False\n"
        )
        source = protected + diagnostics
        self.assertTrue(diagnostics_only(source, source))
        self.assertFalse(diagnostics_only(source, source.replace(b"return False", b"return True", 1)))
        self.assertFalse(diagnostics_only(source, source.replace(b"Authorized': False", b"Authorized': True")))
        self.assertFalse(diagnostics_only(source, source + b"\nimport subprocess\n"))

    def test_existing_replay_refs_bound_attempts_for_the_same_source(self):
        task = ("pr-99-" + self.head, 99, self.head)
        refs = [{"ref": "refs/heads/" + autonomy.candidate_branch(task, str(i) * 40),
                 "object": {"sha": self.head}} for i in range(1, autonomy.MAX_REPLAY_BASES + 1)]
        with patch.object(autonomy, "api", return_value=refs) as api:
            self.assertFalse(autonomy.publish(task, self.base, {"test": "after"}))
        api.assert_called_once_with("GET", f"/git/matching-refs/heads/{autonomy.PREFIX}{task[0]}-")

    def test_factory_resolves_diverged_python_conflict_and_publishes(self):
        path = "assets/live/gaslux_q4os_preflight.py"
        original = {path: ("100644", "blob", "1" * 40)}
        changes = {path: ("100644", "blob", "2" * 40)}
        live = {path: ("100644", "blob", "3" * 40)}
        resolved = {path: b"def merged():\n    return 1\n"}
        with (
            patch.object(autonomy, "current_base", return_value=self.base),
            patch.object(autonomy, "tree", return_value=live),
            patch.object(autonomy, "policy_ready", return_value=True),
            patch.object(autonomy, "pull_requests", return_value=[]),
            patch.object(autonomy, "discover", return_value=[(SOURCE_TASK, original, changes)]),
            patch.object(autonomy, "prepare_replay", return_value=("resolved", resolved)),
            patch.object(autonomy, "publish_updates", return_value=True) as pub_updates,
        ):
            autonomy.tick("factory")
        pub_updates.assert_called_once()
        self.assertEqual(pub_updates.call_args.args[3], resolved)

    def test_factory_publishes_ci_repair_and_upstream_import_when_queue_idle(self):
        failed_pr = {
            **self.pr,
            "mergeable_state": "behind",
        }
        repair_plan = {"repairable": True, "applied": ["rebased_onto_live_dev"], "updates": {"a.py": b"ok\n"}}
        with (
            patch.object(autonomy, "current_base", return_value=self.base),
            patch.object(autonomy, "tree", return_value={}),
            patch.object(autonomy, "policy_ready", return_value=True),
            patch.object(autonomy, "pull_requests", return_value=[failed_pr]),
            patch.object(autonomy, "discover", return_value=[]),
            patch.object(autonomy, "_bot_repair_candidates", return_value=[(failed_pr, repair_plan)]),
            patch.object(autonomy, "bind_generated_updates", return_value=repair_plan["updates"]),
            patch.object(autonomy, "publish_updates", return_value=True) as pub_updates,
        ):
            autonomy.tick("factory")
        pub_updates.assert_called_once()
        self.assertEqual(pub_updates.call_args.kwargs["prefix"], autonomy.ci_repair.REPAIR_PREFIX)

        import_item = {
            "id": "import-libertix-arch-helpers-111111111111",
            "source_id": "libertix-arch-helpers",
            "repository": "nixopsec/libertix",
            "commit": "d" * 40,
            "roles": ["cachyos"],
            "license": {"spdx": "GPL-3.0", "path": "LICENSE"},
            "updates": {"assets/live/libertix-arch-family.sh": b"#!/usr/bin/env bash\n"},
        }
        with (
            patch.object(autonomy, "current_base", return_value=self.base),
            patch.object(autonomy, "tree", return_value={}),
            patch.object(autonomy, "policy_ready", return_value=True),
            patch.object(autonomy, "pull_requests", return_value=[]),
            patch.object(autonomy, "discover", return_value=[]),
            patch.object(autonomy, "_bot_repair_candidates", return_value=[]),
            patch.object(autonomy.upstream_importer, "discover_imports", return_value=[import_item]),
            patch.object(autonomy, "bind_generated_updates", return_value=import_item["updates"].copy()),
            patch.object(autonomy.upstream_importer, "license_notice", return_value=("docs/source.txt", b"license")),
            patch.object(autonomy, "publish_updates", return_value=True) as pub_import,
        ):
            autonomy.tick("factory")
        pub_import.assert_called_once()
        self.assertEqual(pub_import.call_args.kwargs["prefix"], autonomy.upstream_importer.IMPORT_PREFIX)

    def test_integrator_requires_an_exact_recomputed_import(self):
        import_pr = {
            **self.pr,
            "number": 470,
            "head": {
                "ref": f"{autonomy.upstream_importer.IMPORT_PREFIX}libertix-arch-{self.base}",
                "sha": self.head,
                "repo": {"full_name": autonomy.REPO},
            },
        }
        plan = {"task_id": "libertix-arch", "prefix": autonomy.upstream_importer.IMPORT_PREFIX,
                "updates_bytes": {"auto_tests/tools/reference.py": b"# example\n"}}
        for plans, matches, admitted in (([], True, False), ([plan], False, False), ([plan], True, True)):
            with (
                self.subTest(plans=bool(plans), matches=matches),
                patch.object(autonomy, "current_base", return_value=self.base),
                patch.object(autonomy, "tree", return_value={}),
                patch.object(autonomy, "policy_ready", return_value=True),
                patch.object(autonomy, "pull_requests", return_value=[import_pr]),
                patch.object(autonomy, "discover", return_value=[]),
                patch.object(autonomy, "update_plans", return_value=plans),
                patch.object(autonomy, "exact_candidate", return_value=matches),
                patch.object(autonomy, "integrate", return_value=True) as integrate,
            ):
                autonomy.tick("integrator")
            if admitted:
                integrate.assert_called_once_with(import_pr, self.base)
            else:
                integrate.assert_not_called()

    def test_resolved_replay_cannot_merge_a_different_delta(self):
        updates = {"assets/live/gaslux_distribution_capabilities.py": b"# expected\n"}
        with (
            patch.object(autonomy, "current_base", return_value=self.base),
            patch.object(autonomy, "tree", return_value={}),
            patch.object(autonomy, "policy_ready", return_value=True),
            patch.object(autonomy, "pull_requests", return_value=[self.pr]),
            patch.object(autonomy, "discover", return_value=[(SOURCE_TASK, {}, {})]),
            patch.object(autonomy, "prepare_replay", return_value=("resolved", updates)),
            patch.object(autonomy, "exact_candidate", return_value=False) as exact,
            patch.object(autonomy, "integrate") as integrate,
        ):
            autonomy.tick("integrator")
        exact.assert_called_once_with(self.head, self.base, autonomy.byte_updates(updates, {}))
        integrate.assert_not_called()

    def test_standalone_historical_fixture_is_registered_without_rewriting_ci(self):
        tool = "auto_tests/tools/fixture_example.py"
        test = "auto_tests/test_fixture_example.py"
        source = {tool: b"def check():\n    return True\n", test: b"import unittest\n"}
        changes = {path: ("100644", "blob", autonomy.upstream_importer.git_blob_sha(raw))
                   for path, raw in source.items()}
        current_ci = b'tests=(\n            auto_tests/tests/test_existing.py\n          )\npython -m pytest "${tests[@]}"\n'
        with (
            patch.object(autonomy, "required_ci_bytes", return_value=(current_ci, ["auto_tests/tests/test_existing.py"])),
            patch.object(autonomy, "_fetch_blob_map", return_value=source),
        ):
            status, updates = autonomy.prepare_replay(changes, {path: None for path in changes}, {})
        self.assertEqual(status, "resolved")
        inserted = f"\n            {test}".encode()
        self.assertEqual(updates[autonomy.DEV_CI].replace(inserted, b"", 1), current_ci)
        self.assertEqual({path: updates[path] for path in source}, source)

    def test_generated_plan_cannot_replace_the_mandatory_ci_command(self):
        tool = "auto_tests/tools/fixture_example.py"
        test = "auto_tests/test_fixture_example.py"
        required = (b'tests=(\n            auto_tests/tests/test_existing.py\n          )\npython -m pytest "${tests[@]}"\n',
                    ["auto_tests/tests/test_existing.py"])
        updates = {tool: b"def check():\n    return True\n", test: b"import unittest\n",
                   autonomy.DEV_CI: required[0].replace(b"-m pytest", b"-m sys")}
        with patch.object(autonomy, "required_ci_bytes", return_value=required):
            self.assertIsNone(autonomy.bind_generated_updates(updates, {}))


if __name__ == "__main__":
    unittest.main()
