from pathlib import Path
import sys
import tempfile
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

    def test_parallel_lanes_are_bounded_disjoint_and_share_one_cloud_budget(self):
        def gap(name, target):
            return {"id": name, "target_path": target, "test_path": name + ".py"}

        gaps = [gap("one", "a.py"), gap("overlap", "a.py"), gap("published", "b.py"),
                gap("two", "c.py"), gap("three", "d.py"), gap("four", "e.py"),
                gap("invalid/id", "z.py")]
        lanes = autonomy.select_generation_lanes(
            gaps, published=lambda name: name == "published", run_number="0")
        self.assertEqual(lanes, [
            {"gap": "one", "lane": 0, "cloud": True},
            {"gap": "two", "lane": 1, "cloud": False},
            {"gap": "three", "lane": 2, "cloud": False},
        ])
        rotated = autonomy.select_generation_lanes(
            gaps, published=lambda name: False, run_number="5")
        self.assertEqual(rotated[0], {"gap": "four", "lane": 0, "cloud": True})
        self.assertEqual(autonomy.select_generation_lanes(
            gaps, published=lambda name: True, run_number="0"), [])

    def test_parallel_artifacts_are_bounded_and_publisher_accepts_only_one(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for lane in (0, 1, 2, 3):
                parent = root / f"gaslux-dev-general-candidate-{lane}"
                parent.mkdir()
                (parent / "gen-candidate.json").write_text("{}", encoding="utf-8")
            paths = autonomy.generation_artifacts(root)
            self.assertEqual(len(paths), 3)
            plan = {"prefix": autonomy.GEN_PREFIX, "task_id": "test-task",
                    "source_sha": self.head, "updates_bytes": {},
                    "commit_msg": "test", "title": "test", "body": "test"}
            with (
                patch.object(autonomy, "current_base", return_value=self.base),
                patch.object(autonomy, "tree", return_value={}),
                patch.object(autonomy, "policy_ready", return_value=True),
                patch.object(autonomy, "pull_requests", return_value=[]),
                patch.object(autonomy, "load_and_validate_candidate",
                             side_effect=[ValueError("invalid"), plan]) as validate,
                patch.object(autonomy, "publish_updates", return_value=True) as publish,
            ):
                autonomy.tick("factory", candidate_dir=root, generated_only=True)
            self.assertEqual(validate.call_count, 2)
            publish.assert_called_once_with(base=self.base, live={}, **plan)

            paths[0].unlink()
            paths[0].symlink_to(paths[1])
            paths[2].write_bytes(b"x" * (4 * 1024 * 1024 + 1))
            self.assertEqual(autonomy.generation_artifacts(root), [paths[1]])

    def test_generation_aborts_when_planned_base_changes(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            with (
                patch.object(autonomy, "current_base", return_value=self.head),
                patch.object(autonomy, "tree") as tree,
                self.assertRaisesRegex(ValueError, "Generation base changed"),
            ):
                autonomy.generate_candidate_artifact(
                    root / "candidate.json", binary=root / "opencode", repo=root,
                    mode="local", evidence=root / "evidence.json", expected_base=self.base)
            tree.assert_not_called()
            self.assertFalse((root / "candidate.json").exists())

    def test_ci_wakeup_lifecycle_does_not_repeat_integrator_inventory(self):
        with (
            patch.dict(autonomy.os.environ, {"GITHUB_EVENT_NAME": "workflow_run"}),
            patch.object(autonomy, "api") as api,
            patch.object(autonomy, "report") as report,
        ):
            autonomy.tick("lifecycle")
        api.assert_not_called()
        report.assert_called_once_with(status="lifecycle_inventory_deferred_to_integrator")

    def test_generated_cycle_inventories_without_replaying_unadmitted_history(self):
        for role in ("factory", "integrator"):
            with (
                self.subTest(role=role),
                patch.object(autonomy, "current_base", return_value=self.base),
                patch.object(autonomy, "tree", return_value={}),
                patch.object(autonomy, "policy_ready", return_value=True),
                patch.object(autonomy, "pull_requests", return_value=[]) as inventory,
                patch.object(autonomy, "discover") as history,
            ):
                autonomy.tick(role, generated_only=True)
                inventory.assert_called_once_with()
                history.assert_not_called()

    def test_factory_blocks_new_artifacts_for_direct_and_stacked_backlog(self):
        for target in ("dev", "feature/historical-parent"):
            with (
                self.subTest(target=target),
                patch.object(autonomy, "current_base", return_value=self.base),
                patch.object(autonomy, "tree", return_value={}),
                patch.object(autonomy, "policy_ready", return_value=True),
                patch.object(autonomy, "pull_requests",
                             return_value=[{**self.pr, "draft": True,
                                            "base": {"ref": target, "sha": self.base}}]) as inventory,
                patch.object(autonomy, "load_and_validate_candidate") as validate,
                patch.object(autonomy, "publish_updates") as publish,
                patch.object(autonomy, "discover") as history,
                patch.object(autonomy, "recover_backlog") as recover,
                patch.object(autonomy, "report") as report,
            ):
                autonomy.tick("factory", candidate_path="stale.json", generated_only=True)
                inventory.assert_called_once_with()
                recover.assert_called_once()
                validate.assert_not_called()
                publish.assert_not_called()
                history.assert_not_called()
                report.assert_called_once_with(status="backlog_first", open_count=1,
                                               oldest=456, prs=[456], new_feature_publication=False)

    def test_backlog_order_includes_stacks_and_excludes_main_infrastructure(self):
        rows = [
            {**self.pr, "number": 20, "base": {"ref": "dev"}},
            {**self.pr, "number": 1, "base": {"ref": "main"}},
            {**self.pr, "number": 10, "base": {"ref": "feature/old"}},
        ]
        self.assertEqual([pr["number"] for pr in autonomy.pending_dev_backlog(rows)], [10, 20])
        self.assertEqual(autonomy.pending_dev_backlog(rows[1:2]), [])

    def test_backlog_report_retains_only_structured_recovery_events(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "evidence" / "backlog.jsonl"
            with patch.dict(autonomy.os.environ, {"GASLUX_BACKLOG_REPORT": str(path)}):
                autonomy.report(status="irrelevant", text="untrusted log data")
                autonomy.report(status="backlog_failure_investigation", pr=456,
                                head=self.head, diagnosis="unclassified")
            self.assertEqual(autonomy.json.loads(path.read_text()), {
                "status": "backlog_failure_investigation", "pr": 456,
                "head": self.head, "diagnosis": "unclassified"})

    def test_historical_pending_delta_never_omits_unique_workflow_or_conflict(self):
        old = ("100644", "blob", "c" * 40)
        new = ("100644", "blob", "d" * 40)
        workflow = ".github/workflows/historical.yml"
        changes = {workflow: new, "auto_tests/tools/example.py": new}
        original = {workflow: old}
        self.assertEqual(autonomy.historical_pending_delta(original, changes, original), changes)
        self.assertEqual(autonomy.historical_pending_delta(original, changes, {workflow: new}),
                         {"auto_tests/tools/example.py": new})
        self.assertIsNone(autonomy.historical_pending_delta(
            original, changes, {workflow: ("100755", "blob", "d" * 40)}))

    def test_compatible_backlog_delta_refuses_conflicting_preimages(self):
        old_base, old_head = "c" * 40, "d" * 40
        entry = ("100644", "blob", "e" * 40)
        changed = ("100644", "blob", "f" * 40)
        path = "auto_tests/tests/test_example.py"
        original = {"LICENSE": entry}
        before = {**original, path: changed}
        for live, expected in (({**original, "docs/extra.md": entry}, {path: changed}),
                               ({**original, path: entry}, None),
                               ({"LICENSE": changed}, None)):
            with (
                self.subTest(live=live),
                patch.object(autonomy, "backlog_ancestor", return_value=True),
                patch.object(autonomy, "tree", side_effect={
                    old_base: original, old_head: before, self.base: live}.__getitem__),
            ):
                self.assertEqual(autonomy.compatible_backlog_delta(old_base, old_head, self.base),
                                 expected)

    def test_backlog_advance_proof_checks_entire_tree_and_exact_parents(self):
        old_base, old_head = "c" * 40, "d" * 40
        path = "auto_tests/tests/test_example.py"
        entry = ("100644", "blob", "e" * 40)
        changes = {path: entry}
        base_tree = {"LICENSE": entry, "docs/extra.md": entry}
        for parents, head_tree, expected in (
            ([old_head, self.base], {**base_tree, **changes}, True),
            ([old_head, self.base], {**base_tree, **changes, "docs/unique.md": entry}, False),
            ([self.base, old_head], {**base_tree, **changes}, False),
        ):
            def get(method, route, **kwargs):
                sha = route.rsplit("/", 1)[-1]
                return {"parents": [{"sha": s} for s in
                        (parents if sha == self.head else [old_base])]}

            with (
                self.subTest(parents=parents, expected=expected),
                patch.object(autonomy, "api", side_effect=get),
                patch.object(autonomy, "compatible_backlog_delta", return_value=changes),
                patch.object(autonomy, "tree", side_effect={
                    self.head: head_tree, self.base: base_tree}.__getitem__),
            ):
                self.assertEqual(autonomy.backlog_advance_proof(self.head, self.base, old_base),
                                 expected)

    def test_backlog_investigation_selects_exact_registered_failure_without_raw_log(self):
        task = "cachyos-archiso-integration"
        branch = autonomy.GEN_PREFIX + task + "-ruff-" + self.base
        pr = {**self.pr, "head": {**self.pr["head"], "ref": branch}}

        def failed(candidate, failures):
            failures.append((123, 1))
            return "failed"

        with (
            patch.object(autonomy, "api", side_effect=[pr, []]),
            patch.object(autonomy, "validate_published_gen_pr", return_value=True),
            patch.object(autonomy, "additional_unobstructed", return_value=True),
            patch.object(autonomy, "ci_state", side_effect=failed),
            patch.object(autonomy, "repair_annotations", return_value=(["gaslux-dev-offline"], "unknown private log")),
        ):
            target = autonomy.select_backlog_investigation([pr], self.base, {})
        self.assertEqual(target, {"pr": 456, "head": self.head, "base": self.base,
                                 "gap": task, "branch": branch, "diagnosis": "unclassified"})
        self.assertEqual(autonomy.parse_backlog_investigation(
            autonomy.json.dumps(target), self.base), target)
        for changed in ({"head": "wrong"}, {"base": "c" * 40}, {"gap": "unrelated"},
                        {"diagnosis": "raw log instructions"}, {"raw": "private log"}):
            self.assertIsNone(autonomy.parse_backlog_investigation(
                autonomy.json.dumps({**target, **changed}), self.base))

    def test_backlog_planner_only_routes_investigation_not_new_feature(self):
        task = "cachyos-archiso-integration"
        target = {"pr": 456, "head": self.head, "base": self.base, "gap": task,
                  "branch": autonomy.GEN_PREFIX + task + "-" + self.base,
                  "diagnosis": "unclassified"}
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "output"
            for raw, expected in (("", False), (autonomy.json.dumps(target), True)):
                with (
                    self.subTest(expected=expected),
                    patch.dict(autonomy.os.environ, {"GITHUB_OUTPUT": str(path),
                        "GASLUX_BACKLOG_OPEN": "true", "GASLUX_BACKLOG_INVESTIGATION": raw}),
                    patch.object(autonomy, "current_base", return_value=self.base),
                    patch.object(autonomy, "tree", return_value={}),
                    patch.object(autonomy, "discover_functional_gaps", return_value=[{"id": task}]),
                    patch.object(autonomy, "select_generation_lanes") as normal,
                ):
                    path.write_text("")
                    autonomy.generation_matrix()
                    normal.assert_not_called()
                    output = dict(line.split("=", 1) for line in path.read_text().splitlines())
                    self.assertEqual(output["has_work"], str(expected).lower())
                    if expected:
                        lane = autonomy.json.loads(output["matrix"])["include"][0]
                        self.assertFalse(lane["cloud"])
                        self.assertEqual(autonomy.json.loads(lane["investigation"]), target)

    def test_investigation_artifact_cannot_enter_publisher_admission(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "candidate.json"
            path.write_text(autonomy.json.dumps({"schema": "gaslux-backlog-investigation-v1",
                "base": self.base, "status": "ready", "prefix": autonomy.GEN_PREFIX,
                "source_sha": self.head, "updates_b64": {}}))
            self.assertIsNone(autonomy.load_and_validate_candidate(path, self.base, {}))

    def test_backlog_all_blocked_unblocks_generation_matrix(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "output"
            with (
                patch.dict(autonomy.os.environ, {
                    "GITHUB_OUTPUT": str(path),
                    "GASLUX_BACKLOG_OPEN": "true",
                    "GASLUX_BACKLOG_INVESTIGATION": "",
                    "GASLUX_BACKLOG_ALL_BLOCKED": "true",
                }),
                patch.object(autonomy, "current_base", return_value=self.base),
                patch.object(autonomy, "tree", return_value={}),
                patch.object(autonomy, "discover_functional_gaps", return_value=[{"id": "observer-collector-integration"}]),
                patch.object(autonomy, "select_generation_lanes", return_value=[{"gap": "observer-collector-integration", "lane": 0, "cloud": False}]) as normal,
            ):
                autonomy.generation_matrix()
                normal.assert_called_once()
                output = dict(line.split("=", 1) for line in path.read_text().splitlines())
                self.assertEqual(output["has_work"], "true")

    def test_backlog_all_blocked_allows_factory_to_publish_candidate(self):
        plan = {"prefix": autonomy.GEN_PREFIX, "task_id": "observer-collector-integration", "updates_bytes": {}}
        with (
            patch.dict(autonomy.os.environ, {"GASLUX_BACKLOG_ALL_BLOCKED": "true"}),
            patch.object(autonomy, "current_base", return_value=self.base),
            patch.object(autonomy, "tree", return_value={}),
            patch.object(autonomy, "policy_ready", return_value=True),
            patch.object(autonomy, "pull_requests",
                         return_value=[{**self.pr, "draft": True, "base": {"ref": "dev", "sha": self.base}}]),
            patch.object(autonomy, "recover_backlog", return_value=False) as recover,
            patch.object(autonomy, "load_and_validate_candidate", return_value=plan) as validate,
            patch.object(autonomy, "publish_updates", return_value=True) as publish,
            patch.object(autonomy, "report"),
        ):
            autonomy.tick("factory", candidate_path="cand.json", generated_only=True)
            recover.assert_called_once()
            validate.assert_called_once()
            publish.assert_called_once()

    def test_discover_functional_gaps_covers_remaining_distros_hop_and_observer(self):
        live = {
            "assets/live/gaslux_hop_shrink_adapter.py": ("100644", "blob", "1" * 40),
            "assets/live/gaslux_cachyos_archiso_adapter.py": ("100644", "blob", "2" * 40),
            "assets/live/gaslux_q4os_calamares_adapter.py": ("100644", "blob", "3" * 40),
            "assets/live/gaslux_mint_live_adapter.py": ("100644", "blob", "4" * 40),
        }
        gap_ids = {g["id"] for g in autonomy.discover_functional_gaps(live)}
        for expected in (
            "zorin-live-installer-integration",
            "popos-boot-integration",
            "bazzite-rollback-integration",
            "hop-installer-integration",
            "observer-collector-integration",
        ):
            self.assertIn(expected, gap_ids)

    def test_general_python_scope_allows_safe_multifile_and_rejects_unsafe(self):
        entry = ("100644", "blob", "a" * 40)
        safe_changes = {
            "assets/live/gaslux_zorin_live_adapter.py": entry,
            "assets/live/gaslux_distribution_capabilities.py": entry,
            "auto_tests/tests/test_zorin_live_adapter.py": entry,
        }
        safe_sources = {
            "assets/live/gaslux_zorin_live_adapter.py": b"import re\n\ndef ok(x):\n    return bool(re.match(r'a', x))\n",
            "assets/live/gaslux_distribution_capabilities.py": b"VALUE = 1\n",
            "auto_tests/tests/test_zorin_live_adapter.py": b"import unittest\n\nclass T(unittest.TestCase):\n    pass\n",
        }
        self.assertTrue(autonomy.general_python_scope(safe_changes, safe_sources))
        # Reject forbidden import
        bad_import = dict(safe_sources)
        bad_import["assets/live/gaslux_zorin_live_adapter.py"] = b"import subprocess\n"
        self.assertFalse(autonomy.general_python_scope(safe_changes, bad_import))
        # Reject /dev/ path literal
        bad_dev = dict(safe_sources)
        bad_dev["assets/live/gaslux_zorin_live_adapter.py"] = b"DEV = '/dev/sda'\n"
        self.assertFalse(autonomy.general_python_scope(safe_changes, bad_dev))
        # Reject open() call
        bad_open = dict(safe_sources)
        bad_open["assets/live/gaslux_zorin_live_adapter.py"] = b"open('x')\n"
        self.assertFalse(autonomy.general_python_scope(safe_changes, bad_open))
        # Reject missing test file
        no_test = {k: v for k, v in safe_changes.items() if k.startswith("assets/")}
        no_test_src = {k: v for k, v in safe_sources.items() if k.startswith("assets/")}
        self.assertFalse(autonomy.general_python_scope(no_test, no_test_src))

    def test_replay_recovery_follows_all_intermediate_dependencies(self):
        owner = {"id": autonomy.OWNER_ID}
        root = {**self.pr, "number": 123, "user": owner,
                "head": {**self.pr["head"], "ref": "feature/root", "sha": "c" * 40}}
        middle = {**self.pr, "number": 124, "user": owner,
                  "head": {**self.pr["head"], "ref": "feature/middle", "sha": "d" * 40},
                  "base": {"ref": "feature/root", "sha": "c" * 40}}
        source = {**self.pr, "number": 125, "user": owner,
                  "head": {**self.pr["head"], "ref": "feature/source", "sha": "e" * 40},
                  "base": {"ref": "feature/middle", "sha": "d" * 40}}
        replay = {**self.pr, "head": {**self.pr["head"],
                  "ref": autonomy.PREFIX + "pr-125-" + "e" * 40 + "-" + self.base}}
        rows = [replay, source, middle, root]
        with patch.object(autonomy, "backlog_batch", return_value=[replay]):
            self.assertEqual(autonomy.backlog_recovery_order(rows), [root, middle, source, replay])

    def test_same_source_replay_blocks_parallel_publication_across_bases(self):
        source_head = "e" * 40
        previous = {**self.pr, "head": {**self.pr["head"],
                    "ref": autonomy.PREFIX + "pr-125-" + source_head + "-" + "c" * 40}}
        self.assertEqual(autonomy.existing_source_replay([previous], 125, source_head), previous)
        self.assertIsNone(autonomy.existing_source_replay([previous], 125, "f" * 40))
        self.assertIsNone(autonomy.existing_source_replay([{**previous, "state": "closed"}],
                                                         125, source_head))

    def test_dependency_recovery_prioritizes_exact_root_not_drifted_parent(self):
        parent = {**self.pr, "number": 123,
                  "head": {**self.pr["head"], "ref": "feature/parent", "sha": "c" * 40}}
        child = {**self.pr, "base": {"ref": "feature/parent", "sha": "c" * 40}}
        with patch.object(autonomy, "backlog_batch", return_value=[child]):
            self.assertEqual(autonomy.backlog_recovery_order([parent, child]), [parent, child])
            stale = {**parent, "head": {**parent["head"], "sha": "d" * 40}}
            self.assertEqual(autonomy.backlog_recovery_order([stale, child]), [child])

    def test_duplicate_identity_requires_full_tree_and_exact_single_parent(self):
        pr = {**self.pr, "base": {**self.pr["base"], "repo": {"full_name": autonomy.REPO}}}
        commit = {"parents": [{"sha": self.base}], "tree": {"sha": "c" * 40}}
        with patch.object(autonomy, "api", return_value=commit):
            self.assertEqual(autonomy.duplicate_replay_identity(pr), (self.base, self.base, "c" * 40))
        with patch.object(autonomy, "api", return_value={**commit, "parents": []}):
            self.assertIsNone(autonomy.duplicate_replay_identity(pr))

    def test_duplicate_closure_preserves_canonical_and_dependents(self):
        a = {**self.pr, "number": 455, "comments": 0, "review_comments": 0,
             "head": {**self.pr["head"], "ref": "bot/gaslux-reuse-original"}}
        b = {**self.pr, "comments": 0, "review_comments": 0,
             "head": {**self.pr["head"], "ref": "bot/gaslux-repair-copy", "sha": "d" * 40}}
        child = {**self.pr, "number": 457, "base": {"ref": b["head"]["ref"]}}
        identity = (self.base, self.base, "c" * 40)
        for inventory, accepted in (([a, b, child], False), ([a, b], True)):
            result = {**b, "state": "closed", "merged": False}
            with (
                self.subTest(accepted=accepted),
                patch.object(autonomy, "duplicate_replay_identity", return_value=identity),
                patch.object(autonomy, "api", side_effect=[a, b, [], []]) as api,
                patch.object(autonomy, "recommend_backlog_closure") as recommend,
                patch.object(autonomy, "additional_unobstructed", return_value=True),
                patch.object(autonomy, "pull_requests", return_value=inventory),
                patch.object(autonomy, "current_base", return_value=self.base),
            ):
                self.assertFalse(autonomy.close_exact_backlog_duplicate([a, b], self.base))
                self.assertEqual(sum(c.args[0] != "GET" for c in api.call_args_list), 0)
                self.assertEqual(recommend.call_count, int(accepted))

    def test_registered_test_repair_preserves_all_assertions_and_rebinds_only_helper_import(self):
        row = autonomy.functional.SPECS["cachyos-archiso-integration"]
        helper = row["helper"]
        raw = ("import unittest\nfrom gaslux_wrong_module import " + helper
               + "\nclass T(unittest.TestCase):\n    def test_ok(self):\n        self.assertEqual("
               + helper + "({}), 1)  \n").encode()
        fixed = autonomy.registered_test_repair_bytes(row, raw)
        self.assertEqual(fixed, raw.replace(b"gaslux_wrong_module",
                        Path(row["adapter"]).stem.encode()).replace(b"  \n", b"\n"))
        self.assertIsNone(autonomy.registered_test_repair_bytes(row, fixed))
        self.assertIsNone(autonomy.registered_test_repair_bytes(row, raw.replace(
            b"gaslux_wrong_module", b"unrelated")))

    def test_exact_registered_repair_cannot_change_product_or_assertions(self):
        row = autonomy.functional.SPECS["cachyos-archiso-integration"]
        old_head, new_head = "c" * 40, "d" * 40
        raw = ("from gaslux_wrong_module import " + row["helper"] + "\n").encode()
        fixed = autonomy.registered_test_repair_bytes(row, raw)
        entry = ("100644", "blob", autonomy.upstream_importer.git_blob_sha(raw))
        good = ("100644", "blob", autonomy.upstream_importer.git_blob_sha(fixed))
        for after, accepted in (
            ({row["test"]: good}, True),
            ({row["test"]: good, row["adapter"]: good}, False),
            ({row["test"]: entry}, False),
        ):
            with (
                self.subTest(accepted=accepted, after=after),
                patch.object(autonomy, "api", return_value={"parents": [{"sha": self.base}]}),
                patch.object(autonomy, "tree", side_effect=[{row["test"]: entry}, after]),
                patch.object(autonomy, "generated_tree_scope", return_value=True),
                patch.object(autonomy, "_fetch_blob_map", return_value={row["test"]: raw}),
            ):
                self.assertEqual(autonomy.exact_registered_test_repair(
                    row, old_head, new_head, self.base, {}, autonomy.GEN_PREFIX + row["task"]), accepted)

    def test_repair_plan_with_identical_tree_is_not_published(self):
        raw = {"auto_tests/tests/test_example.py": b"import unittest\n"}
        plan = {"updates": raw, "applied": ["missing_test_registration"]}
        with (
            patch.object(autonomy, "_bot_repair_candidates", return_value=[(self.pr, plan)]),
            patch.object(autonomy, "bind_generated_updates", return_value=raw),
            patch.object(autonomy, "tree", return_value=autonomy.byte_updates(raw, {})),
            patch.object(autonomy.upstream_importer, "discover_imports", return_value=[]),
        ):
            self.assertEqual(list(autonomy.update_plans([self.pr], self.base, {}, scan_deltas=False)), [])

    def test_backlog_snapshot_counts_foreign_pr_without_admitting_it(self):
        foreign = {**self.pr, "number": 123,
                   "head": {**self.pr["head"], "repo": {"full_name": "other/repo"}}}
        self.assertEqual(autonomy.backlog_snapshot([self.pr, foreign]),
                         {"all": [123, 456], "product": [456]})

    def test_ci_wakeup_integrator_emits_start_snapshot_before_action(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "output"
            sink = []
            with (
                patch.dict(autonomy.os.environ, {"GITHUB_EVENT_NAME": "workflow_run",
                                                 "GITHUB_OUTPUT": str(path)}),
                patch.object(autonomy, "current_base", return_value=self.base),
                patch.object(autonomy, "tree", return_value={}),
                patch.object(autonomy, "policy_ready", return_value=True),
                patch.object(autonomy, "pull_requests", return_value=[]),
                patch.object(autonomy, "close_superseded_generated"),
            ):
                autonomy.tick("integrator", generated_only=True, snapshot_sink=sink)
            self.assertEqual(sink, [{"all": [], "product": []}])
            self.assertEqual(path.read_text(), 'backlog_snapshot={"all":[],"product":[]}\n')

    def test_replay_audit_covers_every_path_including_unlanded_workflow(self):
        old = "c" * 40
        entry = ("100644", "blob", "d" * 40)
        changed = ("100644", "blob", "e" * 40)
        pr = {**self.pr, "head": {**self.pr["head"],
                "ref": autonomy.PREFIX + "pr-123-" + self.head + "-" + old}}
        workflow = autonomy.DEV_CI
        test = "auto_tests/test_example.py"
        original = {workflow: entry}
        proposed = {workflow: changed, test: entry}
        live = {workflow: entry, test: entry}
        with (
            patch.object(autonomy, "backlog_ancestor", return_value=True),
            patch.object(autonomy, "api", return_value={"parents": [{"sha": old}]}),
            patch.object(autonomy, "tree", side_effect={old: original, self.head: proposed}.__getitem__),
        ):
            evidence = autonomy.replay_audit(pr, self.base, live)
        self.assertFalse(evidence["all_present"])
        self.assertEqual(evidence["paths"], [{"path": workflow, "state": "pending"},
                                             {"path": test, "state": "present"}])
        with (
            patch.object(autonomy, "replay_audit", return_value=evidence),
            patch.object(autonomy, "api") as api,
        ):
            self.assertFalse(autonomy.reconcile_landed_backlog([pr], self.base, live))
            api.assert_not_called()

    def test_landed_replay_closure_requires_exact_current_evidence_and_no_dependents(self):
        pr = {**self.pr, "comments": 0, "review_comments": 0}
        evidence = {"pr": pr["number"], "head": self.head, "origin": self.base,
                    "base": self.base, "paths": [{"path": "docs/x.md", "state": "present"}],
                    "all_present": True, "authorization": "evidence_only"}
        child = {**pr, "number": 123, "base": {"ref": pr["head"]["ref"]},
                 "head": {**pr["head"], "repo": {"full_name": "other/repo"}}}
        for inventory, accepted in (([pr, child], False), ([pr], True)):
            with (
                self.subTest(accepted=accepted),
                patch.object(autonomy, "replay_audit", return_value=evidence),
                patch.object(autonomy, "additional_unobstructed", return_value=True),
                patch.object(autonomy, "current_base", return_value=self.base),
                patch.object(autonomy, "pull_requests", return_value=inventory),
                patch.object(autonomy, "api", side_effect=[pr, []]) as api,
                patch.object(autonomy, "recommend_backlog_closure") as recommend,
            ):
                self.assertFalse(autonomy.reconcile_landed_backlog([pr], self.base, {}))
                self.assertEqual(sum(call.args[0] != "GET" for call in api.call_args_list), 0)
                self.assertEqual(recommend.call_count, int(accepted))

    def test_native_ref_preflight_denies_all_results_and_never_mutates(self):
        branch = autonomy.GEN_PREFIX + "candidate-" + self.base
        for rules, verdict in (([{"type": "update"}], "native_update_restricted"),
                               ([], "native_update_authority_unproven"),
                               ([{}], "native_rules_unverified"),
                               (RuntimeError("403"), "native_rules_unverified")):
            with (
                self.subTest(verdict=verdict),
                patch.object(autonomy, "api", side_effect=[rules]) as api,
                patch.object(autonomy, "report") as report,
            ):
                pr = {**self.pr, "head": {**self.pr["head"], "ref": branch}}
                self.assertFalse(autonomy.immutable_recovery_recommendation(
                    pr, self.base, "base_advance", {"docs/example.md": ("100644", "blob", self.head)}))
                api.assert_called_once_with("GET", "/rules/branches/" + branch.replace("/", "%2F"), cache=False)
                self.assertEqual(report.call_args_list[0].kwargs["verdict"], verdict)
                self.assertFalse(report.call_args_list[0].kwargs["existing_ref_update_authorized"])
                self.assertFalse(report.call_args_list[1].kwargs["publication_authorized"])
                self.assertTrue(report.call_args_list[1].kwargs["original_preserved"])

    def test_closure_observation_drift_ambiguous_and_completed_external_close(self):
        pr = {**self.pr, "comments": 0, "review_comments": 0, "state": "open"}
        exact_closed = {**pr, "state": "closed", "merged": False}
        for row, reviews, dependents, expected in (
            (pr, [], [], "open_review_only"),
            ({**pr, "head": {**pr["head"], "sha": "a" * 40}}, [], [], "observed_drift"),
            ({**pr, "comments": 1}, [], [], "observed_drift"),
            (pr, [{"state": "CHANGES_REQUESTED"}], [], "observed_drift"),
            (pr, [], [{"base": {"ref": pr["head"]["ref"]}}], "observed_drift"),
            (RuntimeError("ambiguous response"), [], [], "ambiguous_readback"),
            (exact_closed, [], [], "observed_closed_exact"),
            ({**exact_closed, "merged": True}, [], [], "observed_drift"),
        ):
            with (
                self.subTest(expected=expected),
                patch.object(autonomy, "api", side_effect=[row, reviews]) as api,
                patch.object(autonomy, "current_base", return_value=self.base),
                patch.object(autonomy, "pull_requests", return_value=dependents),
                patch.object(autonomy, "additional_unobstructed", return_value=True),
                patch.object(autonomy, "report") as report,
            ):
                self.assertFalse(autonomy.recommend_backlog_closure(pr, self.base, "landed_replay"))
                self.assertTrue(all(c.args[0] == "GET" for c in api.call_args_list))
                self.assertEqual(report.call_args_list[0].kwargs["observation"], expected)
                self.assertFalse(report.call_args_list[0].kwargs["mutation_attempted"])
                self.assertEqual(report.call_count, 2 if expected == "open_review_only" else 1)

    def test_registered_repair_planner_never_writes_existing_ref_or_creates_pr(self):
        row = autonomy.functional.SPECS["cachyos-archiso-integration"]
        branch = autonomy.GEN_PREFIX + row["task"] + "-ruff-" + self.base
        pr = {**self.pr, "head": {**self.pr["head"], "ref": branch}}
        old = b"from gaslux_wrong_module import " + row["helper"].encode() + b"\n"
        fixed = autonomy.registered_test_repair_bytes(row, old)
        self.assertIsNotNone(fixed)
        path = row["test"]
        previous = {path: ("100644", "blob", autonomy.upstream_importer.git_blob_sha(old))}
        with (
            patch.object(autonomy, "api", side_effect=[
                {"parents": [{"sha": self.base}]}, pr, [], [{"type": "update"}]]) as api,
            patch.object(autonomy, "validate_published_gen_pr", return_value=True),
            patch.object(autonomy, "ci_state", return_value="failed"),
            patch.object(autonomy, "tree", return_value=previous),
            patch.object(autonomy, "_fetch_blob_map", return_value={path: old}),
            patch.object(autonomy, "additional_unobstructed", return_value=True),
            patch.object(autonomy, "pull_requests", return_value=[pr]),
            patch.object(autonomy, "current_base", return_value=self.base),
            patch.object(autonomy, "report") as report,
        ):
            self.assertFalse(autonomy.repair_registered_backlog_candidate(pr, self.base, {}))
            self.assertEqual(len(api.call_args_list), 4)
            self.assertTrue(all(c.args[0] == "GET" for c in api.call_args_list))
            event = report.call_args_list[-1].kwargs
            self.assertEqual(event["status"], "backlog_immutable_recovery_review_required")
            self.assertEqual(event["expected_delta"][path][2], autonomy.upstream_importer.git_blob_sha(fixed))
            self.assertFalse(event["publication_authorized"])

    def test_base_advance_planner_never_writes_existing_ref_or_creates_pr(self):
        row = autonomy.functional.SPECS["cachyos-archiso-integration"]
        previous_base = "c" * 40
        branch = autonomy.GEN_PREFIX + row["task"] + "-ruff-" + previous_base
        pr = {**self.pr, "head": {**self.pr["head"], "ref": branch}}
        changes = {row["test"]: ("100644", "blob", self.head)}
        with (
            patch.object(autonomy, "api", side_effect=[
                {"parents": [{"sha": previous_base}]}, pr, [], [{"type": "update"}]]) as api,
            patch.object(autonomy, "backlog_advance_proof", return_value=True),
            patch.object(autonomy, "compatible_backlog_delta", return_value=changes),
            patch.object(autonomy, "_fetch_blob_map", return_value={row["test"]: b"test"}),
            patch.object(autonomy, "generated_tree_scope", return_value=True),
            patch.object(autonomy, "tree", return_value={}),
            patch.object(autonomy, "registered_scope", return_value=True),
            patch.object(autonomy, "bind_generated_updates", return_value={row["test"]: b"test"}),
            patch.object(autonomy, "required_ci_bytes", return_value=(b"ci", [])),
            patch.object(autonomy, "additional_unobstructed", return_value=True),
            patch.object(autonomy, "pull_requests", return_value=[pr]),
            patch.object(autonomy, "current_base", return_value=self.base),
            patch.object(autonomy, "report") as report,
        ):
            self.assertFalse(autonomy.advance_backlog_candidate(pr, self.base, {}, [pr]))
            self.assertEqual(len(api.call_args_list), 4)
            self.assertTrue(all(c.args[0] == "GET" for c in api.call_args_list))
            event = report.call_args_list[-1].kwargs
            self.assertEqual(event["expected_delta"], changes)
            self.assertFalse(event["publication_authorized"])

    def test_generated_recovery_cannot_expand_single_parent_admission(self):
        branch = autonomy.GEN_PREFIX + "cachyos-archiso-integration-" + self.base
        for parents in ([{"sha": "c" * 40}], [{"sha": self.head}, {"sha": self.base}]):
            with (
                patch.object(autonomy, "api", return_value={"parents": parents}),
                patch.object(autonomy, "generated_tree_scope") as scope,
            ):
                self.assertFalse(autonomy.generated_commit_scope(branch, self.head, self.base, {}))
                scope.assert_not_called()

    def test_backlog_exit_evidence_separates_merge_closure_and_reopen(self):
        rows = [{"number": 1, "state": "closed", "merged": True, "merge_commit_sha": self.head},
                {"number": 2, "state": "closed", "merged": False},
                {"number": 3, "state": "open", "merged": False},
                {"number": 4, "state": "closed", "merged": True},
                RuntimeError("unavailable")]
        with patch.object(autonomy, "api", side_effect=rows):
            self.assertEqual(autonomy.backlog_exit_evidence([1, 2, 3, 4, 5]), {
                "merged": [1], "closed_without_merge": [2], "reopened_or_unknown": [3, 4, 5]})

    def test_backlog_delta_distinguishes_new_from_removed(self):
        before = {"all": [1, 2, 3], "product": [1, 2]}
        after = {"all": [2, 3, 4], "product": [2, 4]}
        self.assertEqual(autonomy.backlog_delta(before, after), {
            "before": 3, "after": 3, "net_reduction": 0, "product_before": 2,
            "product_after": 2, "removed_from_open": [1], "new_open": [4],
        })
        with self.assertRaises(ValueError):
            autonomy.backlog_delta({"all": [1, 1], "product": []}, after)

    def test_backlog_batch_rotates_without_dropping_oldest_sources(self):
        rows = [{**self.pr, "number": n} for n in range(1, 15)]
        with patch.dict(autonomy.os.environ, {"GITHUB_RUN_NUMBER": "0"}):
            self.assertEqual([p["number"] for p in autonomy.backlog_batch(rows)], list(range(1, 7)))
        with patch.dict(autonomy.os.environ, {"GITHUB_RUN_NUMBER": "2"}):
            self.assertEqual([p["number"] for p in autonomy.backlog_batch(rows)], [13, 14])

    def test_backlog_recovery_publishes_only_exact_offline_fixture(self):
        source = {**self.pr, "user": {"id": autonomy.OWNER_ID},
                  "head": {**self.pr["head"], "ref": "feature/old"}}
        origin = {"LICENSE": ("100644", "blob", "e" * 40)}
        tool = "auto_tests/tools/fixture_example.py"
        fixture = "auto_tests/test_fixture_example.py"
        changes = {tool: ("100644", "blob", "c" * 40),
                   fixture: ("100644", "blob", "d" * 40)}
        with (
            patch.object(autonomy, "exact_historical_source",
                         return_value=("source_verified", (source, [], origin, changes))),
            patch.object(autonomy, "_fetch_blob_map",
                         return_value={tool: b"def check():\n    return True\n", fixture: b"import unittest\n"}),
            patch.object(autonomy, "required_ci_bytes", return_value=(b"trusted", [])),
            patch.object(autonomy, "current_base", return_value=self.base),
            patch.object(autonomy, "pull_requests", return_value=[source]),
            patch.object(autonomy, "publish", return_value=True) as publish,
        ):
            self.assertTrue(autonomy.recover_backlog("factory", [source], self.base, origin))
            publish.assert_called_once_with(
                (f"pr-456-{self.head}", 456, self.head), self.base, changes)

    def test_backlog_recovery_never_publishes_blocked_or_nonexact_scope(self):
        source = {**self.pr, "user": {"id": autonomy.OWNER_ID}}
        origin = {"LICENSE": ("100644", "blob", "e" * 40)}
        for result in (("parent_head_drift", None),
                       ("source_verified", (source, [], origin, {
                           ".github/workflows/example.yml": ("100644", "blob", "c" * 40)}))):
            with (
                self.subTest(result=result),
                patch.object(autonomy, "exact_historical_source", return_value=result),
                patch.object(autonomy, "publish") as publish,
            ):
                self.assertFalse(autonomy.recover_backlog("factory", [source], self.base, origin))
                publish.assert_not_called()

    def test_historical_linear_interval_requires_every_exact_parent(self):
        origin, first, last = "c" * 40, "d" * 40, "e" * 40
        comparison = {"base_commit": {"sha": self.base},
                      "merge_base_commit": {"sha": origin}, "status": "diverged",
                      "ahead_by": 2, "total_commits": 2,
                      "commits": [{"sha": first, "parents": [{"sha": origin}]},
                                  {"sha": last, "parents": [{"sha": first}]}]}
        for row, expected in (
            (comparison, origin),
            ({**comparison, "commits": comparison["commits"][:1]}, None),
            ({**comparison, "ahead_by": 33}, None),
            ({**comparison, "base_commit": {"sha": first}}, None),
            ({**comparison, "commits": [comparison["commits"][0],
                                        {"sha": last, "parents": [{"sha": first}, {"sha": origin}]}]}, None),
            ({**comparison, "commits": [comparison["commits"][0],
                                        {"sha": last, "parents": [{"sha": origin}]}]}, None),
        ):
            with (
                self.subTest(expected=expected),
                patch.object(autonomy, "api", return_value=row),
                patch.object(autonomy, "backlog_ancestor", return_value=True),
            ):
                self.assertEqual(autonomy.historical_linear_origin(last, self.base), expected)
        with (
            patch.object(autonomy, "api", return_value=comparison),
            patch.object(autonomy, "backlog_ancestor", return_value=False),
        ):
            self.assertIsNone(autonomy.historical_linear_origin(last, self.base))

    def test_linear_interval_accepts_up_to_250_and_rejects_251(self):
        origin = "c" * 40
        shas = [f"{i:040x}" for i in range(1, 252)]
        commits_67 = [{"sha": shas[0], "parents": [{"sha": origin}]}] + [
            {"sha": shas[i], "parents": [{"sha": shas[i - 1]}]} for i in range(1, 67)
        ]
        cmp_67 = {"base_commit": {"sha": self.base}, "merge_base_commit": {"sha": origin},
                  "status": "ahead", "ahead_by": 67, "total_commits": 67, "commits": commits_67}
        commits_251 = [{"sha": shas[0], "parents": [{"sha": origin}]}] + [
            {"sha": shas[i], "parents": [{"sha": shas[i - 1]}]} for i in range(1, 251)
        ]
        cmp_251 = {"base_commit": {"sha": self.base}, "merge_base_commit": {"sha": origin},
                   "status": "ahead", "ahead_by": 251, "total_commits": 251, "commits": commits_251}
        with (
            patch.object(autonomy, "api", return_value=cmp_67),
            patch.object(autonomy, "backlog_ancestor", return_value=True),
        ):
            self.assertEqual(autonomy.historical_linear_origin(shas[66], self.base), origin)
        with (
            patch.object(autonomy, "api", return_value=cmp_251),
            patch.object(autonomy, "backlog_ancestor", return_value=True),
        ):
            self.assertIsNone(autonomy.historical_linear_origin(shas[250], self.base))

    def test_multi_commit_source_keeps_complete_delta(self):
        repo = {"full_name": autonomy.REPO}
        origin, immediate = "c" * 40, "d" * 40
        source = {**self.pr, "user": {"id": autonomy.OWNER_ID},
                  "head": {**self.pr["head"], "ref": "feature/history"},
                  "base": {"ref": "dev", "sha": self.base, "repo": repo}}
        before = {"LICENSE": ("100644", "blob", "e" * 40)}
        after = {**before, "docs/first.md": ("100644", "blob", "f" * 40),
                 "docs/second.md": ("100644", "blob", "9" * 40)}
        with (
            patch.object(autonomy, "api", side_effect=[source, [], {"parents": [{"sha": immediate}]}]),
            patch.object(autonomy, "additional_unobstructed", return_value=True),
            patch.object(autonomy, "backlog_ancestor", side_effect=lambda sha, base: sha == origin),
            patch.object(autonomy, "historical_linear_origin", return_value=origin) as interval,
            patch.object(autonomy, "tree", side_effect={origin: before, self.head: after}.__getitem__),
        ):
            status, checked = autonomy.exact_historical_source(source, self.base)
        interval.assert_called_once_with(self.head, self.base)
        self.assertEqual(status, "source_verified")
        self.assertEqual(checked[3], autonomy.delta(before, after))

    def test_historical_parent_requires_complete_delta_not_just_branch_name(self):
        repo = {"full_name": autonomy.REPO}
        parent_head, root = "c" * 40, "d" * 40
        owner = {"id": autonomy.OWNER_ID}
        predecessor = {**self.pr, "number": 123, "user": owner,
                       "head": {"ref": "feature/parent", "sha": parent_head, "repo": repo},
                       "base": {"ref": "dev", "sha": self.base, "repo": repo}}
        child = {**self.pr, "user": owner,
                 "head": {"ref": "feature/child", "sha": self.head, "repo": repo},
                 "base": {"ref": "feature/parent", "sha": parent_head, "repo": repo}}
        origin = {"LICENSE": ("100644", "blob", "e" * 40)}
        parent_tree = {**origin, "docs/parent.md": ("100644", "blob", "f" * 40)}
        child_tree = {**parent_tree, "docs/child.md": ("100644", "blob", "9" * 40)}

        def get(method, route, **kwargs):
            self.assertEqual(method, "GET")
            if route == "/pulls/123":
                return predecessor
            if route == "/pulls/456":
                return child
            if route.endswith("/reviews?per_page=100"):
                return []
            if route == f"/git/commits/{self.head}":
                return {"parents": [{"sha": parent_head}]}
            if route == f"/git/commits/{parent_head}":
                return {"parents": [{"sha": root}]}
            self.fail(route)

        for live, expected in ((parent_tree, "source_verified"),
                               (origin, "parent_requires_recovery")):
            with (
                self.subTest(expected=expected),
                patch.object(autonomy, "api", side_effect=get),
                patch.object(autonomy, "additional_unobstructed", return_value=True),
                patch.object(autonomy, "backlog_ancestor",
                             side_effect=lambda sha, base: sha == root),
                patch.object(autonomy, "tree",
                             side_effect={root: origin, parent_head: parent_tree,
                                          self.head: child_tree}.__getitem__),
            ):
                status, checked = autonomy.exact_historical_source(
                    child, self.base, inventory=[predecessor, child], live=live)
                self.assertEqual(status, expected)
                if expected == "source_verified":
                    self.assertEqual(checked[3], {"docs/child.md": child_tree["docs/child.md"]})
                else:
                    self.assertIsNone(checked)

    def test_backlog_investigation_retains_unknown_failure_without_raw_log(self):
        def fail(pr, failures):
            failures.append((123, 2))
            return "failed"

        with (
            patch.object(autonomy, "ci_state", side_effect=fail),
            patch.object(autonomy, "repair_annotations", return_value=(["gaslux-dev-offline"], "unknown log data")),
            patch.object(autonomy, "report") as report,
        ):
            autonomy.investigate_backlog_failure(self.pr, self.base)
        report.assert_called_once_with(
            status="backlog_failure_investigation", pr=456, head=self.head,
            base=self.base, runs=[(123, 2)], jobs=["gaslux-dev-offline"],
            diagnosis="unclassified", next_action="investigate_existing_candidate",
            automatic_repair_verified=False)

    def test_backlog_keeps_source_with_open_dependents(self):
        source = {**self.pr, "user": {"id": autonomy.OWNER_ID},
                  "head": {**self.pr["head"], "ref": "feature/old"},
                  "comments": 0, "review_comments": 0}
        child = {**self.pr, "number": 457, "base": {"ref": "feature/old"}}
        origin = {"LICENSE": ("100644", "blob", "e" * 40)}
        changes = {"docs/old.md": ("100644", "blob", "c" * 40)}
        with (
            patch.object(autonomy, "exact_historical_source",
                         return_value=("source_verified", (source, [], origin, changes))),
            patch.object(autonomy, "pull_requests", return_value=[source, child]),
            patch.object(autonomy, "api") as api,
        ):
            self.assertFalse(autonomy.recover_backlog("integrator", [source], self.base,
                                                      {**origin, **changes}))
            api.assert_not_called()

    def lab_candidate(self):
        self.pr["user"] = {"id": autonomy.OWNER_ID, "login": "LMhdez", "type": "User"}
        self.pr["head"]["ref"] = "fix/compact-vm-lab"
        live = {path: ("100644", "blob", sha) for path, sha in autonomy.LAB_DEPENDENCIES.items()}
        live[autonomy.LAB_WORKFLOW] = ("100644", "blob", autonomy.LAB_BEFORE)
        head = {**live, autonomy.LAB_WORKFLOW: ("100644", "blob", autonomy.LAB_AFTER)}
        return live, head

    def test_nonpublisher_lab_scope_rejects_modified_workflow_dependencies_and_forks(self):
        live, head = self.lab_candidate()
        for candidate, after, before, parent, expected in (
            (self.pr, head, live, self.base, "compact-lab"),
            (self.pr, {**head, "assets/live/installer.sh": ("100644", "blob", "e"*40)}, live, self.base, None),
            (self.pr, {**head, autonomy.LAB_WORKFLOW: ("100644", "blob", "e"*40)}, live, self.base, None),
            (self.pr, head, {}, self.base, None),
            (self.pr, head, live, "e"*40, None),
            ({**self.pr, "draft": True}, head, live, self.base, None),
            ({**self.pr, "title": "DO_NOT_MERGE"}, head, live, self.base, None),
            ({**self.pr, "user": {"id": 999, "type": "User"}}, head, live, self.base, None),
        ):
            with self.subTest(expected=expected), patch.object(
                autonomy, "api", return_value={"parents": [{"sha": parent}]}
            ), patch.object(autonomy, "tree", return_value=after):
                self.assertEqual(autonomy.additional_candidate(candidate, self.base, before), expected)

    def test_lab_evidence_cannot_be_replaced_by_green_ci_or_guest_claims(self):
        scaled = dict.fromkeys(("loop_source_exact_verified", "ext4_capacity_bound_tested",
                                "qemu_io_enospc_observed", "baseline_unchanged_after_enospc",
                                "overlay_recreated_and_canary_restored"), True)
        scaled.update(schema="gaslux-private-ext4-quota-fixture-v1", disk_writes_to_host_devices=0,
                      lab_writer_admitted=False)
        quota = dict.fromkeys(("exact_private_loop_mount_verified", "same_size_60gib_backing_overlay_chain_verified",
                               "qemu_io_actual_overlay_write_verified", "baseline_integrity_and_reset_verified"), True)
        quota.update(schema="gaslux-private-60gib-quota-readiness-v1", status="PRIVATE_60GIB_QUOTA_AND_QCOW2_VERIFIED",
                     private_quota_exact_file_bytes=60*1024**3, physical_preallocation_proven_bytes=60*1024**3,
                     guest_writer_admitted=False, windows_guest_booted=False, mint_guest_installed=False)
        media = dict(schema="gaslux-windows-media-source-intake-v1", status="BLOCKED_MEDIA",
                     file_verified=False, guest_writer_admitted=False)
        ready = dict(schema="gaslux-windows-mint-lab-checkpoints-v1", evidence_verified_count=2,
                     evidence_required_count=11, next_blocking_gate="windows_iso_exact_microsoft_hash",
                     guest_writer_admitted=False, installation_verified=False, windows_return_verified=False,
                     release_eligible=False)
        import json
        def logs(rows):
            return "\n".join("2026-12-08T18:20:09.0000000Z " + json.dumps(row) for row in rows)
        for rows, expected in (([scaled, quota, media, ready], True), ([], False),
                               ([scaled, quota, media, dict(ready, installation_verified=True)], False),
                               ([scaled, dict(quota, physical_preallocation_proven_bytes=0), media, ready], False),
                               ([scaled, scaled, quota, media, ready], False)):
            with patch.object(autonomy, "fetch_job_log", return_value=logs(rows)):
                self.assertEqual(autonomy.verify_lab_execution(1), expected)

    def test_nonpublisher_lab_requires_independent_review_for_exact_head(self):
        live, _ = self.lab_candidate()
        for reviewed, expected in (([self.safety_review()], True), ([], False),
                                    ([self.safety_review(head="e"*40)], False)):
            with (
                patch.object(autonomy, "additional_candidate", return_value="compact-lab"),
                patch.object(autonomy, "additional_unobstructed", return_value=True),
                patch.object(autonomy, "tree", return_value=live),
                patch.object(autonomy, "ci_state", return_value="passed") as ci,
                patch.object(autonomy, "current_base", return_value=self.base),
                patch.object(autonomy, "policy_ready", return_value=True),
                patch.dict(autonomy.os.environ, {"GASLUX_SAFETY_REVIEWER_ID": "42"}),
                patch.object(autonomy, "api", side_effect=[self.pr, reviewed, {"merged": True, "sha": "c"*40}]) as api,
            ):
                self.assertEqual(autonomy.integrate(self.pr, self.base, extra="compact-lab"), expected)
                self.assertTrue(all(call.kwargs == {"lab": True} for call in ci.call_args_list))
                self.assertEqual(any(call.args[0] == "PUT" for call in api.call_args_list), expected)

    def test_fast_historical_path_does_not_bypass_recomputed_repair_or_import(self):
        for prefix in (autonomy.ci_repair.REPAIR_PREFIX, autonomy.upstream_importer.IMPORT_PREFIX):
            self.pr["head"]["ref"] = prefix + "fixture-" + self.base
            with patch.object(autonomy, "api") as api:
                self.assertIsNone(autonomy.additional_candidate(self.pr, self.base, {}))
                api.assert_not_called()

    def test_merge_uses_exact_candidate_and_server_policy(self):
        with (
            patch.object(autonomy, "ci_state", return_value="passed"),
            patch.object(autonomy, "current_base", return_value=self.base),
            patch.object(autonomy, "policy_ready", return_value=True),
            patch.dict(autonomy.os.environ, {"GASLUX_SAFETY_REVIEWER_ID": "42"}),
            patch.object(autonomy, "api", side_effect=[
                self.pr, [self.safety_review()], {"merged": True, "sha": "c" * 40},
            ]) as api,
        ):
            self.assertTrue(autonomy.integrate(self.pr, self.base))
        api.assert_called_with(
            "PUT", "/pulls/456/merge", {"sha": self.head, "merge_method": "merge"}
        )

    def safety_review(self, *, reviewer=42, state="APPROVED", head=None):
        return {"user": {"id": reviewer}, "state": state, "commit_id": head or self.head}

    def test_merge_requires_current_independent_safety_review(self):
        for reviews in (
            [],
            [self.safety_review(reviewer=autonomy.PUBLISHER_ID)],
            [self.safety_review(head="c" * 40)],
            [self.safety_review(), self.safety_review(state="DISMISSED")],
            [self.safety_review(), self.safety_review(reviewer=43, state="CHANGES_REQUESTED")],
        ):
            with (
                self.subTest(reviews=reviews),
                patch.dict(autonomy.os.environ, {"GASLUX_SAFETY_REVIEWER_ID": "42"}),
                patch.object(autonomy, "ci_state", return_value="passed"),
                patch.object(autonomy, "current_base", return_value=self.base),
                patch.object(autonomy, "policy_ready", return_value=True),
                patch.object(autonomy, "api", side_effect=[self.pr, reviews]) as api,
            ):
                self.assertFalse(autonomy.integrate(self.pr, self.base))
                api.assert_called_with("GET", "/pulls/456/reviews?per_page=100", cache=False)

    def test_q4os_safety_rejects_changes_to_existing_authority(self):
        before = b"def probe_q4os(*, source):\n    result = {'installationAuthorized': False}\n    return result\n"
        consumer = (
            b"def probe_q4os(*, source, calamares_partitions=None):\n"
            b"    result = {'installationAuthorized': False}\n"
            b"    if calamares_partitions is not None:\n"
            b"        from gaslux_q4os_calamares_adapter import root_uuid\n"
            b"        result['calamaresRootUuid'] = root_uuid(calamares_partitions)\n"
            b"    return result\n"
        )
        sources = {
            autonomy.Q4OS_SAFETY_CONSUMER: consumer,
            autonomy.Q4OS_SAFETY_ADAPTER: b"def root_uuid(partitions):\n    return 'example'\n",
            autonomy.Q4OS_SAFETY_TEST: b"",
        }
        self.assertTrue(autonomy.q4os_read_only_scope(sources, before))
        sources[autonomy.Q4OS_SAFETY_CONSUMER] = consumer.replace(b"False", b"True")
        self.assertFalse(autonomy.q4os_read_only_scope(sources, before))
        sources[autonomy.Q4OS_SAFETY_CONSUMER] = consumer
        sources[autonomy.Q4OS_SAFETY_ADAPTER] += b"import subprocess\n"
        self.assertFalse(autonomy.q4os_read_only_scope(sources, before))

    def test_independent_q4os_check_copies_exact_bytes_and_emits_only_passing_receipt(self):
        before = b"def probe_q4os(*, source):\n    result = {'installationAuthorized': False}\n    return result\n"
        consumer = (
            b"def probe_q4os(*, source, calamares_partitions=None):\n"
            b"    result = {'installationAuthorized': False}\n"
            b"    if calamares_partitions is not None:\n"
            b"        from gaslux_q4os_calamares_adapter import root_uuid\n"
            b"        result['calamaresRootUuid'] = root_uuid(calamares_partitions)\n"
            b"    return result\n"
        )
        adapter = b"def root_uuid(partitions):\n    return 'example'\n"
        sources = {
            autonomy.Q4OS_SAFETY_CONSUMER: consumer,
            autonomy.Q4OS_SAFETY_ADAPTER: adapter,
            autonomy.Q4OS_SAFETY_TEST: b"",
        }
        live = {autonomy.Q4OS_SAFETY_CONSUMER: ("100644", "blob", "c" * 40)}
        candidate = {path: ("100644", "blob", "d" * 40) for path in sources}
        for verdict in ("PASS", "RED"):
            with self.subTest(verdict=verdict), tempfile.TemporaryDirectory() as directory:
                checkout = Path(directory) / "checkout"
                original = checkout / autonomy.Q4OS_SAFETY_CONSUMER
                original.parent.mkdir(parents=True)
                original.write_bytes(before)
                output = Path(directory) / "output"
                output.touch()
                examined = []

                def oracle(product, root):
                    self.assertEqual(product.parent, root)
                    self.assertEqual((product / autonomy.Q4OS_SAFETY_CONSUMER).read_bytes(), consumer)
                    self.assertEqual((product / autonomy.Q4OS_SAFETY_ADAPTER).read_bytes(), adapter)
                    self.assertFalse((product / autonomy.Q4OS_SAFETY_TEST).exists())
                    examined.append(root)
                    return verdict

                with (
                    patch.dict(autonomy.os.environ, {"GITHUB_OUTPUT": str(output)}),
                    patch.object(autonomy, "current_base", return_value=self.base),
                    patch.object(autonomy.subprocess, "check_output", return_value=self.base + "\n"),
                    patch.object(autonomy, "tree", side_effect=[live, candidate]),
                    patch.object(autonomy, "pull_requests", return_value=[self.pr]),
                    patch.object(autonomy, "validate_published_gen_pr", return_value=True),
                    patch.object(autonomy, "ci_state", return_value="passed"),
                    patch.object(autonomy, "_fetch_blob_map", side_effect=[sources, {autonomy.Q4OS_SAFETY_CONSUMER: before}]),
                    patch("gaslux_opencode_native_dev.q4os_check", side_effect=oracle) as check,
                ):
                    autonomy.independently_check_q4os(checkout)
                check.assert_called_once()
                self.assertFalse(examined[0].exists())
                self.assertEqual(original.read_bytes(), before)
                self.assertEqual(
                    output.read_text(),
                    f"q4os_receipt=456:{self.base}:{self.head}\n" if verdict == "PASS" else "",
                )

    def test_registered_safety_receipts_are_bound_to_task_base_head_and_scope(self):
        import ast

        for task, row in autonomy.functional.SPECS.items():
            with self.subTest(task=task):
                original = (
                    f"def {row['function']}(*, x):\n    return {{'writeAuthorized': False}}\n"
                    if row["direct"] else
                    f"def {row['function']}(*, x):\n    result = {{'writeAuthorized': False}}\n    return result\n"
                ).encode()
                sources = {
                    row["consumer"]: ast.unparse(autonomy.functional.expected_consumer(row, original)).encode(),
                    row["adapter"]: f"def {row['helper']}(metadata):\n    return 0\n".encode(),
                    row["test"]: b"",
                }
                live = {row["consumer"]: ("100644", "blob", "c" * 40)}
                candidate = {path: ("100644", "blob", "d" * 40) for path in sources}
                self.pr["head"]["ref"] = f"{autonomy.GEN_PREFIX}{task}-ruff-contract-v1-{self.base}"
                receipt = f"{task}:456:{self.base}:{self.head}"
                for verdict in (True, False):
                    with tempfile.TemporaryDirectory() as directory:
                        root = Path(directory)
                        checkout = root / "checkout"
                        consumer = checkout / row["consumer"]
                        consumer.parent.mkdir(parents=True)
                        consumer.write_bytes(original)
                        output = root / "output"
                        output.touch()
                        examined = []

                        def oracle(spec, product, scratch):
                            self.assertEqual(spec, row)
                            self.assertEqual(product.parent, scratch)
                            for path in (row["consumer"], row["adapter"]):
                                self.assertEqual((product / path).read_bytes(), sources[path])
                            self.assertFalse((product / row["test"]).exists())
                            examined.append(scratch)
                            return verdict

                        with (
                            patch.dict(autonomy.os.environ, {"GITHUB_OUTPUT": str(output)}),
                            patch.object(autonomy, "current_base", return_value=self.base),
                            patch.object(autonomy.subprocess, "check_output", return_value=self.base + "\n"),
                            patch.object(autonomy, "tree", side_effect=[live, candidate]),
                            patch.object(autonomy, "pull_requests", return_value=[self.pr]),
                            patch.object(autonomy, "validate_published_gen_pr", return_value=True),
                            patch.object(autonomy, "ci_state", return_value="passed"),
                            patch.object(autonomy, "_fetch_blob_map", side_effect=[sources, {row["consumer"]: original}]),
                            patch.object(autonomy.functional, "check", side_effect=oracle) as check,
                        ):
                            self.assertEqual(autonomy.independently_check_registered(checkout), verdict)
                        check.assert_called_once()
                        self.assertFalse(examined[0].exists())
                        self.assertEqual(consumer.read_bytes(), original)
                        self.assertEqual(output.read_text(), "functional_receipt=" + receipt + "\n" if verdict else "")
                for evidence, allowed in ((receipt, True), ("", False), (receipt[:-40] + "e" * 40, False),
                                          ("wrong-task:" + receipt.split(":", 1)[1], False)):
                    with (
                        patch.dict(autonomy.os.environ, {"GASLUX_SAFETY_REVIEWER_ID": "42",
                                   "GASLUX_FUNCTIONAL_SAFETY_RECEIPT": evidence,
                                   "GASLUX_Q4OS_SAFETY_RECEIPT": ""}),
                        patch.object(autonomy, "current_base", return_value=self.base),
                        patch.object(autonomy, "tree", side_effect=[live, candidate]),
                        patch.object(autonomy, "pull_requests", return_value=[self.pr]),
                        patch.object(autonomy, "validate_published_gen_pr", return_value=True),
                        patch.object(autonomy, "ci_state", return_value="passed"),
                        patch.object(autonomy, "_fetch_blob_map", side_effect=[sources, {row["consumer"]: original}]),
                        patch.object(autonomy, "api", side_effect=[self.pr, [], {"id": 5, "state": "APPROVED",
                                     "commit_id": self.head, "user": {"id": 42}}]) as api,
                    ):
                        autonomy.review_generated_candidate(42)
                        posts = [call for call in api.call_args_list if call.args[0] == "POST"]
                        self.assertEqual(len(posts), int(allowed))
                        if allowed:
                            self.assertEqual(posts[0].args[2]["commit_id"], self.head)

    def test_safety_never_approves_changes_to_existing_installer_code(self):
        target = "auto_tests/tools/fixture_example.py"
        fixture = "auto_tests/tests/test_fixture_example.py"
        before = {target: ("100644", "blob", "a" * 40)}
        after = {
            target: ("100644", "blob", "b" * 40),
            fixture: ("100644", "blob", "c" * 40),
        }
        with (
            patch.dict(autonomy.os.environ, {"GASLUX_SAFETY_REVIEWER_ID": "42"}),
            patch.object(autonomy, "current_base", return_value=self.base),
            patch.object(autonomy, "tree", side_effect=[before, after]),
            patch.object(autonomy, "pull_requests", return_value=[self.pr]),
            patch.object(autonomy, "validate_published_gen_pr", return_value=True),
            patch.object(autonomy, "api") as api,
        ):
            autonomy.review_generated_candidate(42)
            api.assert_not_called()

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

    def test_generated_q4os_waits_for_read_only_ci(self):
        self.pr["head"]["ref"] = f"{autonomy.GEN_PREFIX}q4os-calamares-integration-ruff-{self.base}"
        workflow = "gaslux-lab-media-probe.yml"
        run = self.run_record(workflow, conclusion="failure")
        with (
            patch.object(autonomy, "WORKFLOWS", {}),
            patch.object(autonomy, "api", side_effect=[
                {"workflow_runs": []},
                {"workflow_runs": [run]},
            ]) as api,
        ):
            self.assertEqual(autonomy.ci_state(self.pr), "waiting")
            self.assertEqual(autonomy.ci_state(self.pr), "failed")
        self.assertIn(f"/actions/workflows/{workflow}/runs?", api.call_args.args[1])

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
        self.assertNotIn(autonomy.DEV_CI, updates)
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

    def test_bot_repair_candidates_fetches_single_pr_mergeable_state(self):
        old_base = "9" * 40
        pr_branch = f"{autonomy.PREFIX}pr-287-{'d' * 40}-{old_base}"
        list_pr = {
            "number": 471,
            "user": {"id": autonomy.PUBLISHER_ID, "login": autonomy.PUBLISHER_LOGIN, "type": "Bot"},
            "head": {"ref": pr_branch, "sha": self.head, "repo": {"full_name": autonomy.REPO}},
            "created_at": "2026-12-07T00:00:00Z",
        }
        detail_pr = {**list_pr, "state": "open", "mergeable_state": "dirty"}
        tool_path = "auto_tests/tools/disk_identity_crosscheck.py"
        test_path = "auto_tests/test_disk_identity_crosscheck.py"
        tool_bytes = b"def check():\n    return True\n"
        test_bytes = b"import unittest\n"
        ci_base = b"          bash -n assets/live/a.sh\n          tests=(\n            auto_tests/tests/test_a.py\n          )\n"
        ci_live = b"          bash -n assets/live/a.sh\n          tests=(\n            auto_tests/tests/test_a.py\n            auto_tests/tests/test_b.py\n          )\n"
        ci_pr = b"          bash -n assets/live/a.sh\n          tests=(\n            auto_tests/tests/test_a.py\n            auto_tests/test_disk_identity_crosscheck.py\n          )\n"
        sha = autonomy.upstream_importer.git_blob_sha
        blobs = {sha(raw): raw for raw in (ci_base, ci_live, ci_pr, tool_bytes, test_bytes)}
        old_tree = {autonomy.DEV_CI: ("100644", "blob", sha(ci_base))}
        live_tree = {autonomy.DEV_CI: ("100644", "blob", sha(ci_live))}
        head_tree = {
            autonomy.DEV_CI: ("100644", "blob", sha(ci_pr)),
            tool_path: ("100644", "blob", sha(tool_bytes)),
            test_path: ("100644", "blob", sha(test_bytes)),
        }

        def fake_api(method, route, body=None):
            self.assertEqual(method, "GET")
            if route == "/pulls/287":
                return {"number": 287, "state": "open", "title": "t", "body": "", "head": {"ref": "feat/287"}}
            if route == "/pulls/471":
                return detail_pr
            if route == f"/git/commits/{self.head}":
                return {"parents": [{"sha": old_base}]}
            if route == f"/compare/{old_base}...{self.base}":
                return {"merge_base_commit": {"sha": old_base}}
            if route.startswith("/git/blobs/"):
                blob_sha = route.rsplit("/", 1)[-1]
                raw = blobs[blob_sha]
                return {
                    "sha": blob_sha,
                    "size": len(raw),
                    "content": __import__("base64").b64encode(raw).decode(),
                    "encoding": "base64",
                }
            raise AssertionError(f"Unexpected route {route}")

        with (
            patch.object(autonomy, "api", side_effect=fake_api),
            patch.object(autonomy, "ci_state", return_value="waiting"),
            patch.object(autonomy, "tree", side_effect=lambda sha_arg: {old_base: old_tree, self.head: head_tree}[sha_arg]),
        ):
            found = list(autonomy._bot_repair_candidates([list_pr], self.base, live_tree))
        self.assertEqual(len(found), 1)
        pr_obj, plan = found[0]
        self.assertEqual(pr_obj["number"], 471)
        self.assertIn("rebased_onto_live_dev", plan["applied"])
        self.assertIn(b"test_b.py", plan["updates"][autonomy.DEV_CI])
        self.assertIn(b"test_disk_identity_crosscheck.py", plan["updates"][autonomy.DEV_CI])

    def test_bind_generated_updates_accepts_curated_shell_with_license_notice_and_bash_check(self):
        ci_live = (
            b"          bash -n assets/live/libertix-grub-maintenance.sh\n"
            b"          tests=(\n"
            b"            auto_tests/tests/test_a.py\n"
            b"          )\n"
            b'python -m pytest "${tests[@]}"\n'
        )
        updates = {
            "assets/live/configure-target-arch.sh": b"#!/bin/bash\necho ok\n",
            "docs/upstream-licenses/nixopsec-libertix-970449339c2f.txt": (
                b"Source: https://github.com/nixopsec/libertix/tree/" + b"a" * 40 + b"\nLicense: GPL-3.0\n\nGPL\n"
            ),
        }
        with patch.object(autonomy, "required_ci_bytes", return_value=(ci_live, ["auto_tests/tests/test_a.py"])):
            bound = autonomy.bind_generated_updates(updates, {autonomy.DEV_CI: ("100644", "blob", "1" * 40)})
        self.assertIsNotNone(bound)
        self.assertNotIn(autonomy.DEV_CI, bound)
        self.assertIn("assets/live/configure-target-arch.sh", bound)
        self.assertIn("docs/upstream-licenses/nixopsec-libertix-970449339c2f.txt", bound)

    def test_close_superseded_closes_dev_ci_bound_replay_and_stale_import(self):
        old_base = "9" * 40
        tool_path = "auto_tests/tools/disk_identity_crosscheck.py"
        test_path = "auto_tests/test_disk_identity_crosscheck.py"
        tool_bytes = b"def check():\n    return True\n"
        test_bytes = b"import unittest\n"
        old_ci = b'tests=(\n            auto_tests/tests/test_existing.py\n          )\npython -m pytest "${tests[@]}"\n'
        new_ci = (
            b'tests=(\n            auto_tests/tests/test_existing.py\n'
            b'            auto_tests/test_disk_identity_crosscheck.py\n          )\n'
            b'python -m pytest "${tests[@]}"\n'
        )
        sha = autonomy.upstream_importer.git_blob_sha
        blobs = {sha(raw): raw for raw in (old_ci, new_ci, tool_bytes, test_bytes)}
        old_tree = {autonomy.DEV_CI: ("100644", "blob", sha(old_ci))}
        live_tree = {
            autonomy.DEV_CI: ("100644", "blob", sha(new_ci)),
            tool_path: ("100644", "blob", sha(tool_bytes)),
            test_path: ("100644", "blob", sha(test_bytes)),
        }
        head_tree = dict(live_tree)
        changes = {tool_path: live_tree[tool_path], test_path: live_tree[test_path]}
        pr = {
            **self.pr,
            "head": {**self.pr["head"], "ref": f"{autonomy.PREFIX}{SOURCE_TASK[0]}-{old_base}"},
        }
        closed = []

        def fake_api(method, route, body=None):
            if method == "GET" and route == f"/pulls/{self.pr['number']}":
                return {**pr, "state": "open", "base": {"ref": "dev"}, "comments": 0, "review_comments": 0}
            if method == "GET" and route == f"/pulls/{self.pr['number']}/reviews?per_page=1":
                return []
            if method == "GET" and route.startswith("/git/blobs/"):
                blob_sha = route.rsplit("/", 1)[-1]
                raw = blobs[blob_sha]
                return {
                    "sha": blob_sha,
                    "size": len(raw),
                    "content": __import__("base64").b64encode(raw).decode(),
                    "encoding": "base64",
                }
            if method == "PATCH" and route == f"/pulls/{self.pr['number']}":
                closed.append(body)
                return {"state": "closed"}
            raise AssertionError(f"Unexpected {method} {route}")

        with (
            patch.object(autonomy, "api", side_effect=fake_api),
            patch.object(autonomy, "current_base", return_value=self.base),
            patch.object(autonomy, "tree", side_effect=lambda sha_arg: {old_base: old_tree, self.head: head_tree, self.base: live_tree}[sha_arg]),
            patch.object(autonomy, "exact_candidate", return_value=True),
        ):
            autonomy.close_superseded([pr], SOURCE_TASK, changes, {tool_path: None, test_path: None})
        self.assertEqual(closed, [{"state": "closed"}])

    def test_close_superseded_generated_closes_landed_import(self):
        old_base = "9" * 40
        sh_path = "assets/live/configure-target-arch.sh"
        notice_path = "docs/upstream-licenses/nixopsec-libertix-970449339c2f.txt"
        sh_bytes = b"#!/bin/bash\necho ok\n"
        notice_bytes = b"Source: https://github.com/nixopsec/libertix/tree/" + b"a" * 40 + b"\n"
        ci_live = (
            b"          bash -n assets/live/configure-target-arch.sh\n"
            b"          tests=(\n            auto_tests/tests/test_a.py\n          )\n"
            b'python -m pytest "${tests[@]}"\n'
        )
        sha = autonomy.upstream_importer.git_blob_sha
        old_tree = {autonomy.DEV_CI: ("100644", "blob", "1" * 40)}
        live_tree = {
            autonomy.DEV_CI: ("100644", "blob", sha(ci_live)),
            sh_path: ("100644", "blob", sha(sh_bytes)),
            notice_path: ("100644", "blob", sha(notice_bytes)),
        }
        head_tree = dict(live_tree)
        import_pr = {
            **self.pr,
            "number": 472,
            "head": {**self.pr["head"], "ref": f"{autonomy.upstream_importer.IMPORT_PREFIX}libertix-arch-target-{old_base}"},
        }
        closed = []

        def fake_api(method, route, body=None):
            if method == "GET" and route == "/pulls/472":
                return {**import_pr, "state": "open", "base": {"ref": "dev"}, "comments": 0, "review_comments": 0}
            if method == "GET" and route == "/pulls/472/reviews?per_page=1":
                return []
            if method == "GET" and route == f"/git/blobs/{sha(ci_live)}":
                return {
                    "sha": sha(ci_live),
                    "size": len(ci_live),
                    "content": __import__("base64").b64encode(ci_live).decode(),
                    "encoding": "base64",
                }
            if method == "PATCH" and route == "/pulls/472":
                closed.append(body)
                return {"state": "closed"}
            raise AssertionError(f"Unexpected {method} {route}")

        with (
            patch.object(autonomy, "api", side_effect=fake_api),
            patch.object(autonomy, "current_base", return_value=self.base),
            patch.object(autonomy, "tree", side_effect=lambda sha_arg: {old_base: old_tree, self.head: head_tree}[sha_arg]),
        ):
            autonomy.close_superseded_generated([import_pr], self.base, live_tree)
        self.assertEqual(closed, [{"state": "closed"}])

    def test_integrator_rejects_unexecuted_or_failed_tests_and_accepts_verified_log(self):
        test_path = "auto_tests/test_disk_identity_crosscheck.py"
        sh_path = "assets/live/configure-target-arch.sh"
        base_tree = {}
        head_tree = {
            test_path: ("100644", "blob", "1" * 40),
            sh_path: ("100644", "blob", "2" * 40),
        }
        with patch.object(autonomy, "tree", side_effect=lambda sha_arg: {self.base: base_tree, self.head: head_tree}[sha_arg]):
            # Unexecuted test (even if job concluded success) must be rejected
            with patch.object(autonomy, "fetch_job_log", return_value="all existing tests passed\n"):
                self.assertFalse(autonomy.verify_offline_execution(self.pr, 12345))
            # Missing shell syntax check must be rejected
            log_no_sh = (
                f"{test_path}::CrosscheckTests::test_ok PASSED\n"
                f"GASLUX_TEST_PASSED:{test_path}\n"
            )
            with patch.object(autonomy, "fetch_job_log", return_value=log_no_sh):
                self.assertFalse(autonomy.verify_offline_execution(self.pr, 12345))
            # Failed test line must be rejected even if marker present
            log_failed = (
                f"GASLUX_SHELL_SYNTAX_OK:{sh_path}\n"
                f"{test_path}::CrosscheckTests::test_ok PASSED\n"
                f"{test_path}::CrosscheckTests::test_bad FAILED\n"
                f"GASLUX_TEST_PASSED:{test_path}\n"
            )
            with patch.object(autonomy, "fetch_job_log", return_value=log_failed):
                self.assertFalse(autonomy.verify_offline_execution(self.pr, 12345))
            # Verified execution of both test and shell syntax passes
            log_ok = (
                f"GASLUX_SHELL_SYNTAX_OK:{sh_path}\n"
                f"{test_path}::CrosscheckTests::test_ok PASSED\n"
                f"GASLUX_TEST_PASSED:{test_path}\n"
            )
            with patch.object(autonomy, "fetch_job_log", return_value=log_ok):
                self.assertTrue(autonomy.verify_offline_execution(self.pr, 12345))

    def test_negative_control_and_closed_source_are_rejected_and_cleaned(self):
        from gaslux_dev_reuse_queue import OWNER_ID, _unobstructed_pr, discover
        neg_pr = {
            "number": 473,
            "state": "open",
            "title": "test(neg-control): temporary deliberate test failure proof",
            "body": "Negative control",
            "user": {"id": OWNER_ID},
            "head": {"ref": "test/neg-control-failing-test", "sha": "d" * 40, "repo": {"full_name": autonomy.REPO}},
            "comments": 0,
            "review_comments": 0,
        }
        self.assertFalse(_unobstructed_pr(neg_pr, lambda *a: []))
        self.assertEqual(list(discover(self.base, {"LICENSE": ("100644", "blob", "1" * 40)}, [neg_pr], lambda *a: [], lambda s: {})), [])

        closed_src_pr = {
            "number": 474,
            "state": "open",
            "user": {"id": autonomy.PUBLISHER_ID, "login": autonomy.PUBLISHER_LOGIN, "type": "Bot"},
            "base": {"ref": "dev", "sha": self.base},
            "head": {"ref": f"bot/gaslux-reuse-pr-473-{'d' * 40}-{self.base}", "sha": self.head, "repo": {"full_name": autonomy.REPO}},
            "review_comments": 0,
            "comments": 0,
        }
        closed_calls = []
        def fake_api(method, route, body=None, **kw):
            if method == "PATCH" and route == "/pulls/474":
                closed_calls.append(body)
                return {"state": "closed"}
            if route == "/pulls/473":
                return {"number": 473, "state": "closed", "merged_at": None, "title": "old", "body": "", "head": {"ref": "x"}}
            if route == "/pulls/474":
                return closed_src_pr
            if route == "/pulls/474/reviews?per_page=1":
                return []
            raise AssertionError(f"Unexpected {method} {route}")
        with (
            patch.object(autonomy, "api", side_effect=fake_api),
            patch.object(autonomy, "current_base", return_value=self.base),
            patch.object(autonomy, "required_ci_bytes", return_value=None),
        ):
            autonomy.close_superseded_generated([closed_src_pr], self.base, {})
        self.assertEqual(closed_calls, [{"state": "closed"}])

    def test_curated_ref_allowed_when_live_test_present_and_error_isolated(self):
        hop_path = "auto_tests/tools/hop_calamares_vm_ref.py"
        hop_test = "auto_tests/tests/test_hop_calamares_vm_ref.py"
        notice_path = "docs/upstream-licenses/arjun-ingole-hop-111111111111.txt"
        notice_bytes = b"Source: https://github.com/Arjun-Ingole/hop/tree/" + b"1" * 40 + b"\nLicense: GPL-3.0\n"
        live = {
            hop_test: ("100644", "blob", "2" * 40),
            autonomy.DEV_CI: ("100644", "blob", "3" * 40),
        }
        with patch.object(autonomy, "required_ci_bytes", return_value=(b"", [hop_test])):
            self.assertIsNone(autonomy.bind_generated_updates({hop_path: b"x = 1\n", notice_path: notice_bytes}, {autonomy.DEV_CI: live[autonomy.DEV_CI]}))
            bound = autonomy.bind_generated_updates({hop_path: b"x = 1\n", notice_path: notice_bytes}, live)
            self.assertIsNotNone(bound)
            self.assertIn(hop_path, bound)

        items = [
            {"id": "bad", "repository": "a/b", "commit": "1" * 40, "source_id": "bad", "roles": ["q4os"], "license": {"spdx": "MIT", "path": "LICENSE"}, "updates": {hop_path: b"x = 1\n"}},
            {"id": "good", "repository": "c/d", "commit": "2" * 40, "source_id": "good", "roles": ["cachyos"], "license": {"spdx": "GPL-3.0", "path": "LICENSE"}, "updates": {"assets/live/configure-target-arch.sh": b"#!/usr/bin/env bash\necho ok\n"}},
        ]
        def fake_notice(repo, commit, lic, upd, **kw):
            if repo == "a/b":
                raise OSError("rate limit")
            return notice_path, notice_bytes
        with (
            patch.object(autonomy.upstream_importer, "discover_imports", return_value=items),
            patch.object(autonomy.upstream_importer, "license_notice", side_effect=fake_notice),
            patch.object(autonomy, "required_ci_bytes", return_value=(b"", [])),
        ):
            plans = list(autonomy.update_plans([], self.base, {autonomy.DEV_CI: live[autonomy.DEV_CI]}, scan_deltas=False))
        self.assertEqual(len(plans), 1)
        self.assertEqual(plans[0]["task_id"], "good")

    def test_rejects_raw_upstream_without_product_adaptation_and_allows_multilang_product(self):
        live = {
            autonomy.DEV_CI: ("100644", "blob", "3" * 40),
            "Libertix.Tests/InstallationContractsTests.cs": ("100644", "blob", "4" * 40),
        }
        with patch.object(autonomy, "required_ci_bytes", return_value=(b"", [])):
            # Raw auto_tests/upstream/-only copy without behavioral test is rejected
            self.assertIsNone(
                autonomy.bind_generated_updates(
                    {"auto_tests/upstream/hop/engine/Catalog.ps1": b"$Catalog = @()\n"},
                    live,
                )
            )
            # Multi-language Hop PowerShell + Python adapter with behavioral tests is accepted
            bound_ps = autonomy.bind_generated_updates(
                {
                    "Scripts/modules/Gaslux.HopCatalogAdapter.psm1": b"function Test-Ok { return $true }\n",
                    "PowerShell.Tests/Gaslux.HopCatalogAdapter.Tests.ps1": b"Describe 'x' { It 'y' { $true | Should -BeTrue } }\n",
                    "assets/live/gaslux_hop_catalog_adapter.py": b"def ok():\n    return True\n",
                    "auto_tests/tests/test_hop_catalog_adapter.py": b"def test_ok():\n    assert True\n",
                },
                live,
            )
            self.assertIsNotNone(bound_ps)
            # C# Installation/ update with live Libertix.Tests/ is accepted
            bound_cs = autonomy.bind_generated_updates(
                {"Installation/DistributionBackendPolicy.cs": b"namespace Libertix { class X { } }\n"},
                live,
            )
            self.assertIsNotNone(bound_cs)

    def test_q4os_reviewed_pin_replays_license_without_network(self):
        importer = autonomy.upstream_importer
        upstream, get = importer.pinned_q4os_evidence(autonomy.configured_sources())
        self.assertEqual(upstream["evidence_origin"], "reviewed_pin")
        self.assertEqual(upstream["commit"], importer.Q4OS_PIN_COMMIT)
        self.assertEqual(upstream["license"]["source_blob"], importer.Q4OS_PIN_FILES[0][2])
        self.assertEqual(upstream["license"]["blob"], importer.Q4OS_PIN_FILES[1][2])
        self.assertIn(b"def get_uuid():", upstream["bytes"])
        notice_path, notice = importer.license_notice(
            upstream["repository"], upstream["commit"], upstream["license"], {},
            get=get, require_file_spdx=False)
        self.assertTrue(autonomy.NOTICE_PATH_RE.fullmatch(notice_path))
        self.assertIn(b"Source blob: " + importer.Q4OS_PIN_FILES[0][2].encode(), notice)
        self.assertIn(b"GNU GENERAL PUBLIC LICENSE", notice)
        with self.assertRaisesRegex(ValueError, "Q4OS_PIN_ROUTE"):
            get(upstream["repository"], "/git/blobs/" + self.base)
        with self.assertRaisesRegex(ValueError, "Q4OS_PIN_INVENTORY_MISMATCH"):
            importer.pinned_q4os_evidence([{"repository": importer.Q4OS_PIN_REPO,
                                           "sha": self.base, "roles": ["q4os"]}])

    def test_q4os_pin_rejects_modified_and_missing_bytes(self):
        import shutil
        import tempfile

        importer = autonomy.upstream_importer
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            destination = root / importer.Q4OS_PIN_DIRECTORY
            shutil.copytree(importer.reuse.ROOT / importer.Q4OS_PIN_DIRECTORY, destination)
            source = destination / importer.Q4OS_PIN_FILES[0][1]
            raw = source.read_bytes()
            source.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
            with self.assertRaisesRegex(ValueError, "Q4OS_PIN_BLOB_MISMATCH"):
                importer.pinned_q4os_evidence(autonomy.configured_sources(), root=root)
            source.unlink()
            with self.assertRaisesRegex(ValueError, "Q4OS_PIN_FILE_MISMATCH"):
                importer.pinned_q4os_evidence(autonomy.configured_sources(), root=root)

    def test_mint_reviewed_packaging_pin_and_notice_without_network(self):
        importer = autonomy.upstream_importer
        upstream, get = importer.pinned_mint_evidence(autonomy.configured_sources())
        self.assertEqual(upstream["repository"], importer.MINT_PIN_REPO)
        self.assertEqual(upstream["commit"], importer.MINT_PIN_COMMIT)
        self.assertEqual(upstream["license"]["spdx"], "GPL-2.0-or-later")
        self.assertIn(b"/cdrom/casper/vmlinuz", upstream["bytes"])
        self.assertIn(b"/cdrom/casper/initrd.lz", upstream["bytes"])
        self.assertNotIn(b"os.system", upstream["bytes"])
        notice = importer.license_notice(upstream["repository"], upstream["commit"],
                                         upstream["license"], {}, get=get, require_file_spdx=False)
        self.assertIsNotNone(notice)
        self.assertIn(b"License: GPL-2.0-or-later", notice[1])
        self.assertIn(b"Files: *", notice[1])
        self.assertIsNone(importer.license_notice(upstream["repository"], upstream["commit"],
                                                 dict(upstream["license"], spdx="MIT"), {},
                                                 get=get, require_file_spdx=False))
        with self.assertRaises(ValueError):
            importer.pinned_mint_evidence([{"repository": importer.MINT_PIN_REPO,
                                            "sha": "a"*40, "roles": ["mint"]}])
        with self.assertRaises(ValueError):
            get(importer.MINT_PIN_REPO, "/unapproved")

    def test_upstream_search_does_not_send_build_scripts_to_agent(self):
        repo = "calamares/calamares"
        source = {"repository": repo, "sha": self.base, "roles": ["q4os"]}
        rows = [
            {"path": "ci/AppImage.sh", "type": "blob", "mode": "100644", "size": 20},
            {"path": "src/libcalamares/locale/cldr-extractor.py", "type": "blob", "mode": "100644", "size": 30},
            {"path": "src/modules/mount/main.py", "type": "blob", "mode": "100644", "size": 100},
        ]
        with (
            patch.object(autonomy.upstream_importer, "verify_repo_license", return_value={"spdx": "GPL-3.0"}),
            patch.object(autonomy.upstream_importer, "_fetch_verified_blob", return_value=b"# native runtime") as blob,
        ):
            selected = autonomy.search_upstream_for_gap(
                {"roles": ["q4os"], "keyword": "calamares"}, [source],
                get=lambda *_: {"tree": rows, "truncated": False},
            )
        self.assertEqual(selected["path"], "src/modules/mount/main.py")
        blob.assert_called_once()

    def test_reuse_file_license_requires_exact_source_and_matching_license(self):
        import base64

        importer = autonomy.upstream_importer
        repo = "calamares/calamares"
        source_path = "src/modules/bootloader/main.py"
        raw = b"# SPDX-FileCopyrightText: fixture\n# SPDX-License-Identifier: GPL-3.0-or-later\ndef check(): return True\n"
        license_raw = b"GNU GENERAL PUBLIC LICENSE\nVersion 3, 29 June 2007\n"
        source_sha, lic_sha = map(importer.git_blob_sha, (raw, license_raw))
        rows = [
            {"path": source_path, "sha": source_sha, "type": "blob", "mode": "100644"},
            {"path": "LICENSES/GPL-3.0-or-later.txt", "sha": lic_sha, "type": "blob", "mode": "100644"},
        ]
        tree = {"tree": rows, "truncated": False}
        blobs = {source_sha: raw, lic_sha: license_raw}

        def get(repository, route):
            self.assertEqual(repository, repo)
            if route == "":
                return {"full_name": repo, "private": False}
            if route == f"/git/trees/{self.base}?recursive=1":
                return tree
            sha = route.removeprefix("/git/blobs/")
            return {"sha": sha, "encoding": "base64", "size": len(blobs[sha]),
                    "content": base64.b64encode(blobs[sha]).decode()}

        lic = importer.verify_reuse_file_license(repo, self.base, source_path, raw, tree, get=get)
        self.assertEqual(lic["source_blob"], source_sha)
        self.assertEqual(lic["spdx"], "GPL-3.0-or-later")
        self.assertIsNone(importer.verify_reuse_file_license(repo, self.base, source_path,
                                                           raw + b"# changed", tree, get=get))
        self.assertIsNone(importer.verify_reuse_file_license(repo, self.base, source_path, raw,
                                                           {"tree": rows[:1]}, get=get))
        notice_path, notice = importer.license_notice(repo, self.base, lic, {}, get=get,
                                                      require_file_spdx=False)
        self.assertTrue(autonomy.NOTICE_PATH_RE.fullmatch(notice_path))
        self.assertIn(source_sha.encode(), notice)
        self.assertIn(b"SPDX-FileCopyrightText: fixture", notice)
        self.assertTrue(notice.endswith(license_raw))
        self.assertIsNone(importer.license_notice(repo, self.base, lic, {}, get=get))

    def test_native_upstream_precedes_hop_vm_reference_for_native_gap(self):
        native = "calamares/calamares"
        hop = "Arjun-Ingole/hop"
        sources = [{"repository": repo, "sha": self.base, "roles": ["q4os"]}
                   for repo in (hop, native)]
        rows = {
            native: [{"path": "src/modules/mount/main.py", "type": "blob", "mode": "100644", "size": 200}],
            hop: [{"path": "tools/vm/calamares/prepare.ps1", "type": "blob", "mode": "100644", "size": 10}],
        }
        with (
            patch.object(autonomy.upstream_importer, "verify_repo_license", return_value={"spdx": "GPL-3.0"}),
            patch.object(autonomy.upstream_importer, "_fetch_verified_blob", return_value=b"# native runtime"),
        ):
            selected = autonomy.search_upstream_for_gap(
                {"roles": ["q4os"], "keyword": "calamares"}, sources,
                get=lambda repo, _: {"tree": rows[repo], "truncated": False},
            )
            rejected = autonomy.search_upstream_for_gap(
                {"roles": ["q4os"], "keyword": "calamares"}, sources[:1],
                get=lambda repo, _: {"tree": rows[repo], "truncated": False},
            )
        self.assertEqual(selected["repository"], native)
        self.assertIsNone(rejected)

    def test_verified_upstream_license_is_bound_to_opencode_plan(self):
        import base64
        import hashlib

        import ast

        row = autonomy.functional.SPECS["hop-shrink-integration"]
        original = b"def plan_target_provisioning(*, x):\n    return {'writeAuthorized': False}\n"
        fixture = {
            "updates": {
                row["adapter"]: (
                    "def reclaimable_bytes(metadata):\n"
                    "    return metadata['currentBytes'] - metadata['targetBytes']\n"
                ),
                row["consumer"]: ast.unparse(autonomy.functional.expected_consumer(row, original)),
                row["test"]: (
                    "import unittest\n"
                    "from gaslux_hop_shrink_adapter import reclaimable_bytes\n"
                    "class ShrinkTests(unittest.TestCase):\n"
                    "    def test_shrink_bounds(self):\n"
                    "        self.assertEqual(reclaimable_bytes({'currentBytes': 8192, 'targetBytes': 6144}), 2048)\n"
                ),
            },
        }

        live = {
            autonomy.DEV_CI: ("100644", "blob", "3" * 40),
            "assets/live/gaslux_backend_provisioning.py": ("100644", "blob", "4" * 40),
        }
        gaps = autonomy.discover_functional_gaps(live)
        shrink_gap = next(g for g in gaps if g["id"] == "hop-shrink-integration")

        hop_sha = "e" * 40
        lic_raw = b"MIT License"
        lic_sha = hashlib.sha1(f"blob {len(lic_raw)}\0".encode() + lic_raw).hexdigest()
        shrink_raw = b"# Hop Shrink\nfunction Get-ShrinkBounds { return $true }\n"
        shrink_sha = hashlib.sha1(f"blob {len(shrink_raw)}\0".encode() + shrink_raw).hexdigest()
        routes = {
            "": {"full_name": "Arjun-Ingole/hop", "private": False, "default_branch": "main"},
            f"/license?ref={hop_sha}": {
                "path": "LICENSE", "sha": lic_sha, "license": {"spdx_id": "MIT"},
                "content": base64.b64encode(lic_raw).decode(), "encoding": "base64", "size": len(lic_raw),
            },
            f"/git/trees/{hop_sha}": {"truncated": False, "tree": [{"path": "LICENSE", "sha": lic_sha, "type": "blob", "mode": "100644"}]},
            f"/git/trees/{hop_sha}?recursive=1": {"truncated": False, "tree": [{"path": "engine/Shrink.ps1", "sha": shrink_sha, "type": "blob", "mode": "100644"}]},
            f"/git/blobs/{shrink_sha}": {"sha": shrink_sha, "content": base64.b64encode(shrink_raw).decode(), "encoding": "base64", "size": len(shrink_raw)},
            f"/git/blobs/{lic_sha}": {"sha": lic_sha, "content": base64.b64encode(lic_raw).decode(), "encoding": "base64", "size": len(lic_raw)},
        }
        upstream = autonomy.search_upstream_for_gap(
            shrink_gap,
            [{"repository": "Arjun-Ingole/hop", "sha": hop_sha, "roles": ["mint"]}],
            get=lambda r, route: routes[route],
        )
        self.assertIsNotNone(upstream)
        self.assertEqual(upstream["path"], "engine/Shrink.ps1")

        witness = {"opencode_version": "1.19.6", "provider": "zen", "model": "deepseek-v4.1-flash-free",
                   "cases": 1, "tested_sha256": "a" * 64}
        with (
            patch.object(autonomy, "required_ci_bytes", return_value=(b"", [])),
            patch.object(autonomy, "_fetch_blob_map", return_value={row["consumer"]: original}),
        ):
            plan = autonomy.build_generated_plan(
                shrink_gap, self.base, upstream, {path: text.encode() for path, text in fixture["updates"].items()}, live,
                fetch_live_bytes=lambda path: b"# provisioning\n", get=lambda repo, route: routes[route], witness=witness,
            )
        self.assertEqual(plan["prefix"], autonomy.GEN_PREFIX)
        self.assertIn("assets/live/gaslux_hop_shrink_adapter.py", plan["updates_bytes"])
        self.assertIn("auto_tests/tests/test_hop_shrink_adapter.py", plan["updates_bytes"])
        self.assertIn(f"docs/upstream-licenses/arjun-ingole-hop-{hop_sha[:12]}.txt", plan["updates_bytes"])
        self.assertIn("zen/deepseek-v4.1-flash-free", plan["body"])

    def test_gen_prefix_artifact_validation_integrator_and_ci_repair(self):
        import base64
        import tempfile

        live = {
            autonomy.DEV_CI: ("100644", "blob", "3" * 40),
        }
        mod_bytes = b"def ok():\n    return True\n"
        test_bytes = b"import unittest\nclass T(unittest.TestCase):\n    def test_ok(self):\n        self.assertTrue(True)\n"
        with tempfile.TemporaryDirectory() as td:
            cand = Path(td) / "gen-candidate.json"
            cand.write_text(
                autonomy.json.dumps({
                    "schema": "gaslux-gen-candidate-v1",
                    "base": self.base,
                    "status": "ready",
                    "task_id": "hop-shrink-111111111111",
                    "source_sha": "1" * 40,
                    "prefix": autonomy.GEN_PREFIX,
                    "commit_msg": "feat(autonomy): hop shrink",
                    "title": "dev: hop-shrink via generalized inference",
                    "body": "summary",
                    "updates_b64": {
                        "assets/live/gaslux_hop_shrink_adapter.py": base64.b64encode(mod_bytes).decode(),
                        "auto_tests/tests/test_hop_shrink_adapter.py": base64.b64encode(test_bytes).decode(),
                    },
                }),
                encoding="utf-8",
            )
            with patch.object(autonomy, "required_ci_bytes", return_value=(b"", [])):
                plan = autonomy.load_and_validate_candidate(cand, self.base, live)
            self.assertIsNotNone(plan)
            self.assertEqual(plan["prefix"], autonomy.GEN_PREFIX)

        head = "c" * 40
        gen_pr = {
            "number": 500,
            "state": "open",
            "user": {"id": autonomy.PUBLISHER_ID, "login": autonomy.PUBLISHER_LOGIN, "type": "Bot"},
            "head": {"ref": f"{autonomy.GEN_PREFIX}hop-shrink-{self.base}", "sha": head, "repo": {"full_name": autonomy.REPO}},
            "base": {"ref": "dev", "sha": self.base, "repo": {"full_name": autonomy.REPO}},
        }
        base_tree = {autonomy.DEV_CI: ("100644", "blob", "3" * 40)}
        head_tree = {
            **base_tree,
            "assets/live/gaslux_hop_shrink_adapter.py": ("100644", "blob", "a" * 40),
            "auto_tests/tests/test_hop_shrink_adapter.py": ("100644", "blob", "b" * 40),
        }
        with (
            patch.object(autonomy, "api", side_effect=lambda m, r, *a, **kw: {"parents": [{"sha": self.base}]} if r == f"/git/commits/{head}" else {}),
            patch.object(autonomy, "tree", side_effect=lambda s: base_tree if s == self.base else head_tree),
            patch.object(autonomy, "_fetch_blob_map", return_value={
                "assets/live/gaslux_hop_shrink_adapter.py": mod_bytes,
                "auto_tests/tests/test_hop_shrink_adapter.py": test_bytes,
            }),
            patch.object(autonomy, "required_ci_bytes", return_value=(b"", [])),
        ):
            self.assertTrue(autonomy.validate_published_gen_pr(gen_pr, self.base, base_tree))


    def test_mint_generation_requires_legacy_backend_workflow(self):
        self.pr["head"]["ref"] = f"{autonomy.GEN_PREFIX}mint-live-installer-integration-ruff-contract-v2-{'c' * 12}-{self.base}"
        with (
            patch.object(autonomy, "WORKFLOWS", {}),
            patch.object(autonomy, "api", return_value={"workflow_runs": []}) as api,
        ):
            self.assertEqual(autonomy.ci_state(self.pr), "waiting")
            self.assertIn("/actions/workflows/multidistro-legacy-backend.yml/runs?", api.call_args.args[1])
        self.assertEqual(autonomy.generation_format("mint-live-installer-integration"), "ruff-contract-v2")
        self.assertEqual(autonomy.generation_format("test-gap-other"), autonomy.GEN_FORMAT)

if __name__ == "__main__":
    unittest.main()
