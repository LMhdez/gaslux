"""Offline, adversarial task-triage tests. No GH writes in tests."""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1] / "tools/gaslux_agent_task_triage.py"
SPEC = importlib.util.spec_from_file_location("gaslux_agent_task_triage", SCRIPT)
assert SPEC and SPEC.loader
import sys
sys.path.insert(0, str(SCRIPT.parent))
triage = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(triage)


def example_goal(root: Path) -> None:
    platforms = [
        "windows10-bios-mbr", "windows10-uefi-gpt", "windows11-uefi-gpt",
    ]
    goal = {
        "schema_version": 1, "platforms": platforms,
        "gates": list(triage.discover_goal_backlog.__globals__["GATES"]),
        "automatic_safe_gates": [
            "source-authenticity", "windows-preflight",
        ],
        "protected_gates": list(
            triage.discover_goal_backlog.__globals__["GATES"][2:]
        ),
        "backends": [
            {
                "id": role, "priority": i,
                "platforms": platforms[1:] if role == "bazzite" else platforms,
                "issue_numbers": [3, 71] if role == "cachyos"
                                 else [254] if role == "bazzite" else [],
            }
            for i, role in enumerate(triage.TASKS)
        ],
    }
    docs = root / "docs/autonomy"
    docs.mkdir(parents=True)
    (docs / "goal.json").write_text(json.dumps(goal))
    (docs / "evidence.json").write_text(json.dumps({
        "schema_version": 1, "records": [],
    }))


class TaskTriageTests(unittest.TestCase):
    def backlog(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            example_goal(root)
            return triage.discover_goal_backlog(root)

    def test_requires_exact_status_and_denies_code_authority(self):
        backlog = self.backlog()
        self.assertEqual(triage.choose(backlog, [], [])["role"], "mint")
        self.assertEqual(triage.choose(backlog, [], [])["status"],
                         "ready_for_scope_review")
        for tamper in ("pending", "idle", "verified"):
            with self.subTest(tamper=tamper):
                bad = dict(backlog, status=tamper)
                with self.assertRaises(ValueError):
                    triage.choose(bad, [], [])
        backlog["next_gates"][0]["code_authorized"] = True
        with self.assertRaises(ValueError):
            triage.choose(backlog, [], [])

    def task_marker_issue(self, *, author="github-actions[bot]", repo=None):
        task = {"role": "mint", "platform": "windows10-bios-mbr",
                "gate": "source-authenticity"}
        payload = triage.issue_payload(task, "a" * 40)
        return {
            "number": 99, "title": payload["title"], "body": payload["body"],
            "state": "open", "repository_url": repo or triage.API,
            "user": {"login": author, "type": "Bot"},
        }

    def task_claim_pr(self, *, repo=None, author="github-actions[bot]"):
        return {
            "head": {"ref": "bot/gaslux-feature-mint-" + "a" * 12,
                     "repo": {"full_name": repo or triage.REPO}},
            "base": {"ref": "dev", "repo": {"full_name": triage.REPO}},
            "user": {"login": author, "type": "Bot"},
        }

    def test_existing_bot_pr_and_existing_issue_defer_not_duplicate(self):
        backlog = self.backlog()
        self.assertEqual(
            triage.choose(backlog, [self.task_claim_pr()], [])["role"],
            "zorin",
        )
        issue = self.task_marker_issue()
        self.assertEqual(triage.choose(backlog, [], [issue])["role"], "zorin")
        self.assertEqual(
            triage.choose(backlog, [], [issue])["pending"][0]["status"],
            "already_queued",
        )

    def test_f40301_foreign_fork_or_author_cannot_claim_bot_pr(self):
        backlog = self.backlog()
        outsider = self.task_claim_pr(author="outside-contributor")
        outsider["user"]["type"] = "User"
        for forged in [
            self.task_claim_pr(repo="attacker/gaslux"), outsider,
        ]:
            with self.subTest(forged=forged):
                result = triage.choose(backlog, [forged], [])
                self.assertEqual(result["role"], "mint")
                self.assertEqual(result["status"], "ready_for_scope_review")

    def test_f40301_foreign_issue_marker_cannot_claim_task(self):
        backlog = self.backlog()
        for forged in [
            self.task_marker_issue(author="external-user"),
            self.task_marker_issue(repo="https://api.github.com/repos/other/gaslux"),
            dict(self.task_marker_issue(), title="unrelated support request"),
            dict(self.task_marker_issue(), body=(
                "User pasted a marker\n" + self.task_marker_issue()["body"]
            )),
        ]:
            with self.subTest(forged=forged):
                result = triage.choose(backlog, [], [forged])
                self.assertEqual(result["role"], "mint")
        self.assertEqual(
            triage.trusted_task_keys([self.task_marker_issue()]),
            {("mint", "windows10-bios-mbr", "source-authenticity")},
        )

    def test_f40301_owner_issue_unrelated_to_platform_and_gate_not_deduped(self):
        backlog = self.backlog()
        backlog["next_gates"][0]["related_issues"] = [90017]
        issue = {
            "number": 90017, "title": "Mint application icon design",
            "state": "open", "repository_url": triage.API,
            "user": {"login": "LMhdez", "type": "User"},
        }
        # Owner identity and backend word do not prove source-authenticity scope.
        result = triage.choose(backlog, [], [issue])
        self.assertEqual(result["role"], "mint")

    def test_f40301_vetted_cachyos_bazzite_issue_scope_is_exact(self):
        backlog = self.backlog()
        for task in backlog["next_gates"][:-1]:
            task["related_issues"] = [3]
        legacy_cachyos = {
            "number": 3,
            "title": "CachyOS production-stability acceptance criteria (UEFI, dual boot, rollback)",
            "state": "open", "repository_url": triage.API,
            "user": {"login": "Dinisiho", "type": "User"},
        }
        # A legitimate broad source/provenance work tracker may match CachyOS,
        # but never Mint, Zorin, Pop!_OS or Q4OS through fake dev references.
        self.assertEqual(triage.choose(backlog, [], [legacy_cachyos])["role"], "mint")
        for task in backlog["next_gates"][:-1]:
            if task["role"] != "cachyos":
                task["related_issues"] = []
        self.assertEqual(
            triage.trusted_related_issues(
                [legacy_cachyos], "cachyos", "windows10-bios-mbr",
                "source-authenticity", [3]
            ),
            [3],
        )
        # #254 covers only Bazzite UEFI, no unrelated backend/firmware.
        bazzite = {
            "number": 254,
            "title": "Bazzite: bloquear promoção até provar ISO autenticada, write-set e recuperação Windows",
            "state": "open", "repository_url": triage.API,
            "user": {"login": "LMhdez", "type": "User"},
        }
        self.assertEqual(
            triage.trusted_related_issues(
                [bazzite], "bazzite", "windows10-uefi-gpt", "source-authenticity", [254]
            ), [254],
        )
        self.assertEqual(
            triage.trusted_related_issues(
                [bazzite], "bazzite", "windows10-bios-mbr", "source-authenticity", [254]
            ), [],
        )
        altered = dict(bazzite, title="Bazzite application icon design")
        self.assertEqual(
            triage.trusted_related_issues(
                [altered], "bazzite", "windows10-uefi-gpt", "source-authenticity", [254]
            ), [],
        )

    def test_f40303_known_app_bot_is_deduped_unknown_bot_fails_closed(self):
        backlog = self.backlog()
        app_name = "example-gaslux-app[bot]"  # fixture, NOT a claimed real app actor
        app = self.task_claim_pr(author=app_name)
        app["user"]["type"] = "Bot"
        result = triage.choose(backlog, [app], [], app_bot_login=app_name)
        self.assertEqual(result["role"], "zorin")
        self.assertEqual(result["pending"][0]["status"], "pending_existing_pr")
        with self.assertRaises(ValueError):
            triage.choose(backlog, [app], [], app_bot_login="")
        with self.assertRaises(ValueError):
            triage.choose(backlog, [app], [], app_bot_login="another-app[bot]")
        with self.assertRaises(ValueError):
            triage.choose(backlog, [app], [], app_bot_login="malformed-app")
        spoof = self.task_claim_pr(author="outside-user")
        spoof["user"]["type"] = "User"
        self.assertEqual(
            triage.choose(backlog, [spoof], [], app_bot_login=app_name)["role"], "mint"
        )

    def test_f40301_untrusted_dev_issue_reference_cannot_claim_task(self):
        backlog = self.backlog()
        backlog["next_gates"][0]["related_issues"] = [99999999]
        self.assertEqual(triage.choose(backlog, [], [])["role"], "mint")
        # Reusing an unrelated trusted issue ID is not sufficient.
        unrelated = {
            "number": 99999999, "title": "Zorin unrelated support request",
            "repository_url": triage.API, "state": "open",
            "user": {"login": "LMhdez"},
        }
        self.assertEqual(triage.choose(backlog, [], [unrelated])["role"],
                         "mint")
        unrelated["title"] = "Mint media authenticity scope review"
        # A title alone is NOT a trusted canonical gate binding.
        self.assertEqual(triage.choose(backlog, [], [unrelated])["role"],
                         "mint")
        unrelated["user"]["login"] = "external-user"
        self.assertEqual(triage.choose(backlog, [], [unrelated])["role"],
                         "mint")

    def test_bazzite_existing_issue_and_prohibited_bios(self):
        backlog = self.backlog()
        bazzite = backlog["next_gates"][-1]
        self.assertEqual(bazzite["platform"], "windows10-uefi-gpt")
        self.assertEqual(bazzite["related_issues"], [254])
        manual = []
        for role, issue_id in [
            ("mint", 10), ("zorin", 11), ("cachyos", 3),
            ("popos", 12), ("q4os", 13), ("bazzite", 254),
        ]:
            for task in backlog["next_gates"]:
                if task["role"] == role:
                    task["related_issues"] = [issue_id]
            manual.append({
                "number": issue_id, "state": "open",
                "title": f"{role.title()} lifecycle acceptance issue",
                "repository_url": triage.API,
                "user": {"login": "LMhdez"},
            })
        # Only explicit main-source issue-to-gate mappings may defer work.
        self.assertEqual(triage.choose(backlog, [], manual)["role"], "mint")
        # Isolate the Bazzite gate so upstream pending roles cannot short-circuit
        # the scope negative fixture.
        backlog["next_gates"] = [bazzite]
        bazzite["related_issues"] = []
        self.assertEqual(triage.choose(backlog, [], manual)["role"], "bazzite")
        bazzite["gate"] = "install"
        with self.assertRaises(ValueError):
            triage.choose(backlog, [], manual)

    def test_publisher_requires_unpaused_trusted_main(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            example_goal(root)
            common = {
                "GITHUB_REPOSITORY": triage.REPO,
                "GITHUB_REF": "refs/heads/main",
                "GITHUB_EVENT_NAME": "schedule",
                "GASLUX_AUTONOMY_PAUSED": "false",
            }
            for key, invalid in [
                ("GITHUB_REPOSITORY", "foreign/gaslux"),
                ("GITHUB_REF", "refs/heads/dev"),
                ("GITHUB_EVENT_NAME", "pull_request"),
                ("GASLUX_AUTONOMY_PAUSED", "true"),
            ]:
                with self.subTest(key=key), patch.dict(
                    "os.environ", dict(common, **{key: invalid}), clear=True
                ), patch.object(triage, "api") as call:
                    with self.assertRaises(RuntimeError):
                        triage.sync(root)
                    call.assert_not_called()

    def test_dry_run_never_posts_and_real_run_creates_one_scoped_issue(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            example_goal(root)
            sha = "b" * 40
            requests = []
            def fake_api(method, route, payload=None):
                requests.append((method, route, payload))
                if route == "/git/ref/heads/dev":
                    return {"object": {"sha": sha}}
                if route == "/pulls?state=open&per_page=100":
                    return []
                if route.startswith("/issues?"):
                    return []
                if method == "POST":
                    return {"number": 403}
                raise AssertionError("Unexpected API request")

            env = {
                "GITHUB_REPOSITORY": triage.REPO,
                "GITHUB_REF": "refs/heads/main",
                "GITHUB_EVENT_NAME": "workflow_dispatch",
                "GASLUX_AUTONOMY_PAUSED": "false",
            }
            with patch.dict("os.environ", env, clear=True), \
                 patch.object(triage.subprocess, "check_output",
                              return_value=sha + "\n"), \
                 patch.object(triage, "api", side_effect=fake_api):
                dry = triage.sync(root, dry_run=True)
                self.assertEqual(dry["status"], "dry_run")
                self.assertFalse(any(req[0] == "POST" for req in requests))
                actual = triage.sync(root)
                self.assertEqual(actual["status"], "review_issue_created")
                posts = [req for req in requests if req[0] == "POST"]
                self.assertEqual(len(posts), 1)
                self.assertIn("NEEDS_SCOPE_REVIEW", posts[0][2]["body"])
                self.assertIn("GASLUX-AUTOTASK:mint", posts[0][2]["body"])
                self.assertIn("no", posts[0][2]["body"].lower())

    def test_dev_moved_fails_before_issue_write(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            example_goal(root)
            env = {
                "GITHUB_REPOSITORY": triage.REPO,
                "GITHUB_REF": "refs/heads/main",
                "GITHUB_EVENT_NAME": "schedule",
            }
            with patch.dict("os.environ", env, clear=True), \
                 patch.object(triage.subprocess, "check_output",
                              return_value="a" * 40 + "\n"), \
                 patch.object(triage, "api", return_value={
                     "object": {"sha": "b" * 40},
                 }) as call:
                with self.assertRaisesRegex(RuntimeError, "Dev moved"):
                    triage.sync(root)
                self.assertEqual(call.call_count, 1)

    def test_api_cannot_be_used_for_arbitrary_write_or_secret_endpoint(self):
        for method, route in [
            ("POST", "/pulls"), ("DELETE", "/issues/3"),
            ("GET", "/actions/secrets"), ("POST", "/git/refs"),
        ]:
            with self.subTest(method=method, route=route):
                with self.assertRaises(ValueError):
                    triage.api(method, route)

    def test_workflow_passes_only_trusted_main_app_actor_setting(self):
        workflow = (SCRIPT.parents[2] /
                    ".github/workflows/gaslux-agent-feature-factory.yml").read_text()
        _, triage_job = workflow.split("  triage_missing_gates:\n", 1)
        # The fallback is the exact GitHub App actor observed on PR #407,
        # never a wildcard Bot or a value copied from untrusted dev.
        expected_actor_setting = (
            "GASLUX_PUBLISH_APP_BOT_LOGIN: "
            "${{ vars.GASLUX_PUBLISH_APP_BOT_LOGIN || "
            "'gaslux-autonomous-publisher[bot]' }}"
        )
        self.assertIn(expected_actor_setting, triage_job)
        self.assertEqual(triage_job.count(expected_actor_setting), 1)
        self.assertNotIn("GASLUX_PUBLISH_APP_PRIVATE_KEY", triage_job)

    def test_workflow_temporary_write_token_only_in_trusted_triage_job(self):
        workflow = (SCRIPT.parents[2] /
                    ".github/workflows/gaslux-agent-feature-factory.yml").read_text()
        before, triage_job = workflow.split("  triage_missing_gates:\n", 1)
        self.assertNotIn("issues: write", before)
        self.assertIn("      issues: write", triage_job)
        self.assertIn("github.ref == 'refs/heads/main'", triage_job)
        self.assertIn("vars.GASLUX_AUTONOMY_PAUSED != 'true'", triage_job)
        self.assertIn("needs.select.outputs.blocked == 'true'", triage_job)
        self.assertNotIn("GASLUX_PUBLISH_APP_PRIVATE_KEY", triage_job)
        self.assertNotIn("pull_request_target:", workflow)
        push, rest = workflow.split("  push:\n", 1)
        push_paths, pr_and_jobs = rest.split("  pull_request:\n", 1)
        pr_paths = pr_and_jobs.split("\npermissions:", 1)[0]
        for filename in (
            "auto_tests/tools/gaslux_agent_task_triage.py",
            "auto_tests/tests/test_gaslux_agent_task_triage.py",
        ):
            self.assertIn("      - " + filename, push_paths)
            self.assertIn("      - " + filename, pr_paths)


class AdmissionRepairTests(unittest.TestCase):
    HEAD, BASE = "a" * 40, "b" * 40
    ENV = {"GITHUB_REPOSITORY": triage.REPO, "GITHUB_REF": "refs/heads/main",
           "GITHUB_EVENT_NAME": "schedule"}

    def row(self, **changes):
        return {
            "pr": 395, "role": "zorin", "head": self.HEAD, "base": self.BASE,
            "exact_scope_verified": True, "current_base_verified": False,
            "ci_verified": True, "ci_workflow_provenance_verified": True,
            "technical_objection": False, "merge_authorized": False,
            "release_eligible": False, "next_action": "REFRESH_CANDIDATE_BASE",
            **changes,
        }

    def issue(self, **changes):
        return {
            **triage.repair_issue_payload(395, self.HEAD, self.BASE, "zorin"),
            "repository_url": triage.API, "state": "closed",
            "user": {"login": "github-actions[bot]", "id": 41898282},
            **changes,
        }

    def test_repair_requires_exact_stale_non_objection_verified_candidate(self):
        self.assertTrue(triage.repair_eligible(self.row(), 395, "zorin", self.HEAD))
        for changes in (
            {"head": self.BASE}, {"role": "bazzite"}, {"base": "bad"},
            {"pr": 396}, {"exact_scope_verified": False},
            {"current_base_verified": True}, {"ci_verified": False},
            {"ci_workflow_provenance_verified": False},
            {"technical_objection": True}, {"technical_objection": None},
            {"merge_authorized": True}, {"release_eligible": True},
            {"next_action": "VERIFY_IDENTITY_AND_SCOPE"},
        ):
            self.assertFalse(triage.repair_eligible(self.row(**changes), 395, "zorin", self.HEAD))

    def test_stable_issue_identity_ignores_base_and_closed_state(self):
        key = {(395, self.HEAD)}
        self.assertEqual(triage.repair_keys([self.issue()]), key)
        other = triage.repair_issue_payload(395, self.HEAD, "c" * 40, "zorin")
        self.assertEqual(triage.repair_keys([self.issue(**other)]), key)
        for changes in (
            {"user": {"login": "github-actions[bot]", "id": 1}},
            {"repository_url": "https://api.github.com/repos/fork/gaslux"},
            {"title": "unrelated"}, {"pull_request": {}},
            {"body": "copied marker\n" + self.issue()["body"]},
        ):
            self.assertEqual(triage.repair_keys([self.issue(**changes)]), set())

    def test_repair_creation_rechecks_live_scope_and_never_duplicates(self):
        import gaslux_distro_admission as admission
        inventory = {395: ("zorin", self.HEAD)}
        for scenario in ("created", "dry", "tracked", "objection", "drift", "race", "head"):
            with self.subTest(scenario=scenario):
                rows = [self.row(), self.row()]
                if scenario == "objection":
                    rows[1] = self.row(technical_objection=True)
                elif scenario == "drift":
                    rows[1] = self.row(base="c" * 40)
                history = [[self.issue()] if scenario == "tracked" else [],
                           [self.issue()] if scenario == "race" else []]
                inventories = [inventory, {} if scenario == "head" else inventory]
                with patch.dict("os.environ", self.ENV, clear=True), \
                     patch.object(admission, "discover_candidates", side_effect=inventories), \
                     patch.object(admission, "inspect", side_effect=rows), \
                     patch.object(triage, "all_issues", side_effect=history), \
                     patch.object(triage, "api", side_effect=[
                         {"object": {"sha": self.BASE}}, {"number": 800}
                     ]) as api:
                    result = triage.sync_admission_repair(dry_run=scenario == "dry")
                expected = {
                    "created": "repair_issue_created", "dry": "repair_dry_run",
                    "tracked": "no_repair_action", "objection": "repair_retry",
                    "drift": "repair_retry", "race": "repair_already_queued",
                    "head": "repair_retry",
                }
                self.assertEqual(result["status"], expected[scenario])
                posts = [call for call in api.call_args_list if call.args[0] == "POST"]
                self.assertEqual(len(posts), int(scenario == "created"))
                if posts:
                    self.assertEqual(posts[0].args[1], "/issues")
                    self.assertIn("NEEDS_SCOPE_REVIEW", posts[0].args[2]["body"])

    def test_repair_is_blocked_before_api_on_untrusted_event(self):
        for key, value in (("GITHUB_REF", "refs/heads/dev"),
                           ("GITHUB_REPOSITORY", "fork/gaslux"),
                           ("GITHUB_EVENT_NAME", "pull_request"),
                           ("GASLUX_AUTONOMY_PAUSED", "true")):
            with patch.dict("os.environ", dict(self.ENV, **{key: value}), clear=True), \
                 patch.object(triage, "api") as api:
                with self.assertRaises(RuntimeError):
                    triage.sync_admission_repair()
                api.assert_not_called()


class ImplementationDiscoveryTests(unittest.TestCase):
    def test_detects_explicit_stub_not_pass_or_conditional_or_private(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / triage.TASKS["zorin"][0]
            path.parent.mkdir(parents=True)
            path.write_text(
                'def new_capability():\n    """Pending native implementation."""\n'
                '    raise NotImplementedError("missing")\n'
                'def conditional(x):\n    if x:\n        raise NotImplementedError\n'
                'def noop():\n    pass\n'
                'def _private():\n    raise NotImplementedError\n'
                'raise RuntimeError("must never execute source")\n')
            rows = triage.discover_missing_implementations(root)
            self.assertEqual([(r["role"], r["symbol"]) for r in rows],
                             [("zorin", "new_capability")])
            self.assertFalse(rows[0]["code_authorized"])
            self.assertFalse(rows[0]["release_eligible"])
            key = rows[0]["key"]
            path.write_text("# unrelated revision\n" + path.read_text())
            self.assertEqual(triage.discover_missing_implementations(root)[0]["key"], key)

    def test_rejects_symlink_source(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / triage.TASKS["zorin"][0]
            path.parent.mkdir(parents=True)
            outside = root / "untrusted.py"
            outside.write_text("def missing():\n    raise NotImplementedError\n")
            path.symlink_to(outside)
            with self.assertRaises(ValueError):
                triage.discover_missing_implementations(root)


    def test_missing_api_has_existing_test_witness_and_no_execution(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source, test, _ = triage.TASKS["zorin"]
            path = root / source
            path.parent.mkdir(parents=True)
            path.write_text("def available():\n    return 1\n")
            suite = root / "auto_tests/tests" / test
            suite.parent.mkdir(parents=True)
            module = path.stem
            suite.write_text(
                f"from {module} import missing_api, available, unused_api\n"
                "def test_requested():\n    assert missing_api() == available()\n"
            )
            rows = triage.discover_missing_implementations(root)
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["symbol"], "missing_api")
            self.assertEqual(rows[0]["reason"], "TEST_REQUIRES_MISSING_API")
            self.assertEqual(rows[0]["witness"], "auto_tests/tests/" + test)
            self.assertFalse(rows[0]["code_authorized"])
            path.write_text("def __getattr__(name):\n    return None\n")
            self.assertEqual(triage.discover_missing_implementations(root), [])


class HistoricalRoutingTests(unittest.TestCase):
    def test_unique_history_routed_once_and_no_mutation_of_pr(self):
        import gaslux_agent_reconcile as rec
        import gaslux_distro_admission as admission
        env = {"GITHUB_REPOSITORY": triage.REPO, "GITHUB_REF": "refs/heads/main",
               "GITHUB_EVENT_NAME": "schedule", "GASLUX_AUTONOMY_PAUSED": "false"}
        head, base = "a" * 40, "b" * 40
        row = {"status": "UNIQUE_COMMITS_REQUIRE_RECONCILIATION", "pr": 42,
               "head": head, "base": base, "target": "dev", "unique_head_commits": 3}
        repo = {"full_name": triage.REPO}
        pr = {"state": "open", "head": {"sha": head, "repo": repo},
              "base": {"ref": "dev", "sha": base, "repo": repo}}
        title = "[GASLUX-RECONCILE] #42: preserve unique changes"
        issue = {"user": {"id": 41898282, "login": "github-actions[bot]"},
                 "repository_url": triage.API, "title": title,
                 "body": f"<!-- GASLUX-HISTORICAL-RECONCILE-V1:42:{head} -->"}
        for scenario in ("valid", "dry", "duplicate", "drift", "integrated"):
            writes = []
            def read(method, route):
                self.assertEqual(method, "GET")
                if route == "/pulls/42":
                    return pr
                if route.startswith("/compare/"):
                    return {"behind_by": 3}
                if route == "/git/ref/heads/dev":
                    return {"object": {"sha": "c" * 40 if scenario == "drift" else base}}
                self.fail(route)
            def write(method, route, payload):
                self.assertEqual((method, route), ("POST", "/issues"))
                writes.append(payload)
                return {"number": 501}
            item = dict(row, status="ANCESTRY_PRESENT_REVIEW_CLOSURE") if scenario == "integrated" else row
            with patch.dict("os.environ", env, clear=True), \
                 patch.object(rec, "historical_inventory", return_value={"findings": [item]}), \
                 patch.object(triage, "all_issues", return_value=[issue] if scenario == "duplicate" else []), \
                 patch.object(admission, "api", side_effect=read), patch.object(triage, "api", side_effect=write):
                result = triage.sync_historical_reconciliation(dry_run=scenario == "dry")
            self.assertEqual(result["status"] == "historical_reconciliation_routed", scenario == "valid")
            self.assertEqual(len(writes), int(scenario == "valid"))

    def test_reconcile_issue_closes_only_when_pr_is_merged_and_guards_patch_allowlist(self):
        import gaslux_agent_reconcile as rec
        import gaslux_distro_admission as admission
        env = {"GITHUB_REPOSITORY": triage.REPO, "GITHUB_REF": "refs/heads/main",
               "GITHUB_EVENT_NAME": "schedule", "GASLUX_AUTONOMY_PAUSED": "false"}
        head, base, merge_sha, target_sha = "a" * 40, "b" * 40, "d" * 40, "e" * 40
        repo = {"full_name": triage.REPO}
        base_issue = {
            "number": 594,
            "state": "open",
            "user": {"id": 41898282, "login": "github-actions[bot]"},
            "repository_url": triage.API,
            "title": "[GASLUX-RECONCILE] #593: preserve unique changes",
            "body": (
                f"<!-- GASLUX-HISTORICAL-RECONCILE-V1:593:{head} -->\n\n"
                f"Historical PR #593, exact HEAD {head}, target dev at {base}.\n"
            ),
        }
        valid_pr = {
            "state": "closed",
            "merged": True,
            "merged_at": "2026-12-22T18:38:20Z",
            "merge_commit_sha": merge_sha,
            "head": {"sha": head, "repo": repo},
            "base": {"ref": "dev", "repo": repo},
        }
        res_marker = f"<!-- GASLUX-RECONCILE-RESOLVED:593:{head}:{merge_sha} -->"
        ok_reach = {"status": "ahead", "behind_by": 0, "merge_base_commit": {"sha": merge_sha}}
        identical_reach = {"status": "identical", "behind_by": 0, "merge_base_commit": {"sha": merge_sha}}
        for scenario, issue_obj, pr_info, reach_obj, fresh_obj, comments, expected_status, expected_ops in (
            ("merged", base_issue, valid_pr, ok_reach, base_issue, [],
             "historical_reconciliation_issue_closed", ["POST", "PATCH"]),
            ("dry_merged", base_issue, valid_pr, identical_reach, base_issue, [],
             "historical_reconciliation_issue_close_dry_run", []),
            ("closed_unmerged", base_issue, dict(valid_pr, merged=False, merged_at=None, merge_commit_sha=None),
             ok_reach, base_issue, [], "no_unclaimed_historical_reconciliation", []),
            ("still_open", base_issue, dict(valid_pr, state="open", merged=False, merged_at=None, merge_commit_sha=None),
             ok_reach, base_issue, [], "no_unclaimed_historical_reconciliation", []),
            ("changed_head", base_issue, dict(valid_pr, head={"sha": "c" * 40, "repo": repo}),
             ok_reach, base_issue, [], "no_unclaimed_historical_reconciliation", []),
            ("retargeted", base_issue, dict(valid_pr, base={"ref": "main", "repo": repo}),
             ok_reach, base_issue, [], "no_unclaimed_historical_reconciliation", []),
            ("foreign_repo", base_issue, dict(valid_pr, head={"sha": head, "repo": {"full_name": "other/gaslux"}}),
             ok_reach, base_issue, [], "no_unclaimed_historical_reconciliation", []),
            ("unreachable_merge", base_issue, valid_pr,
             {"status": "diverged", "behind_by": 1, "merge_base_commit": {"sha": base}},
             base_issue, [], "no_unclaimed_historical_reconciliation", []),
            ("wrong_merge_base", base_issue, valid_pr,
             {"status": "ahead", "behind_by": 0, "merge_base_commit": {"sha": base}},
             base_issue, [], "no_unclaimed_historical_reconciliation", []),
            ("noncanonical_title", dict(base_issue, title="Custom title"), valid_pr, ok_reach, base_issue, [],
             "no_unclaimed_historical_reconciliation", []),
            ("pr_via_issues_endpoint", dict(base_issue, pull_request={"url": "x"}), valid_pr, ok_reach, base_issue, [],
             "no_unclaimed_historical_reconciliation", []),
            ("drift_on_reread", base_issue, valid_pr, ok_reach, dict(base_issue, state="closed"), [],
             "historical_reconciliation_issue_drift", []),
            ("partial_write_idempotent_retry", base_issue, valid_pr, ok_reach, base_issue,
             [{"user": {"id": 41898282, "login": "github-actions[bot]"}, "body": res_marker + "\n\ndone"}],
             "historical_reconciliation_issue_closed", ["PATCH"]),
        ):
            writes = []
            def read(method, route, data=pr_info, reach=reach_obj):
                self.assertEqual(method, "GET")
                if route == "/pulls/593":
                    return data
                if route == "/git/ref/heads/dev":
                    return {"object": {"sha": target_sha}}
                if route == f"/compare/{merge_sha}...{target_sha}":
                    return reach
                self.fail(route)
            def issue_api(method, route, payload=None, fresh=fresh_obj, existing=comments):
                if method == "GET" and route == "/issues/594":
                    return fresh
                if method == "GET" and route == "/issues/594/comments?per_page=100":
                    return existing
                writes.append((method, route, payload))
                return {"state": "closed"} if method == "PATCH" else {"id": 1}
            with patch.dict("os.environ", env, clear=True), \
                 patch.object(rec, "historical_inventory", return_value={"findings": []}), \
                 patch.object(triage, "all_issues", return_value=[issue_obj]), \
                 patch.object(admission, "api", side_effect=read), \
                 patch.object(triage, "api", side_effect=issue_api):
                result = triage.sync_historical_reconciliation(dry_run=(scenario == "dry_merged"))
            self.assertEqual(result["status"], expected_status, scenario)
            self.assertEqual([w[0] for w in writes], expected_ops, scenario)

        # Exercise the REAL gaslux_agent_integrate.api route guard for SAFETY-599-03.
        import io
        import urllib.request
        import gaslux_agent_integrate as integrate
        seen_routes = []
        class _Resp(io.BytesIO):
            def __enter__(self):
                return self
            def __exit__(self, *exc):
                return False
        def fake_urlopen(req, timeout=None):
            route = req.full_url.removeprefix(triage.API)
            seen_routes.append(route)
            if route == "/pulls/593":
                payload = valid_pr
            elif route == "/git/ref/heads/dev":
                payload = {"object": {"sha": target_sha}}
            elif route == f"/compare/{merge_sha}...{target_sha}":
                payload = ok_reach
            else:
                self.fail(f"Unexpected route: {route}")
            return _Resp(json.dumps(payload).encode())
        with patch.dict("os.environ", dict(env, GH_TOKEN="fixture"), clear=True), \
             patch.object(rec, "historical_inventory", return_value={"findings": []}), \
             patch.object(triage, "all_issues", return_value=[base_issue]), \
             patch.object(admission, "api", integrate.api), \
             patch.object(urllib.request, "urlopen", side_effect=fake_urlopen):
            res = triage.sync_historical_reconciliation(dry_run=True)
        self.assertEqual(res["status"], "historical_reconciliation_issue_close_dry_run")
        self.assertEqual(seen_routes, [
            "/pulls/593",
            "/git/ref/heads/dev",
            f"/compare/{merge_sha}...{target_sha}",
        ])

        def unconfirmed_patch(method, route, payload=None):
            if method == "GET" and route == "/issues/594":
                return base_issue
            if method == "GET" and route == "/issues/594/comments?per_page=100":
                return []
            return {"state": "open"} if method == "PATCH" else {"id": 1}
        with patch.dict("os.environ", env, clear=True), \
             patch.object(rec, "historical_inventory", return_value={"findings": []}), \
             patch.object(triage, "all_issues", return_value=[base_issue]), \
             patch.object(admission, "api", side_effect=lambda m, r: (
                 valid_pr if r == "/pulls/593"
                 else {"object": {"sha": target_sha}} if r == "/git/ref/heads/dev"
                 else ok_reach)), \
             patch.object(triage, "api", side_effect=unconfirmed_patch):
            with self.assertRaisesRegex(RuntimeError, "did not confirm closure"):
                triage.sync_historical_reconciliation(dry_run=False)

        with patch.dict("os.environ", {"GH_TOKEN": "fixture"}, clear=True):
            for method, route, payload in (
                ("PATCH", "/issues/594", {"state": "open"}),
                ("PATCH", "/issues/594", {"state": "closed", "title": "hijack"}),
                ("PATCH", "/pulls/594", {"state": "closed"}),
                ("POST", "/issues/594/comments", {"body": ""}),
                ("POST", "/issues/594/comments", {"body": "x", "extra": 1}),
            ):
                with self.assertRaises(ValueError):
                    triage.api(method, route, payload)


class SupervisedFeedbackTests(unittest.TestCase):
    def test_authenticated_negative_review_is_routed_without_granting_authority(self):
        import gaslux_supervised_admission as gate
        import gaslux_distro_admission as admission
        from unittest.mock import patch
        head, base = "a" * 40, "b" * 40
        env = {"GITHUB_REPOSITORY": triage.REPO, "GITHUB_REF": "refs/heads/main",
               "GITHUB_EVENT_NAME": "schedule"}
        repo = {"full_name": triage.REPO}
        pr = {"state": "open", "head": {"sha": head, "repo": repo},
              "base": {"sha": base, "ref": "dev", "repo": repo},
              "user": {"id": 41898282, "login": "github-actions[bot]"}}
        for scenario in ("valid", "wrong_actor", "old_head", "comment", "paused", "changed_review"):
            review = {"id": 101, "user": {"id": 999 if scenario == "wrong_actor" else 123},
                      "commit_id": base if scenario == "old_head" else head,
                      "state": "COMMENTED" if scenario == "comment" else "CHANGES_REQUESTED"}
            calls, writes = [], []
            def get(method, route):
                self.assertEqual(method, "GET")
                if route == "/pulls/500":
                    return pr
                if route == "/git/ref/heads/dev":
                    return {"object": {"sha": base}}
                if route.endswith("/reviews?per_page=100"):
                    calls.append(route)
                    return [] if scenario == "changed_review" and len(calls) > 1 else [review]
                self.fail(route)
            def post(method, route, body):
                self.assertEqual((method, route), ("POST", "/issues"))
                writes.append(body)
                return {"number": 501}
            with patch.dict("os.environ", dict(env, GASLUX_AUTONOMY_PAUSED="true" if scenario == "paused" else ""), clear=True), \
                 patch.object(gate, "configured_reviewers", return_value=(123, {"zorin": 456})), \
                 patch.object(gate, "discover", return_value={500: ("zorin", gate.DYNAMIC_SCOPE, head)}), \
                 patch.object(admission, "api", side_effect=get), \
                 patch.object(triage, "all_issues", return_value=[]), \
                 patch.object(triage, "api", side_effect=post):
                if scenario == "paused":
                    with self.assertRaises(RuntimeError):
                        triage.sync_supervised_feedback()
                else:
                    result = triage.sync_supervised_feedback()
                    self.assertEqual(result["status"] == "supervised_feedback_routed", scenario == "valid")
            self.assertEqual(len(writes), int(scenario == "valid"))
            if writes:
                self.assertIn("never inherit approvals", writes[0]["body"])
                self.assertIn("pullrequestreview-101", writes[0]["body"])


if __name__ == "__main__":
    unittest.main()
