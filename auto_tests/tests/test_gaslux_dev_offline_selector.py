"""Verify offline selection excludes the separately gated real-QEMU suite."""

import ast
import contextlib
import importlib.util
import io
import itertools
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import yaml

from auto_tests.tools.observer_qemu_change_gate import (
    RELEVANT_PATHS,
    gate_allows,
    main,
    qemu_required,
)

ROOT = Path(__file__).resolve().parents[2]
OFFLINE = ROOT / ".github" / "workflows" / "gaslux-dev-autonomy-ci.yml"
QEMU = ROOT / ".github" / "workflows" / "observer-qemu-real-disk-readonly.yml"
QEMU_TEST = "auto_tests/tests/test_observer_qemu_real_disk_readonly.py"
QEMU_TESTS = (
    QEMU_TEST,
    "auto_tests/tests/test_authenticated_destination_readonly.py",
    "auto_tests/tests/test_auth_dest_128g_readonly.py",
)
ORDINARY_TEST = "auto_tests/tests/test_disk_identity_gate.py"
PUBLISHER_TEST = "auto_tests/tests/test_ai_rank_draft_publisher.py"
SELECTOR_TEST = "auto_tests/tests/test_gaslux_dev_offline_selector.py"


def load_workflow(path):
    return yaml.load(path.read_text(encoding="utf-8"), Loader=yaml.BaseLoader)


def find_bash():
    git_bash = Path(os.environ.get("PROGRAMFILES", "C:\\Program Files")) / "Git/bin/bash.exe"
    return str(git_bash) if os.name == "nt" and git_bash.is_file() else shutil.which("bash")


class OfflineSelectionTests(unittest.TestCase):
    @contextlib.contextmanager
    def real_git_repo(self, files):
        temp_root = os.environ.get("GASLUX_SELECTOR_TEST_TMPDIR") or os.environ.get("RUNNER_TEMP")
        with tempfile.TemporaryDirectory(dir=temp_root, prefix="gaslux-selector-git-") as temp:
            repo = Path(temp)

            def git(*args):
                command = ["git", *args]
                if args and args[0] in {"commit", "commit-tree"}:
                    command[1:1] = ["-c", "commit.gpgsign=false"]
                return subprocess.run(
                    command,
                    cwd=repo,
                    check=True,
                    capture_output=True,
                    timeout=30,
                )

            git("init", "--quiet")
            git("config", "user.name", "LMhdez")
            git("config", "user.email", "156089838+LMhdez@users.noreply.github.com")
            for name, content in files.items():
                path = repo / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content, encoding="utf-8")
            git("add", "--all")
            git("commit", "--quiet", "-m", "base")
            identity = git("show", "-s", "--format=%an <%ae>", "HEAD").stdout.decode().strip()
            self.assertEqual(identity, "LMhdez <156089838+LMhdez@users.noreply.github.com>")
            base = git("rev-parse", "HEAD").stdout.decode().strip()
            old_cwd = Path.cwd()
            os.chdir(repo)
            try:
                yield repo, git, base
            finally:
                os.chdir(old_cwd)

    @staticmethod
    def _commit_changes(git, message="candidate"):
        git("add", "--all")
        git("commit", "--quiet", "-m", message)

    @staticmethod
    def _qemu_required_for_both_events(base):
        return (
            qemu_required("pull_request", base, ""),
            qemu_required("push", "", base),
        )

    def test_shell_propagates_selector_failure(self):
        steps = load_workflow(OFFLINE)["jobs"]["gaslux-dev-offline"]["steps"]
        run = next(
            s["run"]
            for s in steps
            if s.get("name") == "Verify experimental backend and recovery contracts"
        )
        assignment = (
            "discovered_tests=" + run.split("discovered_tests=", 1)[1].split("\n)\n", 1)[0] + "\n)"
        )
        bash = find_bash()
        if not bash:
            self.skipTest("bash unavailable")
        script = (
            "set -euo pipefail\n"
            "python3() { return 73; }\n"
            f"{assignment}\n"
            "echo UNSAFE_CONTINUATION\n"
        )
        result = subprocess.run([bash, "-c", script], capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 73, result.stderr)
        self.assertNotIn("UNSAFE_CONTINUATION", result.stdout)

    def test_missing_baseline_runs_publisher_but_fails_job(self):
        steps = load_workflow(OFFLINE)["jobs"]["gaslux-dev-offline"]["steps"]
        run = next(
            s["run"]
            for s in steps
            if s.get("name") == "Verify experimental backend and recovery contracts"
        )
        tail = run.split("selector_baseline_missing=0\n", 1)[1]
        tail = tail.replace(
            '"$RUNNER_TEMP/dev-test/bin/python" -m pytest -o addopts= -v "${tests[@]}"',
            'fake_pytest "${tests[@]}"',
        )
        bash = find_bash()
        if not bash:
            self.skipTest("bash unavailable")
        script = (
            "set -euo pipefail\n"
            "tests=()\n"
            "fake_pytest() { printf 'RAN:%s\\n' \"$@\"; }\n"
            f"discovered_tests=$'GASLUX_DIFF_BASE_UNAVAILABLE\\n{PUBLISHER_TEST}'\n"
            "selector_baseline_missing=0\n"
            f"{tail}"
        )
        result = subprocess.run([bash, "-c", script], capture_output=True, text=True, timeout=30)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(f"RAN:{PUBLISHER_TEST}", result.stdout)
        self.assertIn("missing or invalid diff baseline", result.stderr)

    def test_publisher_selected_while_qemu_suites_remain_separately_gated(self):
        steps = load_workflow(OFFLINE)["jobs"]["gaslux-dev-offline"]["steps"]
        run = next(
            s["run"]
            for s in steps
            if s.get("name") == "Verify experimental backend and recovery contracts"
        )
        script = run.split("python3 - <<'PY'\n", 1)[1].split("\nPY\n", 1)[0]
        changes = "\n".join((*QEMU_TESTS, "auto_tests/tools/ai_rank_draft_publisher.py"))
        for base in ("a" * 40, "0" * 40):
            with self.subTest(base=base):
                selected = io.StringIO()
                with (
                    patch.dict(os.environ, {"PR_BASE_SHA": base}, clear=True),
                    patch.object(subprocess, "check_output", return_value=changes),
                    patch.object(Path, "glob", return_value=[]),
                    patch.object(Path, "is_file", return_value=True),
                    contextlib.redirect_stdout(selected),
                ):
                    exec(compile(script, str(OFFLINE), "exec"), {})
                paths = selected.getvalue().splitlines()
                self.assertIn(PUBLISHER_TEST, paths)
                self.assertTrue(set(QEMU_TESTS).isdisjoint(paths))

    def test_qemu_excluded_from_both_selection_paths(self):
        workflow = load_workflow(OFFLINE)
        steps = workflow["jobs"]["gaslux-dev-offline"]["steps"]
        run = next(
            s["run"]
            for s in steps
            if s.get("name") == "Verify experimental backend and recovery contracts"
        )
        script = run.split("python3 - <<'PY'\n", 1)[1].split("\nPY\n", 1)[0]
        defaults = run.split("tests=(\n", 1)[1].split("\n)", 1)[0].split()
        self.assertTrue(set(QEMU_TESTS).isdisjoint(defaults))
        original_is_file = Path.is_file
        original_read_text = Path.read_text

        def fake_is_file(path):
            tools = {
                f"auto_tests/tools/{Path(test).name.removeprefix('test_')}" for test in QEMU_TESTS
            }
            if path.as_posix() in tools:
                return True
            return original_is_file(path)

        def fake_read_text(path, *args, **kwargs):
            if path.as_posix() in QEMU_TESTS:
                return "pass"
            if path.as_posix() == PUBLISHER_TEST:
                return "import os\nos.environ['MOCKED_PUBLISHER']\n"
            return original_read_text(path, *args, **kwargs)

        for discovered, changed in ((False, True), (True, False), (True, True)):
            with self.subTest(discovered=discovered, changed=changed):
                selected = io.StringIO()
                lines = (list(QEMU_TESTS) if changed else []) + [ORDINARY_TEST, PUBLISHER_TEST]
                found = [Path(test) for test in QEMU_TESTS] if discovered else []
                found.append(Path(PUBLISHER_TEST))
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
                self.assertTrue(set(QEMU_TESTS).isdisjoint(paths))
                self.assertIn(ORDINARY_TEST, paths)
                self.assertIn(PUBLISHER_TEST, paths)
        self.assertIn(SELECTOR_TEST, run)

    def test_dedicated_qemu_workflow_remains_triggered_and_runs_suite(self):
        workflow = load_workflow(QEMU)
        self.assertIn("workflow_call", workflow["on"])
        self.assertNotIn("pull_request", workflow["on"])
        push = workflow["on"]["push"]
        self.assertNotIn("dev", push["branches"])
        self.assertIn("test/observer-qemu-real-disk-fd-readonly-20261122", push["branches"])
        self.assertIn("test/observer-qemu-guest-peer-origin-deny-20261122", push["branches"])
        for path in (*QEMU_TESTS, SELECTOR_TEST, ".github/workflows/gaslux-dev-autonomy-ci.yml"):
            self.assertIn(path, push["paths"])
        job = workflow["jobs"]["stopped-qemu-host-disk"]
        self.assertNotIn("if", job)
        self.assertNotIn("continue-on-error", job)
        step = next(s for s in job["steps"] if s.get("name", "").startswith("Launch QEMU"))
        self.assertNotIn("if", step)
        self.assertNotIn("continue-on-error", step)
        for test in QEMU_TESTS:
            self.assertIn(f"python -m pytest -q -s {test}", step["run"])
        self.assertIn("GASLUX_QEMU_PIN267_ROOT", step["env"])
        self.assertIn("GASLUX_QEMU_PIN286_ROOT", step["env"])

    def test_required_offline_check_fails_closed_without_qemu_success(self):
        jobs = load_workflow(OFFLINE)["jobs"]
        detector = jobs["observer-qemu-changes"]
        self.assertEqual(detector["steps"][0]["with"]["fetch-depth"], "0")
        called = jobs["observer-qemu-required"]
        self.assertEqual(called["uses"], "./.github/workflows/observer-qemu-real-disk-readonly.yml")
        self.assertEqual(called["needs"], "observer-qemu-changes")
        self.assertEqual(
            called["if"],
            "${{ always() && (needs.observer-qemu-changes.result != 'success' || "
            "needs.observer-qemu-changes.outputs.required != 'false') }}",
        )
        self.assertNotIn("continue-on-error", called)
        job = jobs["gaslux-dev-offline"]
        self.assertEqual(job["needs"], ["observer-qemu-changes", "observer-qemu-required"])
        self.assertEqual(job["if"], "${{ always() }}")
        self.assertEqual(job["steps"][0]["with"]["fetch-depth"], "0")
        guard = job["steps"][1]
        self.assertNotIn("if", guard)
        self.assertNotIn("continue-on-error", guard)
        self.assertEqual(guard["env"]["CHANGE_RESULT"], "${{ needs.observer-qemu-changes.result }}")
        self.assertEqual(
            guard["env"]["QEMU_REQUIRED"], "${{ needs.observer-qemu-changes.outputs.required }}"
        )
        self.assertEqual(
            guard["env"]["OBSERVER_QEMU_RESULT"], "${{ needs.observer-qemu-required.result }}"
        )
        self.assertEqual(
            guard["run"], "python3 auto_tests/tools/observer_qemu_change_gate.py --verify-gate"
        )
        for detector_result, required, qemu in itertools.product(
            ("success", "failure", "cancelled", "skipped", ""),
            ("true", "false", "", "unexpected"),
            ("success", "failure", "cancelled", "skipped", ""),
        ):
            expected = detector_result == "success" and (required, qemu) in {
                ("true", "success"),
                ("false", "skipped"),
            }
            self.assertEqual(gate_allows(detector_result, required, qemu), expected)
            env = {
                "CHANGE_RESULT": detector_result,
                "QEMU_REQUIRED": required,
                "OBSERVER_QEMU_RESULT": qemu,
            }
            with (
                patch.dict(os.environ, env, clear=True),
                patch.object(sys, "argv", ["gate", "--verify-gate"]),
            ):
                if expected:
                    main()
                else:
                    with self.assertRaises(SystemExit):
                        main()

    def test_change_detector_requires_qemu_on_unknown_and_errors(self):
        valid = "a" * 40
        for event, pr_base, before in (
            ("pull_request", "", valid),
            ("pull_request", "0" * 40, valid),
            ("push", valid, ""),
            ("push", valid, "not-a-sha"),
            ("workflow_dispatch", valid, valid),
        ):
            with (
                self.subTest(event=event, base=pr_base, before=before),
                patch.object(subprocess, "run") as git,
            ):
                self.assertTrue(qemu_required(event, pr_base, before))
                git.assert_not_called()
        for response in (
            [SimpleNamespace(returncode=1)],
            [SimpleNamespace(returncode=2)],
            [OSError("git missing")],
            [subprocess.TimeoutExpired("git", 45)],
            [SimpleNamespace(returncode=0), SimpleNamespace(returncode=2)],
            [SimpleNamespace(returncode=0), OSError("git diff failed")],
            [SimpleNamespace(returncode=0), subprocess.TimeoutExpired("git diff", 45)],
            [SimpleNamespace(returncode=0), SimpleNamespace(returncode=0, stdout=b"")],
            [SimpleNamespace(returncode=0), SimpleNamespace(returncode=0, stdout=b"docs/a.md")],
            [
                SimpleNamespace(returncode=0),
                SimpleNamespace(returncode=0, stdout=b"auto_tests/example.py\0"),
                SimpleNamespace(returncode=2),
            ],
        ):
            with (
                self.subTest(response=response),
                patch.object(subprocess, "run", side_effect=response),
            ):
                self.assertTrue(qemu_required("pull_request", valid, ""))

    def test_change_detector_relevant_and_unrelated_paths(self):
        valid = "b" * 40
        for event, pr_base, before in (
            ("pull_request", valid, ""),
            ("push", "", valid),
        ):
            for diff_code, expected in ((0, False), (1, True)):
                with (
                    self.subTest(event=event, diff_code=diff_code),
                    patch.object(
                        subprocess,
                        "run",
                        side_effect=[
                            SimpleNamespace(returncode=0),
                            SimpleNamespace(returncode=0, stdout=b"auto_tests/example.py\0"),
                            SimpleNamespace(returncode=diff_code),
                        ],
                    ) as git,
                ):
                    self.assertEqual(qemu_required(event, pr_base, before), expected)
                    names = git.call_args_list[1].args[0]
                    self.assertEqual(
                        names,
                        ["git", "diff", "--name-only", "-z", "--no-renames", valid, "HEAD", "--"],
                    )
                    diff = git.call_args_list[2].args[0]
                    self.assertIn("--no-renames", diff)
                    self.assertEqual(diff[4:7], [valid, "HEAD", "--"])
                    self.assertEqual(
                        set(diff[7:]), {f":(top,literal){path}" for path in RELEVANT_PATHS}
                    )

    def test_only_markdown_in_docs_skips_but_mixed_changes_use_existing_gate(self):
        valid = "b" * 40
        for event, pr_base, before in (
            ("pull_request", valid, ""),
            ("push", "", valid),
        ):
            for paths, diff_code, expected in (
                (
                    b"docs/CI_VM_EVIDENCE_INDEX.md\0docs/distro-backends/SHARED_CONTRACTS.md\0",
                    None,
                    False,
                ),
                (b"docs/CI_VM_EVIDENCE_INDEX.md\0auto_tests/installer_observer/a.py\0", 1, True),
                (b"docs/CI_VM_EVIDENCE_INDEX.md\0auto_tests/unrelated.py\0", 0, False),
                (b"docs/CI_VM_EVIDENCE_INDEX.md\0README.md\0", 0, False),
                (b"docs/CI_VM_EVIDENCE_INDEX.md\0docs/fixture.json\0", 0, False),
                (b"docs/new.md\0auto_tests/old.py\0", 0, False),
            ):
                responses = [
                    SimpleNamespace(returncode=0),
                    SimpleNamespace(returncode=0, stdout=paths),
                ]
                if diff_code is not None:
                    responses.append(SimpleNamespace(returncode=diff_code))
                with (
                    self.subTest(event=event, paths=paths),
                    patch.object(subprocess, "run", side_effect=responses) as git,
                ):
                    self.assertEqual(qemu_required(event, pr_base, before), expected)
                    self.assertEqual(git.call_count, len(responses))

    def test_real_git_docs_only_and_mixed_changes(self):
        with self.real_git_repo({"docs/base.md": "base\n"}) as (repo, git, base):
            (repo / "docs" / "change.md").write_text("docs-only\n", encoding="utf-8")
            self._commit_changes(git, "docs-only")
            self.assertEqual(self._qemu_required_for_both_events(base), (False, False))

        with self.real_git_repo({"docs/base.md": "base\n"}) as (repo, git, base):
            source = repo / "auto_tests" / "installer_observer" / "change.py"
            source.parent.mkdir(parents=True)
            source.write_text("changed = True\n", encoding="utf-8")
            (repo / "docs" / "change.md").write_text("mixed\n", encoding="utf-8")
            self._commit_changes(git, "mixed docs and relevant code")
            self.assertEqual(self._qemu_required_for_both_events(base), (True, True))

        with self.real_git_repo({"docs/base.md": "base\n"}) as (repo, git, base):
            (repo / "docs" / "change.md").write_text("docs\n", encoding="utf-8")
            (repo / "README.md").write_text("unrelated\n", encoding="utf-8")
            self._commit_changes(git, "docs and unrelated file")
            self.assertEqual(self._qemu_required_for_both_events(base), (False, False))

    def test_real_git_docs_rename_and_delete_are_listed_without_renames(self):
        with self.real_git_repo(
            {
                "docs/rename.md": "rename\n",
                "docs/delete.md": "delete\n",
            }
        ) as (repo, git, base):
            git("mv", "docs/rename.md", "docs/renamed.md")
            git("rm", "--quiet", "docs/delete.md")
            self._commit_changes(git, "docs rename and delete")
            changed = git(
                "diff", "--name-only", "-z", "--no-renames", base, "HEAD", "--"
            ).stdout.split(b"\0")
            self.assertEqual(
                set(changed[:-1]),
                {b"docs/rename.md", b"docs/renamed.md", b"docs/delete.md"},
            )
            self.assertEqual(self._qemu_required_for_both_events(base), (False, False))

    def test_real_git_source_rename_into_docs_and_source_delete_require_qemu(self):
        with self.real_git_repo(
            {
                "auto_tests/installer_observer/rename.py": "rename\n",
                "auto_tests/installer_observer/delete.py": "delete\n",
            }
        ) as (repo, git, base):
            (repo / "docs").mkdir()
            git("mv", "auto_tests/installer_observer/rename.py", "docs/renamed.md")
            git("rm", "--quiet", "auto_tests/installer_observer/delete.py")
            self._commit_changes(git, "source rename and delete")
            changed = git(
                "diff", "--name-only", "-z", "--no-renames", base, "HEAD", "--"
            ).stdout.split(b"\0")
            self.assertEqual(
                set(changed[:-1]),
                {
                    b"auto_tests/installer_observer/rename.py",
                    b"docs/renamed.md",
                    b"auto_tests/installer_observer/delete.py",
                },
            )
            self.assertEqual(self._qemu_required_for_both_events(base), (True, True))

    def test_real_git_invalid_nonancestor_base_requires_qemu(self):
        with self.real_git_repo({"docs/base.md": "base\n"}) as (repo, git, base):
            (repo / "docs" / "change.md").write_text("docs-only\n", encoding="utf-8")
            self._commit_changes(git, "docs-only")
            tree = git("rev-parse", "HEAD^{tree}").stdout.decode().strip()
            disconnected = git("commit-tree", tree, "-m", "unrelated root").stdout.decode().strip()
            self.assertEqual(len(disconnected), 40)
            self.assertEqual(
                subprocess.run(
                    ["git", "merge-base", "--is-ancestor", disconnected, "HEAD"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=30,
                    check=False,
                ).returncode,
                1,
            )
            invalid = "f" * 40
            self.assertNotEqual(
                subprocess.run(
                    ["git", "merge-base", "--is-ancestor", invalid, "HEAD"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=30,
                    check=False,
                ).returncode,
                0,
            )
            self.assertTrue(qemu_required("pull_request", disconnected, ""))
            self.assertTrue(qemu_required("push", "", disconnected))
            self.assertTrue(qemu_required("pull_request", invalid, ""))
            self.assertTrue(qemu_required("push", "", invalid))
            self.assertTrue(qemu_required("pull_request", "not-a-sha", ""))

    def test_relevance_covers_dedicated_workflow_trigger_paths(self):
        for path in (
            "auto_tests/installer_observer",
            "assets/live/libertix_disk_identity_gate.py",
            "auto_tests/tests/test_observer_host_fd_safety_fixes.py",
            "auto_tests/tests/test_observer_host_fd_dev_integration.py",
            "auto_tests/tests/test_guest_transport_peer_boundary.py",
            "auto_tests/tools/observer_qemu_change_gate.py",
            SELECTOR_TEST,
        ):
            self.assertIn(path, RELEVANT_PATHS)
        names = (
            QEMU.name,
            "contracts-authenticated-destination-readonly.yml",
            "auth-dest-128g-readonly.yml",
            "auth-dest-342-346-canonical.yml",
        )
        for name in names:
            workflow = load_workflow(QEMU.parent / name)
            for event in ("push", "pull_request"):
                if event not in workflow["on"]:
                    continue
                for path in workflow["on"][event].get("paths", []):
                    with self.subTest(workflow=name, event=event, path=path):
                        path = path.removesuffix("/**")
                        self.assertTrue(
                            any(
                                path == candidate or path.startswith(candidate + "/")
                                for candidate in RELEVANT_PATHS
                            ),
                            path,
                        )

    def test_relevance_covers_observer_workflow_local_dependencies(self):
        workflow = load_workflow(QEMU)
        runs = "\n".join(
            step.get("run", "") for step in workflow["jobs"]["stopped-qemu-host-disk"]["steps"]
        )
        roots = set(
            re.findall(
                r"(?<![a-zA-Z0-9_./-])((?:auto_tests|assets)/[a-zA-Z0-9_./-]+\.(?:py|toml))",
                runs,
            )
        )
        self.assertTrue(set(QEMU_TESTS).issubset(roots))
        pending = list(roots)
        visited = set()
        while pending:
            path = pending.pop()
            if path in visited:
                continue
            visited.add(path)
            with self.subTest(path=path):
                self.assertTrue(
                    any(
                        path == candidate or path.startswith(candidate + "/")
                        for candidate in RELEVANT_PATHS
                    ),
                    path,
                )
                file = ROOT / path
                self.assertTrue(file.is_file(), path)
                if file.suffix != ".py":
                    continue
                tree = ast.parse(file.read_text(encoding="utf-8"), filename=path)
                package = ".".join(file.relative_to(ROOT).parts[:-1])
                for node in ast.walk(tree):
                    modules = []
                    if isinstance(node, ast.Import):
                        modules.extend(alias.name for alias in node.names)
                    elif isinstance(node, ast.ImportFrom):
                        module = node.module or ""
                        if node.level:
                            module = importlib.util.resolve_name("." * node.level + module, package)
                        modules.append(module)
                        modules.extend(f"{module}.{alias.name}" for alias in node.names)
                    for module in modules:
                        if not module.startswith(("auto_tests.", "assets.")):
                            continue
                        dependency = module.replace(".", "/") + ".py"
                        if (ROOT / dependency).is_file() and dependency not in visited:
                            pending.append(dependency)

    def test_pinned_suites_repository_data_paths_are_relevant(self):
        data_paths = set()
        for test in QEMU_TESTS:
            tree = ast.parse((ROOT / test).read_text(encoding="utf-8"), filename=test)
            for node in ast.walk(tree):
                if not isinstance(node, ast.Constant) or not isinstance(node.value, str):
                    continue
                value = node.value
                if value.startswith(
                    (".github/", "auto_tests/", "assets/", "schemas/", "docs/")
                ) and value.endswith((".yml", ".yaml", ".json", ".toml")):
                    data_paths.add(value)
        self.assertIn(".github/workflows/observer-qemu-real-disk-readonly.yml", data_paths)
        for path in data_paths:
            with self.subTest(path=path):
                self.assertTrue(
                    any(
                        path == candidate or path.startswith(candidate + "/")
                        for candidate in RELEVANT_PATHS
                    ),
                    path,
                )
