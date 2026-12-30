import unittest
from pathlib import Path
import stat
import sys
import tempfile
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import gaslux_qwen_single_shot_guard as guard


class SingleShotGuardTests(unittest.TestCase):
    def setUp(self):
        self.head = "a" * 40
        self.dev = "b" * 40
        self.env = {
            "GITHUB_EVENT_NAME": "workflow_dispatch",
            "GITHUB_REPOSITORY": guard.REPOSITORY,
            "GITHUB_REF": guard.BRANCH,
            "GITHUB_ACTOR": "LMhdez",
            "GITHUB_RUN_ATTEMPT": "1",
            "INPUT_PREPARE": "true",
            "INPUT_HEAD": self.head,
            "INPUT_DEV": self.dev,
            "GITHUB_SHA": self.head,
        }
        self.refs = f"{self.head}\t{guard.BRANCH}\n{self.dev}\t{guard.DEV}\n"

    def test_only_exact_first_dispatch_and_matching_checkout_are_admitted(self):
        self.assertEqual(guard.admitted_context(self.env, self.head), (self.head, self.dev))
        for key, value in (("GITHUB_EVENT_NAME", "schedule"), ("GITHUB_REF", "refs/heads/main"),
                           ("GITHUB_REPOSITORY", "other/repo"),
                           ("GITHUB_ACTOR", "other"), ("GITHUB_RUN_ATTEMPT", "2"),
                           ("INPUT_PREPARE", "false"), ("INPUT_HEAD", "main"),
                           ("INPUT_DEV", "main"),
                           ("GITHUB_SHA", "c" * 40)):
            with self.subTest(key=key):
                env = dict(self.env, **{key: value})
                with self.assertRaisesRegex(ValueError, "SINGLE_SHOT_CONTEXT_REJECTED"):
                    guard.admitted_context(env, self.head)
        with self.assertRaisesRegex(ValueError, "SINGLE_SHOT_CONTEXT_REJECTED"):
            guard.admitted_context(self.env, "c" * 40)

    def test_stale_missing_or_duplicate_refs_are_denied(self):
        for refs in (self.refs.replace(self.dev, "c" * 40),
                     self.refs.splitlines()[0], self.refs + self.refs,
                     self.refs + f"{self.head}\trefs/heads/other\n"):
            with self.subTest(refs=refs):
                with self.assertRaisesRegex(ValueError, "SINGLE_SHOT_REF_REJECTED"):
                    guard.prepare(self.env, self.head, refs)

    def test_matching_refs_still_fail_closed_before_inference(self):
        with self.assertRaisesRegex(ValueError, "SINGLE_SHOT_TMP_POLICY_BLOCKED"):
            guard.prepare(self.env, self.head, self.refs)

    def test_scratch_requires_private_owned_project_directory(self):
        with tempfile.TemporaryDirectory(dir=".") as temp:
            root = Path(temp).resolve()
            scratch = root / ".gaslux-qwen-scratch"
            scratch.mkdir()
            env = {"GITHUB_WORKSPACE": str(root), **{
                key: str(scratch) for key in ("TMPDIR", "TMP", "TEMP")}}
            info = SimpleNamespace(st_mode=stat.S_IFDIR | 0o700, st_uid=123)
            with patch.object(guard.sys, "platform", "linux"), \
                 patch.object(guard.os, "geteuid", return_value=123, create=True), \
                 patch.object(guard.os, "access", return_value=True), \
                 patch.object(guard.Path, "cwd", return_value=root), \
                 patch.object(guard.Path, "lstat", return_value=info):
                self.assertEqual(guard.scratch_path(env), str(scratch))
                for bad_env in (dict(env, TMPDIR=str(root)),
                                dict(env, TMP=str(root)),
                                dict(env, TEMP=str(root)),
                                dict(env, GITHUB_WORKSPACE=str(root / "other"))):
                    with self.subTest(env=bad_env), \
                         self.assertRaisesRegex(ValueError, "^SINGLE_SHOT_SCRATCH_REJECTED$"):
                        guard.scratch_path(bad_env)
                for mode, uid in ((stat.S_IFDIR | 0o755, 123),
                                  (stat.S_IFDIR | 0o700, 456),
                                  (stat.S_IFLNK | 0o700, 123)):
                    info.st_mode, info.st_uid = mode, uid
                    with self.subTest(mode=mode, uid=uid), \
                         self.assertRaisesRegex(ValueError, "^SINGLE_SHOT_SCRATCH_REJECTED$"):
                        guard.scratch_path(env)

    def test_command_does_not_inherit_credentials_or_start_inference(self):
        with patch.dict(guard.os.environ, self.env, clear=True), \
             patch.object(guard, "scratch_path", return_value="project-scratch"), \
             patch.object(guard.subprocess, "check_output",
                          side_effect=[self.head + "\n", self.refs]) as command:
            with self.assertRaisesRegex(ValueError, "SINGLE_SHOT_TMP_POLICY_BLOCKED"):
                guard.main()
        self.assertEqual(len(command.call_args_list), 2)
        for call in command.call_args_list:
            self.assertEqual(call.args[0][0], "git")
            self.assertNotIn("GH_TOKEN", call.kwargs["env"])
            self.assertNotIn("GITHUB_TOKEN", call.kwargs["env"])
            for name in ("TMPDIR", "TMP", "TEMP"):
                self.assertEqual(call.kwargs["env"][name], "project-scratch")

    def test_workflow_guard_is_manual_read_only_and_cannot_start_model(self):
        root = Path(__file__).resolve().parents[2]
        text = (root / ".github" / "workflows" /
                "gaslux-dev-promotion-readiness.yml").read_text(encoding="utf-8")
        block = text.split("  qwen_prepare_guard:\n", 1)[1].split(
            "\n  promotion_readiness:\n", 1)[0]
        self.assertIn("github.event_name == 'workflow_dispatch'", block)
        self.assertIn("inputs.qwen_prepare == true", block)
        self.assertIn("github.ref == '" + guard.BRANCH + "'", block)
        self.assertIn("permissions:\n      contents: read", block)
        self.assertIn("persist-credentials: false", block)
        self.assertNotIn("secrets.", block)
        runs = [line.strip() for line in block.splitlines() if line.strip().startswith("run:")]
        uses = [line.strip() for line in block.splitlines() if line.strip().startswith("- uses:")]
        self.assertEqual(runs, ["run: |"])
        self.assertIn('mkdir "$GITHUB_WORKSPACE/.gaslux-qwen-scratch"', block)
        self.assertIn('export TMPDIR="$GITHUB_WORKSPACE/.gaslux-qwen-scratch"', block)
        self.assertIn("python3 -I -B auto_tests/tools/gaslux_qwen_single_shot_guard.py", block)
        self.assertEqual(uses, ["- uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262"])


if __name__ == "__main__":
    unittest.main()
