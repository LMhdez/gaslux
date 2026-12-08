import hashlib
import importlib.util
import io
import json
from pathlib import Path
import tarfile
import tempfile
import time
import unittest
from unittest.mock import patch, Mock

spec=importlib.util.spec_from_file_location("public_authority",
    Path(__file__).resolve().parents[1]/"tools/gaslux_public_authority.py")
C=importlib.util.module_from_spec(spec)
spec.loader.exec_module(C)

class BootstrapTests(unittest.TestCase):
    def setUp(self):
        now=int(time.time())
        self.record={"schema":"gaslux-public-authority-release-v1","public_sha":"a"*40,
                     "private_sha":"b"*40,"private_tree":"c"*40,"number":123,
                     "valid_from":now-5,"valid_until":now+300}
        digest=hashlib.sha256(C.canonical(self.record)).hexdigest()
        self.env={"GITHUB_ACTIONS":"true","GITHUB_REPOSITORY":C.PUBLIC,"GITHUB_REPOSITORY_ID":C.PUBLIC_ID,
                  "GITHUB_REF":"refs/heads/"+C.BRANCH,"GITHUB_WORKFLOW_REF":C.WORKFLOW,"GITHUB_JOB":C.JOB,
                  "GITHUB_EVENT_NAME":"workflow_dispatch","GITHUB_RUN_ATTEMPT":"1",
                  "RUNNER_ENVIRONMENT":"github-hosted","RUNNER_OS":"Linux","RUNNER_ARCH":"X64",
                  "GITHUB_SHA":"a"*40,"GITHUB_WORKFLOW_SHA":"a"*40,"EXPECTED_PUBLIC":"a"*40,
                  "EXPECTED_PRIVATE":"b"*40,"GASLUX_CONTROL_RELEASE_SHA":"b"*40,
                  "GASLUX_CONTROL_RELEASE_TREE":"c"*40,"EXPECTED_REVIEW":digest,"EXPECTED_RUN":"123",
                  "GITHUB_RUN_NUMBER":"123","GITHUB_RUN_ID":"42",
                  C.RECORD_VAR:json.dumps(self.record),C.DIGEST_VAR:digest}
    def test_source_disabled_by_default(self):
        self.assertFalse(C.ENABLED)
        with self.assertRaises(ValueError): C.context(self.env)
    def test_exact_context_only(self):
        with patch.object(C,"ENABLED",True):
            self.assertEqual(C.context(self.env),self.record)
            for k,value in (("GITHUB_REF","refs/heads/dev"),("GITHUB_EVENT_NAME","pull_request"),
                            ("GITHUB_RUN_ATTEMPT","2"),("GITHUB_JOB","select"),("GITHUB_REPOSITORY_ID","1"),
                            ("GITHUB_WORKFLOW_SHA","d"*40),("EXPECTED_PRIVATE","d"*40),
                            ("GASLUX_CONTROL_RELEASE_TREE","d"*40),("EXPECTED_RUN","124"),
                            ("GASLUX_CONTROL_NATIVE_TOKEN","forbidden")):
                with self.subTest(k=k),self.assertRaises(ValueError): C.context({**self.env,k:value})
    def test_duplicate_or_changed_review_record_denied(self):
        with self.assertRaises(ValueError): C.strict('{"a":1,"a":2}')
        with patch.object(C,"ENABLED",True):
            with self.assertRaises(ValueError): C.context({**self.env,C.RECORD_VAR:json.dumps({**self.record,"number":124})})
    def test_path_restrictions(self):
        for name in ("/absolute","a/../b","a//b","a/.git/x","a\\b","a/./b"):
            with self.subTest(name=name),self.assertRaises(ValueError): C.safe_path(name)
    def test_exact_archive_blobs_and_missing_file_denied(self):
        with tempfile.TemporaryDirectory() as raw:
            root=Path(raw);archive=root/"test.tar";dest=root/"dest";dest.mkdir()
            name=".github/main-bootstrap/successor_runtime.py"
            data=b"fixture"
            with tarfile.open(archive,"w") as tar:
                row=tarfile.TarInfo(name);row.size=len(data);tar.addfile(row,io.BytesIO(data))
            C.extract(archive,dest,{name:C.blob_hash(data)})
            self.assertEqual((dest/name).read_bytes(),data)
            for expected in ({name:"0"*40},{name:C.blob_hash(data),"missing":"0"*40}):
                with self.assertRaises(ValueError):
                    other=Path(tempfile.mkdtemp(dir=root));C.extract(archive,other,expected)
    def test_link_and_traversal_archive_denied(self):
        with tempfile.TemporaryDirectory() as raw:
            root=Path(raw)
            for idx,name,kind in ((1,"../escape",tarfile.REGTYPE),(2,"link",tarfile.SYMTYPE)):
                archive=root/(str(idx)+".tar");dest=root/str(idx);dest.mkdir()
                with tarfile.open(archive,"w") as tar:
                    row=tarfile.TarInfo(name);row.type=kind
                    if kind==tarfile.SYMTYPE: row.linkname="/etc/passwd"
                    tar.addfile(row)
                with self.assertRaises(ValueError): C.extract(archive,dest,{name:C.blob_hash(b"")})
    def test_manifest_recheck_detects_changed_source(self):
        with tempfile.TemporaryDirectory() as raw:
            root=Path(raw);src=root/"src";src.mkdir();f=src/"file";f.write_bytes(b"fixture")
            (root/"manifest.json").write_bytes(C.canonical({"private_sha":self.record["private_sha"],
                "private_tree":self.record["private_tree"],"blobs":{"file":C.blob_hash(b"fixture")}}))
            self.assertEqual(C.verify_source(self.record,root),src)
            f.write_bytes(b"changed")
            with self.assertRaises(ValueError): C.verify_source(self.record,root)
    def test_wrong_git_tree_stops_before_archive(self):
        with tempfile.TemporaryDirectory() as raw,patch.object(C,"git",
                side_effect=[b"",b"",self.record["private_sha"].encode(),b"0"*40]) as git:
            with self.assertRaises(ValueError): C.fetch(self.record,Path(raw),"github_pat_"+"a"*30)
            self.assertEqual(git.call_count,4)
    def test_execute_no_inherited_untrusted_environment_or_output(self):
        with tempfile.TemporaryDirectory() as raw:
            root=Path(raw);source=root/"src";source.mkdir()
            env={**self.env,**{k:"fixture-"+k for k in C.KEYS},"GASLUX_PUBLIC_RUN_TOKEN":"read",
                 "GH_TOKEN":"forbidden","GITHUB_ENV":"forbidden","UNTRUSTED":"forbidden"}
            with patch.object(C,"verify_source",return_value=source),patch.object(C.subprocess,"run",return_value=Mock(returncode=0)) as run:
                C.execute(self.record,root,env)
                kw=run.call_args.kwargs
                self.assertEqual(kw["stdout"],C.subprocess.DEVNULL)
                self.assertEqual(kw["stderr"],C.subprocess.DEVNULL)
                self.assertFalse({"GH_TOKEN","GITHUB_ENV","UNTRUSTED"}&set(kw["env"]))
                self.assertEqual(kw["env"]["GASLUX_PUBLIC_RUN_TOKEN"],"read")
    def test_readonly_fetch_token_never_forwarded(self):
        with tempfile.TemporaryDirectory() as raw,patch.object(C,"verify_source",return_value=Path(raw)),patch.object(C.subprocess,"run") as run:
            with self.assertRaises(ValueError):
                C.execute(self.record,Path(raw),{**self.env,"GASLUX_PRIVATE_CONTRACT_READ_TOKEN":"forbidden"})
            run.assert_not_called()

class AutonomyBootstrapTests(unittest.TestCase):
    def setUp(self):
        self.record={"schema":"gaslux-public-autonomy-release-v1","public_sha":"a"*40,
                     "private_sha":"b"*40,"private_tree":"c"*40,"public_rule":29999999,
                     "public_rule_sha256":"d"*64,"policy_sha256":"e"*64,
                     "review_url":"https://github.com/LMhdez/gaslux-safety-control/pull/26#issuecomment-7519240097"}
        digest=hashlib.sha256(C.canonical(self.record)).hexdigest()
        self.env={"GITHUB_ACTIONS":"true","GITHUB_REPOSITORY":C.PUBLIC,"GITHUB_REPOSITORY_ID":C.PUBLIC_ID,
                  "GITHUB_REF":"refs/heads/"+C.BRANCH,"GITHUB_WORKFLOW_REF":C.WORKFLOW,"GITHUB_JOB":C.JOB,
                  "GITHUB_EVENT_NAME":"schedule","GITHUB_RUN_ATTEMPT":"1",
                  "RUNNER_ENVIRONMENT":"github-hosted","RUNNER_OS":"Linux","RUNNER_ARCH":"X64",
                  "GITHUB_SHA":"a"*40,"GITHUB_WORKFLOW_SHA":"a"*40,
                  "GASLUX_CONTROL_RELEASE_SHA":"b"*40,"GASLUX_CONTROL_RELEASE_TREE":"c"*40,
                  "GITHUB_RUN_NUMBER":"500","GITHUB_RUN_ID":"99",
                  C.AUTONOMY_RECORD_VAR:json.dumps(self.record),C.AUTONOMY_DIGEST_VAR:digest}
    def test_autonomy_context_supports_schedule_and_dispatch_without_one_shot_run_pin(self):
        with self.assertRaises(ValueError): C.autonomy_context({**self.env,C.AUTONOMY_DIGEST_VAR:"0"*64})
        self.assertEqual(C.autonomy_context(self.env),self.record)
        self.assertEqual(C.autonomy_context({**self.env,"GITHUB_EVENT_NAME":"workflow_dispatch"}),self.record)
        for k,v in (("GITHUB_EVENT_NAME","pull_request"),("GITHUB_EVENT_NAME","push"),
                    ("GITHUB_REF","refs/heads/main"),("GASLUX_CONTROL_NATIVE_TOKEN","x")):
            with self.subTest(k=k,v=v),self.assertRaises(ValueError):
                C.autonomy_context({**self.env,k:v})
    def test_execute_autonomy_invokes_main_autonomy_runtime_isolated(self):
        with tempfile.TemporaryDirectory() as raw:
            root=Path(raw);source=root/"src";(source/".github/main-bootstrap").mkdir(parents=True)
            (source/".github/main-bootstrap/main_autonomy_runtime.py").write_bytes(b"# runtime")
            env={**self.env,**{k:"fixture-"+k for k in C.KEYS},"GASLUX_PUBLIC_RUN_TOKEN":"read","GH_TOKEN":"leak"}
            with patch.object(C,"verify_source",return_value=source),patch.object(C.subprocess,"run",return_value=Mock(returncode=0)) as run:
                C.execute_autonomy(self.record,root,env)
                args,kw=run.call_args
                self.assertIn("main_autonomy_runtime",args[0][-1])
                self.assertNotIn("GH_TOKEN",kw["env"])
                self.assertEqual(kw["stdout"],C.subprocess.DEVNULL)
