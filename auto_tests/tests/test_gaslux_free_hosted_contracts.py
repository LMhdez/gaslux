import io
import json
import os
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tools"))
import gaslux_free_hosted_contracts as C

class FreeHostedContracts(unittest.TestCase):
    def env(self):
        return {"GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted",
            "GITHUB_REPOSITORY":C.PUBLIC,"GITHUB_REPOSITORY_ID":C.PUBLIC_ID,
            "GITHUB_REF":"refs/heads/"+C.BRANCH,"GITHUB_WORKFLOW_REF":C.WORKFLOW,
            "GITHUB_RUN_ATTEMPT":"1","GITHUB_SHA":"a"*40,"RUNNER_OS":"Linux","RUNNER_ARCH":"X64",
            "GITHUB_EVENT_NAME":"workflow_dispatch","EXPECTED_VERIFIER":"a"*40,
            "REVIEWED_VERIFIER":"a"*40,"EXPECTED_RUN":"100","REVIEWED_RUN":"100",
            "GITHUB_RUN_NUMBER":"100","EXPECTED_PRIVATE_HEAD":C.PRIVATE_HEAD,
            "REVIEWED_PRIVATE_HEAD":C.PRIVATE_HEAD}
    def test_exact_dispatch(self):
        C.context(self.env(),private=True)
    def test_wrong_boundary_denied(self):
        for k,v in (("GITHUB_EVENT_NAME","push"),("GITHUB_REF","refs/heads/main"),
                    ("REVIEWED_RUN","101"),("GITHUB_RUN_ATTEMPT","2"),
                    ("REVIEWED_PRIVATE_HEAD","b"*40),("RUNNER_ENVIRONMENT","self-hosted"),
                    ("GITHUB_REPOSITORY","fork/gaslux"),("GITHUB_WORKFLOW_REF","wrong")):
            with self.subTest(k=k):
                with self.assertRaises(ValueError): C.context({**self.env(),k:v},private=True)
    def test_git_environment_no_secrets(self):
        with patch.dict(os.environ,{"GH_TOKEN":"secret","ACTIONS_RUNTIME_TOKEN":"secret"}):
            self.assertNotIn("GH_TOKEN",C.clean_env("/tmp"))
            self.assertNotIn("ACTIONS_RUNTIME_TOKEN",C.clean_env("/tmp"))
    def test_sandbox_mount_and_namespace_contract(self):
        args=C.sandbox_args("/tmp/source","/tmp/home")
        for flag in ("--unshare-all","--unshare-user","--clearenv","--disable-userns","--cap-drop","--ro-bind"):
            self.assertIn(flag,args)
        self.assertNotIn("/home/runner",args)
        self.assertNotIn("--share-net",args)
    def test_archive_rejects_escape_and_links(self):
        for name,kind in (("../outside",tarfile.REGTYPE),("/outside",tarfile.REGTYPE),
                          ("link",tarfile.SYMTYPE),("hard",tarfile.LNKTYPE)):
            with tempfile.TemporaryDirectory() as d:
                p=Path(d); a=p/"a.tar"; dest=p/"dest"; dest.mkdir()
                with tarfile.open(a,"w") as t:
                    m=tarfile.TarInfo(name); m.type=kind
                    if kind==tarfile.REGTYPE:
                        m.size=1;t.addfile(m,io.BytesIO(b"x"))
                    else:
                        m.linkname="/etc/passwd";t.addfile(m)
                with self.assertRaises(ValueError): C.extract(a,dest)
    def test_archive_extracts_only_regular_files(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);a=p/"a.tar";dest=p/"dest";dest.mkdir()
            with tarfile.open(a,"w") as t:
                m=tarfile.TarInfo(C.TESTDIR+"/test_dummy.py");m.size=1
                t.addfile(m,io.BytesIO(b"x"))
            C.extract(a,dest)
            self.assertEqual((dest/C.TESTDIR/"test_dummy.py").read_bytes(),b"x")
    def test_wrong_tree_never_extracts(self):
        with tempfile.TemporaryDirectory() as d:
            with patch.object(C,"run_git",side_effect=[b"",b"",C.PRIVATE_HEAD.encode(),b"0"*40]),patch.object(C,"extract") as extract:
                with self.assertRaises(ValueError): C.fetch(Path(d),"github_pat_"+"a"*30)
                extract.assert_not_called()
    def test_invalid_token_never_calls_git(self):
        with patch.object(C,"run_git") as git:
            with self.assertRaises(ValueError): C.fetch(Path("/tmp"),"invalid token")
            git.assert_not_called()

    def numeric_report(self):
        return {"tests":440,"discovered":440,"passed":True,"failures":0,"errors":0,
                "skipped":0,"expected_failures":0,"unexpected_successes":0,
                "failure_ordinals":[],"error_ordinals":[],"unexpected_success_ordinals":[]}

    def parse(self,row):
        return C.parse_report(json.dumps(row).encode())

    def test_numeric_report_pass_requires_minimum(self):
        row=self.numeric_report()
        self.assertTrue(C.report_passes(self.parse(row),440))
        self.assertFalse(C.report_passes(self.parse({**row,"tests":439}),440))

    def test_numeric_report_failure_retains_bounded_ordinals(self):
        row={**self.numeric_report(),"passed":False,"failures":1,"errors":2,
             "failure_ordinals":[5],"error_ordinals":[0,8]}
        self.assertEqual(self.parse(row),row)
        self.assertFalse(C.report_passes(self.parse(row),440))

    def test_numeric_report_rejects_non_numeric_or_unbounded_data(self):
        base=self.numeric_report()
        for delta in ({"message":"private"}, {"tests":True}, {"discovered":10001},
                      {"tests":441}, {"passed":False}, {"error_ordinals":[1]},
                      {"passed":False,"errors":1,"error_ordinals":["private"]},
                      {"passed":False,"errors":1,"error_ordinals":[441]},
                      {"passed":False,"errors":2,"error_ordinals":[1,1]},
                      {"passed":False,"errors":1,"error_ordinals":[]},
                      {"passed":False,"errors":33,"error_ordinals":list(range(33))}):
            with self.subTest(delta=delta):
                with self.assertRaises(ValueError): self.parse({**base,**delta})
        with self.assertRaises(ValueError): C.parse_report(b"x"*4097)
        with self.assertRaises(ValueError): C.parse_report(b'{"tests":1,"tests":2}')

    def test_numeric_report_full_execution_required(self):
        base=self.numeric_report()
        for delta in ({"discovered":441}, {"skipped":1}, {"expected_failures":1},
                      {"tests":441,"discovered":441,"skipped":1},
                      {"tests":441,"discovered":441,"expected_failures":1}):
            with self.subTest(delta=delta):
                self.assertFalse(C.report_passes(self.parse({**base,**delta}),440))
        self.assertTrue(C.report_passes(self.parse({**base,"tests":441,"discovered":441}),440))

    def test_exact_affected_suite_acceptance_is_not_full_baseline(self):
        row={**self.numeric_report(),"tests":C.AFFECTED_COUNT,"discovered":C.AFFECTED_COUNT}
        self.assertTrue(C.affected_report_passes(self.parse(row)))
        for delta in ({"tests":136,"discovered":136},{"tests":138,"discovered":138},
                      {"skipped":1},{"expected_failures":1},{"discovered":138}):
            self.assertFalse(C.affected_report_passes(self.parse({**row,**delta})))
