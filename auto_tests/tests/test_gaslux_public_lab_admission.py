import copy
import sys
import unittest
from unittest.mock import patch
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import gaslux_public_lab_admission as a

class PolicyTests(unittest.TestCase):
    def setUp(self):
        self.rule = a.proposed_rule()
        self.rule.update(source=a.REPO, source_type="Repository", current_user_can_bypass="never")

    def test_exact_rule(self):
        self.assertTrue(a.exact_rule(self.rule))

    def test_wrong_ref(self):
        self.rule["conditions"]["ref_name"]["include"] = ["refs/heads/dev"]
        self.assertFalse(a.exact_rule(self.rule))

    def test_hidden_bypass(self):
        del self.rule["bypass_actors"]
        self.assertFalse(a.exact_rule(self.rule))

    def test_bypass_actor(self):
        self.rule["bypass_actors"] = [{"actor_id": 1}]
        self.assertFalse(a.exact_rule(self.rule))

    def test_wrong_status_source(self):
        self.rule["rules"][-1]["parameters"]["required_status_checks"][1]["integration_id"] = 1
        self.assertFalse(a.exact_rule(self.rule))

    def test_missing_ci(self):
        self.rule["rules"][-1]["parameters"]["required_status_checks"].pop(0)
        self.assertFalse(a.exact_rule(self.rule))

    def test_weak_review(self):
        self.rule["rules"][2]["parameters"]["required_approving_review_count"] = 1
        self.assertFalse(a.exact_rule(self.rule))

    def test_wrong_method(self):
        self.rule["rules"][2]["parameters"]["allowed_merge_methods"] = ["merge"]
        self.assertFalse(a.exact_rule(self.rule))

    def test_native_ci(self):
        check = {"name":"adversarial_contracts","head_sha":a.HEAD,
                 "status":"completed","conclusion":"success","app":{"id":15368}}
        self.assertTrue(a.native_ci([check]))
        for field, value in (("head_sha",a.BASE),("conclusion","skipped"),("app",{"id":1})):
            with self.subTest(field=field):
                self.assertFalse(a.native_ci([{**check,field:value}]))

    def test_confinement(self):
        common = {"enforcement":"active","current_user_can_bypass":"never"}
        main = {**common,"conditions":{"ref_name":{"include":["refs/heads/main"],"exclude":[]}},
                "rules":[{"type":"update"}]}
        dev = {**common,"conditions":{"ref_name":{"include":["refs/heads/dev"],"exclude":[]}},
               "rules":[{"type":"required_status_checks","parameters":{
                 "strict_required_status_checks_policy":True,"required_status_checks":[
                  {"context":k,"integration_id":v} for k,v in a.DEV_CHECKS.items()]}}]}
        conf = {**common,"conditions":{"ref_name":{"include":["~ALL"],"exclude":[
                "refs/heads/main","refs/heads/dev","refs/heads/"+a.BASE_REF]}},
                "rules":[{"type":"update"}]}
        self.assertTrue(a.segregated(dev,main,conf))
        for extra in ("refs/heads/stable","refs/heads/other"):
            altered = copy.deepcopy(conf)
            altered["conditions"]["ref_name"]["exclude"].append(extra)
            self.assertFalse(a.segregated(dev,main,altered))
        conf["conditions"]["ref_name"]["exclude"].pop()
        self.assertFalse(a.segregated(dev,main,conf))

    def test_root_api_path(self):
        with patch.object(a.subprocess, "check_output", return_value=b'{"id":1460159259}') as cli:
            self.assertEqual(a.get(""), {"id":1460159259})
            self.assertEqual(cli.call_args.args[0], ["gh", "api", "--method", "GET", "repos/LMhdez/gaslux"])
