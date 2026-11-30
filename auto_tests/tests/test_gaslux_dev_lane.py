"""Dev lane never confers production, broad ref updates or automatic role bypass."""
import copy
import os
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tools"))
import gaslux_dev_lane as lane
import gaslux_development_policy as policy
import gaslux_supervised_admission as gate

ENV={"GASLUX_AUTONOMY_PAUSED":"true","GASLUX_PRODUCTION_MERGE_ENABLED":"false",
     "GASLUX_DEVELOPMENT_ENABLED":"true","GASLUX_DEV_DRAFT_ENABLED":"true",
     "GASLUX_DEV_MERGE_ENABLED":"true","GASLUX_APP_STATUS_GATES_ENABLED":"true",
     "GITHUB_REPOSITORY":lane.REPO,"GITHUB_REF":"refs/heads/main","GITHUB_EVENT_NAME":"schedule"}
BASE,MAIN="a"*40,"b"*40
class DevLaneTests(unittest.TestCase):
    def test_exact_flags(self):
        self.assertTrue(policy.draft_lane_enabled(ENV))
        self.assertTrue(policy.dev_merge_enabled(ENV))
        for key in ("GASLUX_AUTONOMY_PAUSED","GASLUX_PRODUCTION_MERGE_ENABLED","GASLUX_DEVELOPMENT_ENABLED","GASLUX_DEV_DRAFT_ENABLED","GASLUX_DEV_MERGE_ENABLED","GASLUX_APP_STATUS_GATES_ENABLED"):
            self.assertFalse(policy.dev_merge_enabled({**ENV,key:""}),key)
    def test_publisher_no_fallback(self):
        with patch.dict(os.environ,ENV,clear=True),patch.object(lane,"gh") as gh:
            with self.assertRaisesRegex(ValueError,"Dedicated Publisher App"):
                lane.require_publisher(BASE)
            gh.assert_not_called()
    def test_no_production_context(self):
        for ref in ("refs/heads/dev","refs/heads/attacker","refs/tags/main"):
            with patch.dict(os.environ,{**ENV,"GITHUB_REF":ref},clear=True):
                with self.assertRaises(ValueError): lane.merge_policy(BASE)
    def test_strict_gate_still_required(self):
        with patch.dict(os.environ,ENV,clear=True),patch.object(lane,"native_target_policy",return_value=True),patch.object(gate,"strict_ruleset_protected",return_value=False):
            self.assertFalse(lane.merge_policy(BASE))
    def test_native_target_policy_drift_and_bypass(self):
        def row(i,branches,rules):
            return {"id":i,"source":lane.REPO,"source_type":"Repository","target":"branch",
                    "enforcement":"active","current_user_can_bypass":"never",
                    "conditions":{"ref_name":branches},"rules":rules}
        main={"include":["refs/heads/main"],"exclude":[]}
        dev={"include":["refs/heads/dev"],"exclude":[]}
        update=[{"type":"update"}]
        rules={
            lane.CONFINEMENT:row(lane.CONFINEMENT,{"include":["~ALL"],"exclude":["refs/heads/dev","refs/heads/main"]},update),
            lane.MAIN_EXCLUSIVE:row(lane.MAIN_EXCLUSIVE,main,update),
            lane.MAIN_STATUS:row(lane.MAIN_STATUS,main,[{"type":"required_status_checks","parameters":{"strict_required_status_checks_policy":True,"do_not_enforce_on_create":False,"required_status_checks":[{"context":"gaslux-main/infrastructure-v1","integration_id":5952630}]}}]),
            lane.MAIN_NATIVE:row(lane.MAIN_NATIVE,main,[{"type":x} for x in ("deletion","non_fast_forward","pull_request")]+[{"type":"required_status_checks","parameters":{"strict_required_status_checks_policy":True,"required_status_checks":[{"context":"adversarial_contracts","integration_id":15368}]}}]),
            lane.DEV_NATIVE:row(lane.DEV_NATIVE,dev,[{"type":"pull_request"}]),
            28237470:row(28237470,{"include":["refs/heads/infra/a"],"exclude":[]},update),
            28235445:row(28235445,{"include":["refs/heads/infra/b"],"exclude":[]},update)}
        def api(method,path):
            self.assertEqual(method,"GET")
            if path=="": return {"id":lane.RID,"full_name":lane.REPO,"fork":False,"default_branch":"main"}
            if path.startswith("/git/ref/heads/"): return {"object":{"sha":MAIN if path.endswith("/main") else BASE}}
            if path.startswith("/rulesets?"): return copy.deepcopy(list(rules.values()))
            if path.startswith("/rulesets/"): return copy.deepcopy(rules[int(path.split("/")[2].split("?")[0])])
            ids=(lane.MAIN_EXCLUSIVE,lane.MAIN_NATIVE,lane.MAIN_STATUS) if "/main?" in path else (lane.DEV_NATIVE,)
            return [{"ruleset_id":i,"ruleset_source":lane.REPO,"ruleset_source_type":"Repository",**r} for i in ids for r in rules[i]["rules"]]
        self.assertTrue(lane.native_target_policy(BASE,api=api,trusted_sha=MAIN))
        for i in (lane.CONFINEMENT,lane.MAIN_EXCLUSIVE,lane.DEV_NATIVE):
            rules[i]["current_user_can_bypass"]="always"
            self.assertFalse(lane.native_target_policy(BASE,api=api,trusted_sha=MAIN))
            rules[i]["current_user_can_bypass"]="never"
        rules[lane.CONFINEMENT]["conditions"]["ref_name"]["exclude"].append("refs/heads/other")
        self.assertFalse(lane.native_target_policy(BASE,api=api,trusted_sha=MAIN))
    def test_actual_dev_merge_route_preserves_named_role_and_exact_status(self):
        with patch.dict(os.environ,ENV,clear=True),patch.object(gate,"configured_reviewers",return_value=(11,{"mint":22})),patch.object(gate,"discover",return_value={1:("mint",gate.factory.SUPERVISED_TEST_SCOPE,"c"*40)}),patch.object(gate,"inspect",return_value={"base":BASE}),patch.object(gate,"eligible_test",return_value=True),patch.object(lane,"merge_policy",return_value=True),patch.object(gate,"strict_dev_protected",return_value=True),patch.object(gate,"role_review_protected",return_value=False),patch.object(gate.admission,"api") as api:
            self.assertEqual(gate.integrate_one()["status"],"server_role_review_protection_required")
            api.assert_not_called()
