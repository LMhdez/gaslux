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
    def test_actual_dev_merge_route_requires_app_role_proof(self):
        with patch.dict(os.environ,ENV,clear=True),patch.object(gate,"configured_reviewers",return_value=(11,{"mint":22})),patch.object(gate,"discover",return_value={1:("mint",gate.factory.SUPERVISED_TEST_SCOPE,"c"*40)}),patch.object(gate,"inspect",return_value={"base":BASE}),patch.object(gate,"eligible_test",return_value=True),patch.object(lane,"merge_policy",return_value=True),patch.object(gate,"strict_dev_protected",return_value=True),patch.object(lane,"test_role_policy",return_value=False),patch.object(gate.admission,"api") as api:
            self.assertEqual(gate.integrate_one(reserve_only=True)["status"],"dev_app_role_proof_required")
            api.assert_not_called()

    def test_product_never_uses_test_only_lane(self):
        with patch.dict(os.environ,ENV,clear=True),patch.object(gate.admission,"api") as api:
            self.assertEqual(gate.integrate_one(product=True)["status"],"separate_product_authority_required")
            api.assert_not_called()

    def test_terminal_status_history_and_exact_issuer(self):
        import gaslux_app_status_gate as v
        head="c"*40
        def row(k,id,state="success"):
            return {"id":id,"context":v.CONTEXTS[k],"state":state,
                    "description":v.marker(1,"mint",BASE) if state=="success" else "GASLUX dev authorization revoked",
                    "creator":{"id":v.ACTORS[k],"type":"Bot","login":"gaslux-independent-"+k+"[bot]"}}
        good=[row("safety",2),row("owner",1)]
        def effective(rows):
            result={}
            for r in rows:
                k=next(k for k in v.ROLES if v.CONTEXTS[k]==r["context"])
                result.setdefault(k,{"id":r["id"],"state":r["state"],"description":r["description"],
                                   "actor":r["creator"]["id"],"login":r["creator"]["login"],"type":r["creator"]["type"]})
            return result
        for rows,expected in ((good,True),(good+[row("safety",3,"failure")],False),
                              (good[:1],False)):
            with patch.object(v.a,"api",return_value=rows),patch.object(v,"status_receipts",return_value=effective(rows)):
                self.assertEqual(v.dev_test_history(1,"mint",head,BASE,require_success=True),expected)
        wrong=copy.deepcopy(good)
        wrong[0]["creator"]["id"]=1
        with patch.object(v.a,"api",return_value=wrong),patch.object(v,"status_receipts",return_value=effective(wrong)):
            with self.assertRaisesRegex(ValueError,"Unexpected dev status issuer"):
                v.dev_test_history(1,"mint",head,BASE,require_success=True)

    def test_source_pins_and_exact_test_scope_are_required(self):
        import gaslux_app_status_gate as v
        scope=gate.factory.SUPERVISED_TEST_SCOPE
        head="c"*40
        with patch.dict(os.environ,ENV,clear=True),patch.object(gate,"configured_status_sources",return_value={}),patch.object(v,"frozen") as frozen:
            self.assertFalse(lane.test_role_policy(1,"mint",scope,head,BASE))
            frozen.assert_not_called()
        with patch.dict(os.environ,ENV,clear=True),patch.object(gate,"configured_status_sources",return_value=lane.ROLE_APPS),patch.object(v,"identities",return_value=(v.ACTORS["safety"],{"mint":v.ACTORS["owner"]})),patch.object(gate,"strict_ruleset_protected",return_value=True),patch.object(v,"frozen",return_value={"head":{"ref":gate.factory.supervised_branch("mint",BASE,scope)}}),patch.object(gate,"inspect",return_value={"base":BASE}),patch.object(gate,"eligible_test",return_value=True),patch.object(v,"dev_test_history",return_value=True),patch.object(gate,"independent_status_receipts_verified",return_value=True):
            self.assertTrue(lane.test_role_policy(1,"mint",scope,head,BASE))
            self.assertFalse(lane.test_role_policy(1,"mint",gate.factory.SUPERVISED_MEDIA_SCOPE,head,BASE))

    def test_test_only_lane_closes_exact_pr_once(self):
        from contextlib import ExitStack
        import gaslux_app_status_gate as v
        head="c"*40
        merged="d"*40
        writes=[]
        ready={"draft":False,"mergeable_state":"clean","head":{"sha":head},"base":{"sha":BASE,"ref":"dev"}}
        scope=gate.factory.SUPERVISED_TEST_SCOPE
        def api(method,route,body=None):
            if method=="PUT":
                writes.append((route,body))
                return {"merged":True,"sha":merged}
            self.assertEqual(method,"GET")
            if route=="/pulls/1":
                return ready if not writes else {"state":"closed","merged":True,"merge_commit_sha":merged,
                                                 "head":{"sha":head},"base":{"ref":"dev"},"merged_by":dict(lane.MERGE_ACTOR)}
            if route=="/git/ref/heads/dev":
                return {"object":{"sha":merged if writes else BASE}}
            if route.startswith("/git/commits/"):
                return {"tree":{"sha":"e"*40}}
            self.fail(route)
        for revoked in (False,True):
            writes.clear()
            with ExitStack() as stack:
                for target,attr,value in ((gate,"configured_reviewers",(11,{"mint":22})),
                     (gate,"discover",{1:("mint",scope,head)}),(gate,"inspect",{"base":BASE}),
                     (gate,"eligible_test",True),(lane,"merge_policy",True),(gate,"strict_dev_protected",True),
                     (gate,"independent_status_receipts_verified",True),(gate.admission,"single_parent",BASE),
                     (v,"frozen",ready)):
                    stack.enter_context(patch.object(target,attr,return_value=value))
                stack.enter_context(patch.dict(os.environ,ENV,clear=True))
                stack.enter_context(patch.object(lane,"test_role_policy",side_effect=[True,True,not revoked]))
                stack.enter_context(patch.object(gate.admission,"api",side_effect=api))
                import gaslux_dev_attempt as attempt
                stack.enter_context(patch.object(attempt,"require_current_reservation"))
                result=gate.integrate_one(reservation={"pr":1,"head":head,"base":BASE})
                self.assertEqual(result["status"],"dev_app_role_proof_required" if revoked else "merged")
                self.assertEqual(writes,[] if revoked else [("/pulls/1/merge",{"sha":head,"merge_method":"squash"})])
                if not revoked:
                    self.assertTrue(result["pr_closure_verified"])
                    self.assertTrue(result["reviewed_tree_verified"])
                    self.assertFalse(result["release_eligible"])

    def test_review_entrypoints_exclude_all_product_scopes(self):
        import gaslux_app_status_gate as v
        items={i:("mint",scope,"c"*40) for i,scope in enumerate(gate.PRODUCT_SCOPES,1)}
        env={**ENV,"GH_TOKEN":"synthetic"}
        for k,fn in (("owner",gate.independent_owner_review),("safety",gate.independent_safety_review)):
            with patch.dict(os.environ,env,clear=True),patch.object(gate,"configured_reviewers",return_value=(v.ACTORS["safety"],{"mint":v.ACTORS["owner"]})),patch.object(gate,"review_app_actor",return_value=v.ACTORS[k]),patch.object(gate,"configured_status_sources",return_value=lane.ROLE_APPS),patch.object(v,"identities"),patch.object(gate,"discover",return_value=items),patch.object(gate,"inspect") as inspect,patch.object(gate,"independent_dynamic_assessment") as dynamic,patch.object(gate.admission,"api") as api:
                self.assertEqual(fn()["status"],"idle")
                inspect.assert_not_called()
                dynamic.assert_not_called()
                api.assert_not_called()

    def test_status_publish_skips_product_for_both_roles(self):
        import gaslux_app_status_gate as v
        for k in v.ROLES:
            items=[{"pr":i,"role":"mint","scope":scope,"head":"c"*40,"base":BASE}
                   for i,scope in enumerate(gate.PRODUCT_SCOPES,1)]
            with patch.dict(os.environ,ENV,clear=True),patch.object(v,"context"),patch.object(v,"app_registration",return_value={"app_id":lane.ROLE_APPS[v.CONTEXTS[k]]}),patch.object(gate,"configured_status_sources",return_value=lane.ROLE_APPS),patch.object(v,"identities",return_value=(v.ACTORS["safety"],{"mint":v.ACTORS["owner"]})),patch.object(v,"plan",return_value={"candidates":items}),patch.object(v,"frozen") as frozen,patch.object(v.a,"api") as api:
                self.assertEqual(v.publish(k)["receipts"],[])
                frozen.assert_not_called()
                api.assert_not_called()

    def test_revocation_invalidates_product_for_both_roles(self):
        import gaslux_app_status_gate as v
        for k in v.ROLES:
            head="c"*40
            old={"id":1,"actor":v.ACTORS[k],"type":"Bot","login":"gaslux-independent-"+k+"[bot]",
                 "state":"success","description":v.marker(1,"mint",BASE)}
            repo={"id":v.a.REPOSITORY_ID}
            pr={"number":1,"state":"open","user":{"id":360620437,"login":"gaslux-autonomous-publisher[bot]"},
                "head":{"sha":head,"repo":repo},"base":{"sha":BASE,"repo":repo,"ref":"dev"}}
            posts=[]
            def api(method,path,body=None):
                if method=="POST":
                    posts.append(body)
                    return {"id":2,"creator":{"id":v.ACTORS[k]},**body}
                if path=="/git/ref/heads/dev": return {"object":{"sha":BASE}}
                if path=="/pulls?state=open&per_page=100": return [pr]
                if path=="/pulls/1": return pr
                self.fail(path)
            with patch.dict(os.environ,ENV,clear=True),patch.object(v,"context"),patch.object(v,"app_registration",return_value={"app_id":lane.ROLE_APPS[v.CONTEXTS[k]]}),patch.object(gate,"configured_status_sources",return_value=lane.ROLE_APPS),patch.object(v,"identities",return_value=(v.ACTORS["safety"],{"mint":v.ACTORS["owner"]})),patch.object(gate,"discover",return_value={1:("mint",gate.factory.SUPERVISED_MEDIA_SCOPE,head)}),patch.object(gate,"inspect") as inspect,patch.object(v.a,"api",side_effect=api),patch.object(v,"status_receipts",side_effect=[{k:old},{k:old},{k:{"id":2,"actor":v.ACTORS[k],"state":"failure"}}]):
                report=v.revocation_scan(k)
                self.assertEqual(len(report["invalidated"]),1)
                self.assertEqual(posts,[{"context":v.CONTEXTS[k],"state":"failure","description":"GASLUX dev authorization revoked"}])
                inspect.assert_not_called()

    def test_ambiguous_merge_readback_never_retries(self):
        head,merged="c"*40,"d"*40
        repo={"id":lane.RID}
        good={"number":1,"state":"closed","merged":True,"merge_commit_sha":merged,
              "head":{"sha":head,"repo":repo},"base":{"ref":"dev","repo":repo},
              "merged_by":dict(lane.MERGE_ACTOR)}
        for pr,ok in ((good,True),({**good,"state":"open"},False),
                      ({**good,"merged_by":{"id":1,"login":"other","type":"User"}},False),
                      ({**good,"base":{"ref":"main","repo":repo}},False)):
            with patch.dict(os.environ,ENV,clear=True),patch.object(gate.admission,"api",side_effect=[TimeoutError(),pr]) as api:
                if ok:
                    self.assertTrue(lane.send_merge_once(1,head,BASE)["response_reconciled"])
                else:
                    with self.assertRaisesRegex(RuntimeError,"DEV_MERGE_OUTCOME_UNRESOLVED"):
                        lane.send_merge_once(1,head,BASE)
                self.assertEqual([x.args[0] for x in api.call_args_list],["PUT","GET"])

    def test_merge_actor_alias_is_rejected(self):
        lane.verify_merge_actor({"merged_by":dict(lane.MERGE_ACTOR)})
        for actor in ({**lane.MERGE_ACTOR,"id":1},{**lane.MERGE_ACTOR,"login":"other[bot]"},
                      {**lane.MERGE_ACTOR,"type":"User"},{}):
            with self.assertRaises(ValueError):
                lane.verify_merge_actor({"merged_by":actor})
