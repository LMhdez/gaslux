"""Fail closed at the boundary between isolated development and mutations."""
import itertools
from pathlib import Path
import re
import sys
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/"auto_tests/tools"))
from gaslux_development_policy import development_allowed

def jobs(filename):
    text=(ROOT/".github/workflows"/filename).read_text()
    return {m.group(1):text[m.start():end] for m,end in
            zip(list(re.finditer(r"^  ([a-z][a-z0-9_]+):\n",text,re.M)),
                [m.start() for m in list(re.finditer(r"^  ([a-z][a-z0-9_]+):\n",text,re.M))[1:]]+[len(text)])}

class DevelopmentPolicyTests(unittest.TestCase):
    def test_explicit_opt_in_only_with_production_merge_disabled(self):
        for pause,flag,merge in itertools.product(("", "true", "false", "invalid"),repeat=3):
            env=dict(GASLUX_AUTONOMY_PAUSED=pause,GASLUX_DEVELOPMENT_ENABLED=flag,
                     GASLUX_PRODUCTION_MERGE_ENABLED=merge)
            want=(flag in ("","true") and (pause=="false" or
                  (pause=="true" and flag=="true" and merge=="false")))
            self.assertEqual(development_allowed(env),want,env)
    def test_read_only_jobs_no_secret_or_write_permission(self):
        targets={
            "gaslux-agent-clock.yml":("supervisor",),
            "gaslux-agent-feature-factory.yml":("select","dynamic_development","dynamic_replay"),
            "gaslux-agent-lifecycle-research.yml":("backend_research","compact_vm_admission","official_mint_live_guest"),
            "gaslux-agent-integrator.yml":("select",),
        }
        for f,names in targets.items():
            for n in names:
                s=jobs(f)[n]
                self.assertIn("vars.GASLUX_DEVELOPMENT_ENABLED == 'true'",s)
                self.assertIn("vars.GASLUX_PRODUCTION_MERGE_ENABLED == 'false'",s)
                self.assertIn("github.ref == 'refs/heads/main'",s)
                self.assertNotRegex(s,r"(?m)^\s+(contents|pull-requests|issues|statuses): write")
                self.assertNotIn("secrets.",s)
                self.assertNotIn("environment:",s)
    def test_all_mutation_jobs_keep_legacy_pause(self):
        targets={
            "gaslux-agent-clock.yml":("integrator_publisher",),
            "gaslux-agent-feature-factory.yml":("triage_missing_gates",),
            "gaslux-agent-integrator.yml":("trusted_integrator","reconcile_duplicates","integrate_supervised_tests"),
        }
        for f,names in targets.items():
            for n in names:
                s=jobs(f)[n]
                self.assertIn("GASLUX_AUTONOMY_PAUSED",s)
                self.assertNotIn("GASLUX_DEVELOPMENT_ENABLED",s)
    def test_draft_flag_does_not_implicitly_enable_merge(self):
        from gaslux_development_policy import draft_lane_enabled, dev_merge_enabled
        env={"GASLUX_AUTONOMY_PAUSED":"true","GASLUX_DEVELOPMENT_ENABLED":"true",
             "GASLUX_PRODUCTION_MERGE_ENABLED":"false","GASLUX_DEV_DRAFT_ENABLED":"true"}
        self.assertTrue(draft_lane_enabled(env))
        self.assertFalse(dev_merge_enabled(env))
        self.assertFalse(draft_lane_enabled({**env,"GASLUX_PRODUCTION_MERGE_ENABLED":"true"}))
        import gaslux_dev_lane as lane
        with patch.dict("os.environ",env,clear=True),patch.object(lane,"gh") as gh:
            with self.assertRaises(ValueError):
                lane.require_publisher("a"*40)
            gh.assert_not_called()

    def test_dynamic_discovery_dry_run_does_not_authorize_issue_write(self):
        import gaslux_agent_task_triage as t
        env={"GITHUB_REPOSITORY":t.REPO,"GITHUB_REF":"refs/heads/main",
             "GITHUB_EVENT_NAME":"schedule","GASLUX_AUTONOMY_PAUSED":"true",
             "GASLUX_DEVELOPMENT_ENABLED":"true","GASLUX_PRODUCTION_MERGE_ENABLED":"false"}
        with patch.dict("os.environ",env,clear=True),patch.object(t,"api") as api:
            with self.assertRaisesRegex(RuntimeError,"Trusted unpaused main"):
                t.sync_implementation_gap(Path("."),dry_run=False)
            api.assert_not_called()
    def test_existing_write_entrypoints_remain_blocked_even_when_dev_enabled(self):
        import gaslux_agent_feature_factory as f
        import gaslux_agent_trusted_publish as p
        import gaslux_agent_integrate as i
        env={"GASLUX_AUTONOMY_PAUSED":"true","GASLUX_DEVELOPMENT_ENABLED":"true",
             "GASLUX_PRODUCTION_MERGE_ENABLED":"false"}
        with patch.dict("os.environ",env,clear=True):
            for fn,args in ((f.publish,(Path("."),Path("."),"mint","a"*40)),
                            (p.publish,()),(i.merge,(1,"a"*40))):
                with self.assertRaisesRegex(RuntimeError,"GASLUX_AUTONOMY_PAUSED"):
                    fn(*args)
