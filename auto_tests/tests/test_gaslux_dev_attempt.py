"""Two-run reconciliation and missing evidence failures."""
import os
import sys
from pathlib import Path
import unittest
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tools"))
import gaslux_dev_attempt as d
import gaslux_dev_lane as lane
import gaslux_supervised_admission as gate

R={"pr":42,"head":"a"*40,"base":"b"*40}
class AttemptTests(unittest.TestCase):
    def runrow(self,id,n,status="completed"):
        return {"id":id,"run_number":n,"workflow_id":d.WORKFLOW,"path":d.PATH,
                "head_branch":"main","head_sha":"c"*40,"event":"schedule",
                "repository":{"id":lane.RID},"head_repository":{"id":lane.RID},
                "run_attempt":1,"status":status}
    def test_two_runs_unresolved_stops_next_send(self):
        prior=self.runrow(1,1371)
        now=self.runrow(2,1372,"in_progress")
        job={"id":3,"name":d.JOB,"status":"completed","conclusion":"failure","steps":[
             {"name":d.UPLOAD,"conclusion":"success"},
             {"name":d.SEND,"conclusion":"cancelled"},
             {"name":d.DONE,"conclusion":"skipped"}]}
        def get(path):
            if "/runs?per_page=" in path: return {"workflow_runs":[now,prior],"total_count":2}
            if "/jobs?" in path: return {"jobs":[job],"total_count":1}
            self.fail(path)
        for evidence,closed in (({},False),({d.name(R):{}},False),({d.name(R):{}},True)):
            with patch.object(d,"get",side_effect=get),patch.object(d,"artifacts",return_value=evidence),patch.object(d,"verified_closed",side_effect=None if closed else ValueError("unresolved"),return_value="d"*40),patch.object(gate.admission,"api") as api:
                if closed:
                    d.reconcile_previous(now)
                else:
                    with self.assertRaises(ValueError): d.reconcile_previous(now)
                api.assert_not_called()
    def test_successful_no_send_receipt_allows_next_run(self):
        row=self.runrow(1,1371)
        job={"name":d.JOB,"status":"completed","steps":[
            {"name":d.UPLOAD,"conclusion":"success"},{"name":d.SEND,"conclusion":"success"},
            {"name":d.DONE,"conclusion":"success"}]}
        with patch.object(d,"listing",return_value=[job]),patch.object(d,"artifacts",return_value={d.name(R):{},d.name(R)+"-no-send":{}}),patch.object(d,"verified_closed") as closed:
            self.assertTrue(d.prior_attempt(row))
            closed.assert_not_called()
    def test_missing_receipt_and_missing_job_fail_closed(self):
        with patch.object(d,"listing",return_value=[]):
            with self.assertRaises(ValueError): d.prior_attempt(self.runrow(1,1371))
    def test_before_put_requires_current_artifact(self):
        with patch.object(d,"current",return_value=self.runrow(1,1371,"in_progress")),patch.object(d,"artifacts",return_value={}),patch.object(d,"reconcile_previous") as check:
            with self.assertRaises(ValueError): d.require_current_reservation(R)
            check.assert_not_called()
    def test_persisted_name_binds_exact_tuple(self):
        self.assertEqual(d.parse(d.name(R)),R)
        with self.assertRaises(ValueError): d.parse(d.name(R)+"-no-send")
    def test_rerun_is_not_new_attempt(self):
        row={**self.runrow(1,1371),"run_attempt":2}
        with patch.object(d,"listing") as listing:
            with self.assertRaises(ValueError): d.prior_attempt(row)
            listing.assert_not_called()

    def test_missing_run_number_cannot_hide_failed_attempt(self):
        now=self.runrow(3,1373,"in_progress")
        old=self.runrow(1,1371)
        with patch.object(d,"get",return_value={"workflow_runs":[now,old],"total_count":2}),patch.object(d,"prior_attempt") as prior:
            with self.assertRaisesRegex(ValueError,"Missing or unstable"):
                d.reconcile_previous(now)
            prior.assert_not_called()

    def test_first_run_requires_exact_reviewed_anchor(self):
        now=self.runrow(2,1365,"in_progress")
        anchor={**self.runrow(d.BASELINE_ID,d.BASELINE),"head_sha":d.BASELINE_HEAD,"event":"workflow_run"}
        for row,ok in ((anchor,True),({**anchor,"id":2_000_000},False)):
            with patch.object(d,"get",return_value={"workflow_runs":[now,row],"total_count":2}):
                if ok:
                    d.reconcile_previous(now)
                else:
                    with self.assertRaises(ValueError): d.reconcile_previous(now)
        with patch.object(d,"get",return_value={"workflow_runs":[now],"total_count":1}):
            with self.assertRaises(ValueError): d.reconcile_previous(now)

    def test_skipped_send_is_not_attempt_but_legacy_send_blocks(self):
        row=self.runrow(1,1371)
        job={"name":d.JOB,"status":"completed","steps":[
             {"name":d.UPLOAD,"conclusion":"skipped"},
             {"name":d.SEND,"conclusion":"skipped","started_at":"2026-11-30T00:00:00Z"},
             {"name":d.DONE,"conclusion":"skipped"}]}
        with patch.object(d,"listing",return_value=[job]),patch.object(d,"artifacts") as artifacts:
            self.assertFalse(d.prior_attempt(row))
            artifacts.assert_not_called()
            job["steps"].append({"name":"Integrate at most one canonical independently approved test append into dev","conclusion":"success"})
            with self.assertRaises(ValueError): d.prior_attempt(row)
