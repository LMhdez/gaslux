"""Persistent attempt evidence using the existing Integrator workflow artifacts.

An artifact is uploaded *before* any PUT. The next serialized run inspects
prior workflow/job provenance and the provider's immutable artifact metadata.
No new service, credentials, branches or status contexts. Missing evidence
after a possible send blocks all further attempts until exact closure proves
the old outcome. No in-call or rerun retry.
"""
import json
import os
from pathlib import Path
import re
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import gaslux_dev_lane as lane
import gaslux_supervised_admission as gate
from gaslux_development_policy import dev_merge_enabled

A = gate.admission
WORKFLOW=427077540
PATH=".github/workflows/gaslux-agent-integrator.yml"
# Last reviewed baseline, before this reservation protocol was introduced.
BASELINE=1364
BASELINE_ID=46399849937
BASELINE_HEAD="d465194770361986a83f3f1c1c19178a6eb58cd8"
JOB="integrate_supervised_tests"
SEND="Execute reserved dev merge"
UPLOAD="Persist dev merge reservation"
DONE="Persist dev merge outcome"
EVENTS={"schedule","push","workflow_dispatch"}
PREFIX="gaslux-dev-attempt-v1"
PATTERN=re.compile(PREFIX+r"-([1-9][0-9]{0,6})-([0-9a-f]{40})-([0-9a-f]{40})")
FILE=Path("evidence/dev-reservation.json")
RESULT=Path("evidence/dev-outcome.json")

def need(ok,msg):
    if not ok:
        raise ValueError(msg)

def get(path):
    return A.api("GET",path)

def name(row):
    need(type(row.get("pr")) is int and 0<row["pr"]<=1000000
         and A.valid_sha(row.get("head")) and A.valid_sha(row.get("base")),
         "Malformed dev reservation")
    return f"{PREFIX}-{row['pr']}-{row['head']}-{row['base']}"

def parse(value):
    m=PATTERN.fullmatch(value)
    need(m is not None,"Malformed persisted reservation")
    row={"pr":int(m[1]),"head":m[2],"base":m[3]}
    need(name(row)==value,"Noncanonical reservation")
    return row

def run_identity(row):
    need(type(row.get("id")) is int and row["id"]>0
         and type(row.get("run_number")) is int and row["run_number"]>0
         and row.get("workflow_id")==WORKFLOW and row.get("path")==PATH
         and row.get("head_branch")=="main" and A.valid_sha(row.get("head_sha"))
         and row.get("event") in EVENTS
         and row.get("repository",{}).get("id")==lane.RID
         and row.get("head_repository",{}).get("id")==lane.RID,
         "Untrusted Integrator execution identity")
    return row

def current():
    lane.require_trusted()
    need(dev_merge_enabled() and os.getenv("GITHUB_RUN_ATTEMPT")=="1"
         and re.fullmatch(r"[1-9][0-9]{0,19}",os.getenv("GITHUB_RUN_ID","")),
         "Dev attempt requires fresh trusted run")
    row=run_identity(get("/actions/runs/"+os.environ["GITHUB_RUN_ID"]))
    need(row["id"]==int(os.environ["GITHUB_RUN_ID"])
         and row["run_attempt"]==1 and row["status"]=="in_progress"
         and row["head_sha"]==os.getenv("GITHUB_SHA")
         and row["event"]==os.getenv("GITHUB_EVENT_NAME")
         and row["run_number"]>BASELINE,"Current run drift")
    return row

def listing(path,key):
    """Complete bounded inventory; never infer empty from a truncated page."""
    obj=get(path)
    rows=obj.get(key)
    need(type(rows) is list and type(obj.get("total_count")) is int
         and obj["total_count"]==len(rows) and len(rows)<100,
         "Incomplete dev attempt inventory")
    ids=[r.get("id") for r in rows]
    need(all(type(i) is int and i>0 for i in ids) and len(ids)==len(set(ids)),
         "Invalid dev attempt inventory")
    return rows

def artifacts(run):
    rows=listing(f"/actions/runs/{run}/artifacts?per_page=100","artifacts")
    selected={}
    for r in rows:
        n=r.get("name")
        if not isinstance(n,str) or not n.startswith(PREFIX+"-"):
            continue
        need(n not in selected and r.get("expired") is False
             and type(r.get("size_in_bytes")) is int and r["size_in_bytes"]>0
             and re.fullmatch(r"sha256:[0-9a-f]{64}",r.get("digest","")) is not None
             and r.get("workflow_run",{}).get("id")==run,
             "Missing, expired or untrusted dev attempt artifact")
        selected[n]=r
    return selected

def verified_closed(row):
    n,head,base=row["pr"],row["head"],row["base"]
    pr=get(f"/pulls/{n}")
    need(pr.get("number")==n and pr.get("state")=="closed" and pr.get("merged") is True
         and pr.get("base",{}).get("ref")=="dev" and pr.get("head",{}).get("sha")==head
         and all((pr.get(k,{}).get("repo") or {}).get("id")==lane.RID for k in ("head","base"))
         and A.publisher_ok(pr.get("user") or {}) and A.valid_sha(pr.get("merge_commit_sha")),
         "DEV_PREVIOUS_OUTCOME_UNRESOLVED")
    lane.verify_merge_actor(pr)
    sha=pr["merge_commit_sha"]
    need(A.single_parent(sha)==base,"Wrong reconciled parent")
    tree=get("/git/commits/"+sha)["tree"]["sha"]
    need(A.valid_sha(tree) and tree==get("/git/commits/"+head)["tree"]["sha"],
         "Wrong reconciled tree")
    live=get("/git/ref/heads/dev")["object"]["sha"]
    need(A.valid_sha(live),"Wrong dev ref")
    if live!=sha:
        r=get(f"/compare/{sha}...{live}")
        need(r.get("status")=="ahead" and r.get("behind_by")==0
             and r.get("merge_base_commit",{}).get("sha")==sha,"Wrong reconciled ancestry")
    return sha

def prior_attempt(row):
    """Return whether this run has a fully reconciled send boundary."""
    run_identity(row)
    need(row["status"]=="completed" and row.get("run_attempt")==1,
         "Prior Integrator execution incomplete or rerun")
    jobs=listing(f"/actions/runs/{row['id']}/jobs?per_page=100","jobs")
    found=[j for j in jobs if j.get("name")==JOB]
    need(len(found)==1,"Missing or duplicate prior integration job")
    job=found[0]
    if job.get("conclusion")=="skipped":
        return False
    need(job.get("status")=="completed" and type(job.get("steps")) is list,
         "Prior integration job incomplete")
    steps={s["name"]:s for s in job["steps"]}
    need(len(steps)==len(job["steps"]) and SEND in steps and UPLOAD in steps and DONE in steps,
         "Prior integration send boundary unknown")
    send=steps[SEND]
    legacy=steps.get("Integrate at most one canonical independently approved test append into dev")
    if legacy is not None:
        need(legacy.get("conclusion")=="skipped","Prior legacy merge path requires independent reconciliation")
    if send.get("conclusion")=="skipped":
        return False
    need(steps[UPLOAD].get("conclusion")=="success",
         "Prior send without durable reservation")
    evidence=artifacts(row["id"])
    reservations=[k for k in evidence if PATTERN.fullmatch(k)]
    need(len(reservations)==1,"Missing or duplicate prior reservation")
    reserved=reservations[0]
    item=parse(reserved)
    outcomes=[k for k in evidence if k!=reserved]
    if (outcomes==[reserved+"-no-send"] and send.get("conclusion")=="success"
            and steps[DONE].get("conclusion")=="success"):
        return True
    # Even if the send was cancelled or the outcome artifact was lost,
    # exact live closure can resolve a known reservation. An open PR cannot.
    sha=verified_closed(item)
    need(not outcomes or outcomes==[reserved+"-merged-"+sha],
         "Prior receipt conflicts with verified closure")
    return True

def reconcile_previous(now):
    """Walk previous trusted workflow runs until the latest reconciled boundary.

    Workflow concurrency serializes them. List all branches/events so that
    missing run numbers cannot be concealed by filtering out PR runs.
    """
    seen=set()
    found_current=False
    last=None
    for page in range(1,11):
        data=get(f"/actions/workflows/{WORKFLOW}/runs?per_page=100&page={page}")
        rows=data.get("workflow_runs")
        need(type(rows) is list and len(rows)<=100 and type(data.get("total_count")) is int,
             "Incomplete Integrator run history")
        for r in rows:
            need(type(r.get("id")) is int and r["id"] not in seen
                 and type(r.get("run_number")) is int
                 and (last is None or r["run_number"]==last-1),"Missing or unstable Integrator run history")
            seen.add(r["id"])
            last=r["run_number"]
            if r["id"]==now["id"]:
                need(r["run_number"]==now["run_number"],"Current run index drift")
                found_current=True
                continue
            if r["run_number"]<=BASELINE:
                need(found_current and r["run_number"]==BASELINE and r["id"]==BASELINE_ID
                     and r.get("head_sha")==BASELINE_HEAD and r.get("head_branch")=="main"
                     and r.get("event")=="workflow_run" and r.get("status")=="completed"
                     and r.get("workflow_id")==WORKFLOW and r.get("path")==PATH
                     and r.get("repository",{}).get("id")==lane.RID,
                     "Reviewed baseline missing or changed")
                return
            # PR validation and workflow_run cannot reach this mutation job.
            if r.get("event") in ("pull_request","workflow_run"):
                continue
            need(r.get("event") in EVENTS,"Unknown Integrator event")
            if r.get("head_branch")!="main":
                continue
            if r["run_number"]>now["run_number"]:
                # Concurrency permits pending newer runs, not a completed or
                # active competing execution whose order cannot be established.
                need(r.get("status") in ("queued","pending","waiting","requested"),
                     "Concurrent or out-of-order Integrator history")
                continue
            need(found_current,"Current run missing from history")
            if prior_attempt(r):
                return
        if len(rows)<100:
            raise ValueError("Reviewed baseline or prior reconciled attempt missing")
    raise ValueError("Integrator reconciliation history exceeds bounded scan")

def require_current_reservation(row):
    now=current()
    need(row is not None and name(row) in artifacts(now["id"]),
         "Durable pre-send reservation missing")
    reconcile_previous(now)

def output(key,value):
    with open(os.environ["GITHUB_OUTPUT"],"a",encoding="utf-8") as f:
        f.write(key+"="+value+"\n")

def prepare():
    now=current()
    reconcile_previous(now)
    row=gate.integrate_one(reserve_only=True)
    if row["status"]!="reserved":
        output("ready","false")
        print(json.dumps(row,sort_keys=True))
        return
    row={k:row[k] for k in ("pr","head","base")}
    FILE.parent.mkdir(exist_ok=True)
    FILE.write_text(json.dumps(row,sort_keys=True),encoding="utf-8")
    output("ready","true")
    output("reservation",name(row))

def execute():
    row=json.loads(FILE.read_text(encoding="utf-8"))
    require_current_reservation(row)
    result=gate.integrate_one(reservation=row)
    if result["status"]=="merged":
        sha=verified_closed(row)
        need(result["merge_sha"]==sha,"Merge outcome changed")
        suffix="-merged-"+sha
    else:
        suffix="-no-send"
    RESULT.write_text(json.dumps(result,sort_keys=True),encoding="utf-8")
    output("outcome",name(row)+suffix)

if __name__=="__main__":
    need(sys.argv[1:] in (["prepare"],["execute"]),"Invalid attempt mode")
    (prepare if sys.argv[1]=="prepare" else execute)()
