"""Dev lane: no admin credentials, main merge, branch-rule edits or release."""
import json
import os
import re
import subprocess
from gaslux_development_policy import draft_lane_enabled, dev_merge_enabled

REPO = "LMhdez/gaslux"
RID = 1460159259
CONFINEMENT = 28200894
MAIN_EXCLUSIVE = 28259383
MAIN_STATUS = 28259343
MAIN_NATIVE = 28152434
DEV_NATIVE = 28107915
RULE_IDS = {CONFINEMENT, MAIN_EXCLUSIVE, MAIN_STATUS, MAIN_NATIVE, DEV_NATIVE,
            28237470, 28235445}

def require(ok, msg):
    if not ok:
        raise ValueError(msg)

def gh(path):
    return json.loads(subprocess.check_output(["gh","api",path],timeout=20))

def native_target_policy(base, *, api=None, trusted_sha=None):
    """Observe actual caller's non-bypass, not identities hidden by GitHub."""
    import gaslux_supervised_admission as gate
    a = gate.admission
    api = a.api if api is None else api
    trusted_sha = os.getenv("GITHUB_SHA") if trusted_sha is None else trusted_sha
    try:
        if not a.valid_sha(base) or not a.valid_sha(trusted_sha):
            return False
        repo = api("GET","")
        if (repo.get("id"),repo.get("full_name"),repo.get("fork"),repo.get("default_branch")) != (RID,REPO,False,"main"):
            return False
        def refs():
            return tuple(api("GET","/git/ref/heads/"+b)["object"]["sha"] for b in ("main","dev"))
        if refs() != (trusted_sha,base):
            return False
        inventory = a.complete_page(api("GET","/rulesets?includes_parents=true&per_page=100"))
        if len(inventory) != len(RULE_IDS) or {r["id"] for r in inventory} != RULE_IDS:
            return False
        if any(r.get("source") != REPO or r.get("source_type") != "Repository" or r.get("enforcement") != "active" for r in inventory):
            return False
        routes = {i:f"/rulesets/{i}?includes_parents=false" for i in RULE_IDS}
        rows = {i:api("GET",p) for i,p in routes.items()}
        for i,r in rows.items():
            if (r.get("id"),r.get("source"),r.get("source_type"),r.get("target"),r.get("enforcement")) != (i,REPO,"Repository","branch","active"):
                return False
            if r.get("current_user_can_bypass") != "never":
                return False
        update = ([{"type":"update"}],[{"type":"update","parameters":{"update_allows_fetch_and_merge":False}}])
        if rows[CONFINEMENT].get("conditions") != {"ref_name":{"include":["~ALL"],"exclude":["refs/heads/dev","refs/heads/main"]}}:
            return False
        if rows[CONFINEMENT].get("rules") not in update:
            return False
        main = {"ref_name":{"include":["refs/heads/main"],"exclude":[]}}
        if any(rows[i].get("conditions") != main for i in (MAIN_EXCLUSIVE,MAIN_STATUS,MAIN_NATIVE)):
            return False
        if rows[MAIN_EXCLUSIVE].get("rules") not in update:
            return False
        checks = rows[MAIN_STATUS].get("rules")
        if checks != [{"type":"required_status_checks","parameters":{"strict_required_status_checks_policy":True,"do_not_enforce_on_create":False,"required_status_checks":[{"context":"gaslux-main/infrastructure-v1","integration_id":5952630}]}}]:
            return False
        native = {r["type"]:r.get("parameters",{}) for r in rows[MAIN_NATIVE]["rules"]}
        if not {"deletion","non_fast_forward","pull_request","required_status_checks"} <= native.keys():
            return False
        if native["required_status_checks"].get("strict_required_status_checks_policy") is not True:
            return False
        if {"context":"adversarial_contracts","integration_id":15368} not in native["required_status_checks"]["required_status_checks"]:
            return False
        for b,ids in (("main",{MAIN_NATIVE,MAIN_STATUS,MAIN_EXCLUSIVE}),("dev",{DEV_NATIVE})):
            active = a.complete_page(api("GET",f"/rules/branches/{b}?per_page=100"))
            if {r["ruleset_id"] for r in active} != ids:
                return False
            for i in ids:
                observed = [{"type":r["type"],**({"parameters":r["parameters"]} if "parameters" in r else {})} for r in active if r["ruleset_id"] == i]
                key = lambda r: json.dumps(r,sort_keys=True)
                if sorted(observed,key=key) != sorted(rows[i]["rules"],key=key):
                    return False
                if any(r.get("ruleset_source") != REPO or r.get("ruleset_source_type") != "Repository" for r in active if r["ruleset_id"] == i):
                    return False
        return (refs() == (trusted_sha,base)
                and inventory == a.complete_page(api("GET","/rulesets?includes_parents=true&per_page=100"))
                and rows == {i:api("GET",p) for i,p in routes.items()})
    except (OSError,RuntimeError,ValueError,TypeError,KeyError,AttributeError,subprocess.SubprocessError):
        return False

def require_trusted():
    require(os.getenv("GITHUB_REPOSITORY") == REPO
            and os.getenv("GITHUB_REF") == "refs/heads/main"
            and os.getenv("GITHUB_EVENT_NAME") in ("schedule","push","workflow_dispatch"),
            "Dev lane requires trusted main runtime")

def require_publisher(base):
    require(draft_lane_enabled(),"Explicit dev Draft opt-in required")
    require_trusted()
    require(bool(os.getenv("GH_TOKEN")) and os.getenv("GASLUX_MINTED_APP_SLUG") == "gaslux-autonomous-publisher"
            and re.fullmatch(r"[1-9][0-9]{0,18}",os.getenv("GASLUX_MINTED_INSTALLATION_ID","")),
            "Dedicated Publisher App required; no fallback")
    app = gh("apps/gaslux-autonomous-publisher")
    require(app.get("slug") == "gaslux-autonomous-publisher"
            and bool(os.getenv("GASLUX_PUBLISH_APP_CLIENT_ID"))
            and app.get("client_id") == os.getenv("GASLUX_PUBLISH_APP_CLIENT_ID"),"Publisher registration mismatch")
    installation = gh("installation/repositories?per_page=100")
    repos = installation.get("repositories")
    require(installation.get("total_count") == 1 and isinstance(repos,list) and len(repos) == 1
            and repos[0].get("id") == RID and repos[0].get("full_name") == REPO,"Publisher installation mismatch")
    require(native_target_policy(base),"Live dev-target confinement unavailable")

def merge_policy(base):
    if not dev_merge_enabled():
        return False
    require_trusted()
    import gaslux_supervised_admission as gate
    return (native_target_policy(base)
            and gate.strict_ruleset_protected(base,require_app_statuses=True))

# Reviewed alternative for low-risk dev tests only: GitHub's required
# status source pins identify both Apps, while exact named reviews are
# independently rechecked in the trusted integrator. Not a claim of
# atomic external review/comment revocation. No production use.
ROLE_APPS = {"gaslux-dev/safety-v1":5936904,"gaslux-dev/owner-v1":5936940}

def test_role_policy(number, role, scope, head, base):
    import gaslux_supervised_admission as gate
    import gaslux_app_status_gate as statuses
    if not dev_merge_enabled() or scope != gate.factory.SUPERVISED_TEST_SCOPE:
        return False
    try:
        if gate.configured_status_sources() != ROLE_APPS:
            return False
        safety, owners = statuses.identities()
        if not gate.strict_ruleset_protected(base,require_app_statuses=True):
            return False
        pr = statuses.frozen(number,head,base)
        if pr["head"]["ref"] != gate.factory.supervised_branch(role,base,scope):
            return False
        row = gate.inspect(number,role,scope,head,safety,owners[role],allow_ready=True)
        if row.get("base") != base or not gate.eligible_test(row):
            return False
        return (statuses.dev_test_history(number,role,head,base,require_success=True)
                and gate.independent_status_receipts_verified(number,role,head,base))
    except (OSError,RuntimeError,ValueError,TypeError,KeyError,AttributeError,subprocess.SubprocessError):
        return False

# The existing integration job uses its repository-scoped GITHUB_TOKEN.
# This is the provider's Actions bot, not the human dispatch actor.
MERGE_ACTOR = {"id":41898282,"login":"github-actions[bot]","type":"Bot"}

def verify_merge_actor(closed):
    actor = closed.get("merged_by") or {}
    require(all(actor.get(k)==v for k,v in MERGE_ACTOR.items()),
            "Unexpected dev merge actor; incident requires reconciliation")

def send_merge_once(number,head,base):
    """Single exact PUT, reconcile an ambiguous response by readback only.

    No retry even on a timeout or transport failure; only accept a confirmed
    exact closed PR. The caller still verifies parent/tree/ancestry.
    """
    import gaslux_supervised_admission as gate
    a = gate.admission
    require(dev_merge_enabled() and type(number) is int and number>0
            and a.valid_sha(head) and a.valid_sha(base),"Invalid dev merge tuple")
    route=f"/pulls/{number}"
    try:
        result=a.api("PUT",route+"/merge",{"sha":head,"merge_method":"squash"})
        if result.get("merged") is True and a.valid_sha(result.get("sha")):
            return result
    except (OSError,RuntimeError,ValueError,TypeError,AttributeError):
        pass
    try:
        closed=a.api("GET",route)
        require(closed.get("number")==number and closed.get("state")=="closed"
                and closed.get("merged") is True
                and closed.get("head",{}).get("sha")==head
                and closed.get("base",{}).get("ref")=="dev"
                and all((closed.get(k,{}).get("repo") or {}).get("id")==RID for k in ("head","base"))
                and a.valid_sha(closed.get("merge_commit_sha")),
                "Ambiguous merge outcome: not confirmed closed")
        verify_merge_actor(closed)
        return {"merged":True,"sha":closed["merge_commit_sha"],"response_reconciled":True}
    except (OSError,RuntimeError,ValueError,TypeError,KeyError,AttributeError) as exc:
        raise RuntimeError("DEV_MERGE_OUTCOME_UNRESOLVED: stop; reconcile before another attempt") from exc
