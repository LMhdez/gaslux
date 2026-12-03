"""Read-only admission contract for the existing public inert PR #431.
No merge transport or credential minting. A positive readback is not authorization.
"""
import json
import subprocess
from urllib.parse import quote

REPO = "LMhdez/gaslux"
RID = 1460159259
PR = 431
BASE_REF = "lab/gaslux-review-probe-v1-base"
HEAD_REF = "lab/gaslux-review-probe-v1-candidate"
BASE = "87b14e62f59da27d1a859741a9d149973414920f"
HEAD = "afdf58873cd862c6a8bf359824d6b6fb11b168f0"
TREE = "095fd1925b2cef0d7afae50ec7bdf782077fda0c"
BLOB = "3ab13c6904cb4ed4034506919ff6f926295e20ff"
CONFINEMENT = 28200894
DEV_RULE = 28107915
MAIN_EXCLUSIVE = 28259383
LAB_CHECKS = {"adversarial_contracts": 15368,
              "gaslux-inert-probe/safety-v1": 5936904,
              "gaslux-inert-probe/owner-v1": 5936940}
DEV_CHECKS = {"gaslux-dev/safety-v1": 5936904,
              "gaslux-dev/owner-v1": 5936940}

def get(path):
    if path and (not path.startswith("/") or path.startswith("//")):
        raise ValueError("Invalid API path")
    return json.loads(subprocess.check_output(
        ["gh", "api", "--method", "GET", "repos/" + REPO + path],
        timeout=30))

def checks(rule):
    rows = rule.get("required_status_checks", [])
    pairs = {x.get("context"): x.get("integration_id") for x in rows}
    return pairs if len(pairs) == len(rows) else {}

def rules_map(rows):
    by_type = {x["type"]: x.get("parameters", {}) for x in rows}
    return by_type if len(by_type) == len(rows) else {}

def exact_rule(detail):
    if (detail.get("source") != REPO or detail.get("source_type") != "Repository"
        or detail.get("target") != "branch" or detail.get("enforcement") != "active"
        or detail.get("conditions") != {"ref_name": {
            "include": ["refs/heads/" + BASE_REF], "exclude": []}}
        or detail.get("bypass_actors") != []
        or detail.get("current_user_can_bypass") != "never"):
        return False
    m = rules_map(detail.get("rules", []))
    if set(m) != {"deletion", "non_fast_forward", "pull_request", "required_status_checks"}:
        return False
    p, c = m["pull_request"], m["required_status_checks"]
    return (type(p.get("required_approving_review_count")) is int
        and p["required_approving_review_count"] == 2
        and all(p.get(k) is True for k in ("dismiss_stale_reviews_on_push",
                 "require_last_push_approval", "required_review_thread_resolution"))
        and p.get("allowed_merge_methods") == ["squash"]
        and c.get("strict_required_status_checks_policy") is True
        and c.get("do_not_enforce_on_create") is False
        and checks(c) == LAB_CHECKS)

def proposed_rule():
    return {"name": "GASLUX inert #431 exact-target admission (proposal only)",
            "target": "branch", "enforcement": "active", "bypass_actors": [],
            "conditions": {"ref_name": {"include": ["refs/heads/" + BASE_REF], "exclude": []}},
            "rules": [{"type": "deletion"}, {"type": "non_fast_forward"},
                {"type": "pull_request", "parameters": {
                    "required_approving_review_count": 2,
                    "dismiss_stale_reviews_on_push": True,
                    "require_last_push_approval": True,
                    "required_review_thread_resolution": True,
                    "require_code_owner_review": False,
                    "allowed_merge_methods": ["squash"]}},
                {"type": "required_status_checks", "parameters": {
                    "strict_required_status_checks_policy": True,
                    "do_not_enforce_on_create": False,
                    "required_status_checks": [{"context": k, "integration_id": v}
                                               for k, v in LAB_CHECKS.items()]}}]}

def segregated(dev, main, confinement):
    m = rules_map(dev.get("rules", []))
    c = m.get("required_status_checks", {})
    native = checks(c)
    scope = confinement.get("conditions", {}).get("ref_name", {})
    excludes = scope.get("exclude", [])
    return (all(x.get("enforcement") == "active" and
                x.get("current_user_can_bypass") == "never"
                for x in (dev, main, confinement))
        and dev.get("conditions") == {"ref_name": {"include": ["refs/heads/dev"], "exclude": []}}
        and c.get("strict_required_status_checks_policy") is True
        and all(native.get(k) == v for k, v in DEV_CHECKS.items())
        and not set(DEV_CHECKS) & set(LAB_CHECKS)
        and main.get("conditions") == {"ref_name": {"include": ["refs/heads/main"], "exclude": []}}
        and rules_map(main.get("rules", [])) in ({"update": {}}, {"update": {"update_allows_fetch_and_merge": False}})
        and rules_map(confinement.get("rules", [])) in ({"update": {}}, {"update": {"update_allows_fetch_and_merge": False}})
        and scope.get("include") == ["~ALL"]
        and len(excludes) == 3 and set(excludes) == {"refs/heads/main", "refs/heads/dev", "refs/heads/" + BASE_REF})

def exact_candidate(pr, commit, files, refs):
    return (pr.get("number") == PR and pr.get("state") == "open"
        and pr.get("draft") is False and pr.get("merged") is False
        and pr.get("commits") == 1 and pr.get("changed_files") == 1
        and pr.get("additions") == 2 and pr.get("deletions") == 0
        and all(pr.get(k, {}).get("repo", {}).get("id") == RID for k in ("head", "base"))
        and pr.get("head", {}).get("ref") == HEAD_REF and pr["head"].get("sha") == HEAD
        and pr.get("base", {}).get("ref") == BASE_REF and pr["base"].get("sha") == BASE
        and refs == (BASE, HEAD)
        and commit.get("sha") == HEAD and commit.get("tree", {}).get("sha") == TREE
        and [p.get("sha") for p in commit.get("parents", [])] == [BASE]
        and len(files) == 1 and all(files[0].get(k) == v for k,v in {
            "filename":"docs/gaslux-review-probe-v1.txt","sha":BLOB,
            "status":"added","additions":2,"deletions":0,"changes":2}.items()))

def native_ci(rows):
    return any(x.get("name") == "adversarial_contracts" and x.get("head_sha") == HEAD
        and x.get("status") == "completed" and x.get("conclusion") == "success"
        and x.get("app", {}).get("id") == 15368 for x in rows)

def audit(api=get):
    repo = api("")
    if repo.get("id") != RID or repo.get("private") is not False:
        raise ValueError("Wrong public repository")
    def refs():
        return tuple(api("/git/ref/heads/" + x)["object"]["sha"] for x in (BASE_REF, HEAD_REF))
    pr = api("/pulls/431")
    frozen = exact_candidate(pr, api("/git/commits/" + HEAD),
                            api("/pulls/431/files?per_page=100"), refs())
    effective = api("/rules/branches/" + quote(BASE_REF, safe="") + "?per_page=100")
    ids = {x["ruleset_id"] for x in effective}
    if len(effective) >= 100 or len(ids) > 16:
        raise ValueError("Incomplete rules inventory")
    def detail(i):
        return api("/rulesets/" + str(i) + "?includes_parents=false")
    eligible = []
    for i in sorted(ids):
        row = detail(i)
        observed = [x for x in effective if x["ruleset_id"] == i]
        if (row.get("id") == i and exact_rule(row)
            and all(x.get("ruleset_source") == REPO and x.get("ruleset_source_type") == "Repository" for x in observed)
            and rules_map(observed) == rules_map(row["rules"])):
            eligible.append(i)
    conf = detail(CONFINEMENT)
    sep = segregated(detail(DEV_RULE), detail(MAIN_EXCLUSIVE), conf)
    report = api("/commits/" + HEAD + "/check-runs?per_page=100&filter=latest")
    ci = report.get("total_count") == len(report.get("check_runs", [])) and native_ci(report.get("check_runs", []))
    return {"candidate_exact": frozen and refs() == (BASE, HEAD),
        "exact_lab_rule": len(eligible) == 1, "lab_rule_ids": eligible,
        "lab_effective_rule_ids": sorted(ids), "native_ci_exact_head": ci,
        "confinement_exclusions": conf.get("conditions", {}).get("ref_name", {}).get("exclude"),
        "production_context_segregation_readback": sep,
        "merge_authorized": False, "mutation_routes": 0,
        "requires_independent_review": True}

if __name__ == "__main__":
    print("GASLUX_PUBLIC_LAB_ADMISSION " + json.dumps(audit(), sort_keys=True))
