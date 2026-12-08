#!/usr/bin/env python3
"""Independent Safety (5936904) and Owner (5936940) evaluators for MAIN-AUTONOMY-01.

Runs in isolated role-specific GitHub Actions environments on the frozen
authority/public-controller-v1 ref. Never checks out or executes candidate PR
code. Emits SHA- and base-bound commit statuses consumed by the private
ledger-backed controller.
"""
import argparse
import base64
import hashlib
import json
import os
import re
import sys
import urllib.request

REPO = "LMhdez/gaslux"
RID = 1460159259
AUTHORITY_BRANCH = "authority/public-controller-v1"
WORKFLOW_REF = f"{REPO}/.github/workflows/gaslux-agent-integrator.yml@refs/heads/{AUTHORITY_BRANCH}"
ALLOWED_EVENTS = ("schedule", "workflow_dispatch")
ROLES = ("safety", "owner")
ROLE_APPS = {"safety": 5936904, "owner": 5936940}
ROLE_ACTORS = {"safety": 361554749, "owner": 361556198}
ROLE_SLUGS = {"safety": "gaslux-independent-safety", "owner": "gaslux-independent-owner"}
ROLE_CONTEXTS = {"safety": "gaslux-main/safety-v1", "owner": "gaslux-main/owner-v1"}
AUTHORIZED_AUTHORS = {156089838, 159291314, 360620437}
ALLOWED_SCOPES = frozenset({
    "dev-autonomy-tooling",
    "clock-dev-generator",
    "feature-factory-workflow",
    "lifecycle-research-workflow",
    "documentation-only",
})
ALLOWED_WORKFLOWS = {
    ".github/workflows/gaslux-agent-clock.yml": "clock-dev-generator",
    ".github/workflows/gaslux-agent-feature-factory.yml": "feature-factory-workflow",
    ".github/workflows/gaslux-agent-lifecycle-research.yml": "lifecycle-research-workflow",
}
FORBIDDEN_AUTHORITY_PATHS = frozenset({
    ".github/workflows/gaslux-agent-integrator.yml",
    "auto_tests/tools/gaslux_public_authority.py",
    "auto_tests/tools/gaslux_main_autonomy_role.py",
    "auto_tests/tools/gaslux_authority_v3.py",
    "auto_tests/tools/gaslux_app_status_gate.py",
    "auto_tests/tools/gaslux_supervised_admission.py",
    "auto_tests/tools/gaslux_publisher_confinement_probe.py",
    "auto_tests/tools/gaslux_lab_review_probe.py",
})
FORBIDDEN_WORKFLOW_ENVIRONMENTS = (
    "gaslux-public-hosted-authority",
    "gaslux-hosted-authority",
    "gaslux-independent-safety",
    "gaslux-independent-owner",
    "gaslux-main-infrastructure-auth",
    "gaslux-production-integrator",
    "gaslux-private-contract-readonly",
)
STANDARD_RUNNERS = frozenset({
    "ubuntu-22.04",
    "ubuntu-24.04",
    "ubuntu-26.04",
    "ubuntu-latest",
    "windows-2022",
    "windows-2025",
    "windows-latest",
})
MAX_CHANGED_FILES = 64
SHA = re.compile(r"[0-9a-f]{40}")
HEX64 = re.compile(r"[0-9a-f]{64}")


def need(ok, msg):
    if not ok:
        raise ValueError(msg)


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def digest(obj):
    return hashlib.sha256(canonical(obj)).hexdigest()


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise ValueError("Unexpected GitHub API redirect")


def rest(method, path, token, payload=None, *, allow_next=False):
    need(method in ("GET", "POST") and path.startswith("/") and "://" not in path
         and ".." not in path and not any(c.isspace() for c in path), "Invalid API path")
    need(isinstance(token, str) and token and not any(c.isspace() for c in token), "Missing token")
    raw = None if payload is None else canonical(payload)
    req = urllib.request.Request(
        "https://api.github.com" + path,
        data=raw,
        method=method,
        headers={
            "Authorization": "Bearer " + token,
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "Content-Type": "application/json",
        },
    )
    with urllib.request.build_opener(NoRedirect()).open(req, timeout=25) as resp:
        data = resp.read(8_000_001)
        has_next = 'rel="next"' in resp.headers.get("Link", "")
        need(len(data) <= 8_000_000 and (allow_next or not has_next),
             "Oversize or paginated API response")
        parsed = json.loads(data)
        return (parsed, has_next) if allow_next else parsed


def rest_all_open_prs(token):
    rows = []
    seen = set()
    for page in range(1, 21):
        items, has_next = rest(
            "GET",
            f"/repos/{REPO}/pulls?state=open&sort=created&direction=asc&per_page=100&page={page}",
            token,
            allow_next=True,
        )
        need(type(items) is list and len(items) <= 100, "Malformed open PR page")
        for p in items:
            need(type(p.get("id")) is int and p["id"] not in seen, "Duplicate open PR ID")
            seen.add(p["id"])
            rows.append(p)
        if not has_next or len(items) < 100:
            return rows
    raise ValueError("Open PR inventory exceeds 2000 bound")


def rest_all_check_runs(head, token):
    rows = []
    seen = set()
    total = None
    for page in range(1, 11):
        body, has_next = rest(
            "GET",
            f"/repos/{REPO}/commits/{head}/check-runs?per_page=100&page={page}",
            token,
            allow_next=True,
        )
        need(type(body) is dict and type(body.get("check_runs")) is list, "Malformed check-runs page")
        if total is None:
            total = body.get("total_count")
            need(type(total) is int and 0 <= total <= 1000, "Invalid check-runs total_count")
        items = body["check_runs"]
        for c in items:
            need(type(c.get("id")) is int and c["id"] not in seen, "Duplicate check-run ID")
            seen.add(c["id"])
            rows.append(c)
        if not has_next or len(items) < 100:
            need(len(rows) == total, "Incomplete paginated check-runs inventory")
            return rows
    raise ValueError("Check-runs inventory exceeds 1000 bound")


def safe_relpath(path):
    if (type(path) is not str or not path or path.startswith("/")
            or "\\" in path or "//" in path):
        return False
    parts = path.split("/")
    if any(p in ("", ".", "..", ".git") for p in parts):
        return False
    return all(32 <= ord(ch) < 127 for ch in path)


def classify_path(path):
    if not safe_relpath(path) or path in FORBIDDEN_AUTHORITY_PATHS:
        return None
    if path in ALLOWED_WORKFLOWS:
        return ALLOWED_WORKFLOWS[path]
    if path.startswith("docs/") and not path.endswith((".exe", ".dll", ".so", ".bin")):
        return "documentation-only"
    if (path.startswith("auto_tests/tools/gaslux_") and path.endswith(".py")
            and "/" not in path[len("auto_tests/tools/"):]):
        return "dev-autonomy-tooling"
    if (path.startswith("auto_tests/tests/test_") and path.endswith(".py")
            and "/" not in path[len("auto_tests/tests/"):]):
        return "dev-autonomy-tooling"
    return None


def required_checks_for_paths(paths):
    req = {"adversarial_contracts"}
    for p in paths:
        if p == ".github/workflows/gaslux-agent-clock.yml":
            req.add("publisher_contracts")
        if (p == ".github/workflows/gaslux-agent-feature-factory.yml"
                or p.startswith("auto_tests/")):
            req.add("contracts")
    return sorted(req)


def inspect_workflow_text(path, content, base_content=None):
    if type(content) is not str or not content or len(content) > 512_000:
        return False, "workflow_missing_or_oversize"
    lowered = content.lower()
    if "pull_request_target" in lowered:
        return False, "forbidden_pull_request_target"
    if re.search(r"permissions\s*:\s*write-all", lowered):
        return False, "forbidden_write_all_permissions"
    for env_name in FORBIDDEN_WORKFLOW_ENVIRONMENTS:
        if env_name in content:
            return False, f"forbidden_authority_environment:{env_name}"
    for match in re.finditer(r"^\s*runs-on\s*:\s*(.+?)\s*$", content, re.MULTILINE):
        runner = match.group(1).split("#", 1)[0].strip().strip("'\"")
        if runner not in STANDARD_RUNNERS:
            return False, f"non_standard_or_paid_runner:{runner}"
    base_uses = set()
    if type(base_content) is str:
        for m in re.finditer(r"^\s*(?:-\s*)?uses\s*:\s*([^\s#]+)", base_content, re.MULTILINE):
            base_uses.add(m.group(1).strip().strip("'\""))
    for m in re.finditer(r"^\s*(?:-\s*)?uses\s*:\s*([^\s#]+)", content, re.MULTILINE):
        ref = m.group(1).strip().strip("'\"")
        if ref in base_uses:
            continue
        if ref.startswith("LMhdez/gaslux/.github/workflows/"):
            continue
        if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}", ref):
            return False, f"unpinned_action_reference:{ref}"
    return True, "ok"


def normalize_files(files):
    need(type(files) is list and 0 < len(files) <= MAX_CHANGED_FILES,
         "Changed file count outside autonomous bounds")
    normalized = []
    seen = set()
    for row in files:
        need(type(row) is dict, "Malformed PR file entry")
        name = row.get("filename")
        status = row.get("status")
        sha = row.get("sha")
        need(safe_relpath(name) and name not in seen, "Unsafe or duplicate changed path")
        need(status in ("added", "modified", "removed", "renamed"), "Unsupported file status")
        if status == "renamed":
            prev = row.get("previous_filename")
            need(safe_relpath(prev) and classify_path(prev) is not None,
                 "Renamed from unapproved path")
        need(type(sha) is str and SHA.fullmatch(sha) is not None, "Invalid file blob SHA")
        seen.add(name)
        normalized.append({"filename": name, "status": status, "sha": sha})
    normalized.sort(key=lambda x: x["filename"])
    return normalized


def evaluate_safety(pr_meta, files, check_runs, workflow_blobs, base_workflow_blobs=None):
    base_workflow_blobs = base_workflow_blobs or {}
    if not isinstance(pr_meta, dict):
        return {"approved": False, "reason": "malformed_pr"}
    if type(files) is not list or not (0 < len(files) <= MAX_CHANGED_FILES):
        return {"approved": False, "reason": "file_count_out_of_bounds"}
    scopes = set()
    seen = set()
    for row in files:
        name = row.get("filename")
        status = row.get("status")
        sha = row.get("sha")
        mode = row.get("mode")
        if not safe_relpath(name) or name in seen:
            return {"approved": False, "reason": f"unsafe_path:{name}"}
        seen.add(name)
        if mode is not None and mode not in ("100644", "100755"):
            return {"approved": False, "reason": f"forbidden_git_mode:{name}:{mode}"}
        if status not in ("added", "modified", "removed", "renamed"):
            return {"approved": False, "reason": f"unsupported_status:{name}:{status}"}
        if status == "renamed":
            prev = row.get("previous_filename")
            if not safe_relpath(prev) or classify_path(prev) is None:
                return {"approved": False, "reason": f"unapproved_rename_source:{prev}"}
        if type(sha) is not str or not SHA.fullmatch(sha):
            return {"approved": False, "reason": f"invalid_blob_sha:{name}"}
        scope = classify_path(name)
        if scope is None:
            return {"approved": False, "reason": f"unknown_or_authority_path:{name}"}
        scopes.add(scope)
        patch_text = row.get("patch")
        if patch_text is None and status != "removed" and int(row.get("changes", 1)) > 0:
            if not name.startswith("docs/upstream-evidence/"):
                return {"approved": False, "reason": f"binary_or_uninspectable_diff:{name}"}
        if name in ALLOWED_WORKFLOWS and status != "removed":
            ok, why = inspect_workflow_text(
                name, workflow_blobs.get(name), base_workflow_blobs.get(name),
            )
            if not ok:
                return {"approved": False, "reason": f"workflow_policy_denied:{name}:{why}"}
    required = required_checks_for_paths(seen)
    if type(check_runs) is not list:
        return {"approved": False, "reason": "missing_check_runs"}
    by_name = {}
    for cr in check_runs:
        if not isinstance(cr, dict):
            return {"approved": False, "reason": "malformed_check_run"}
        app_id = (cr.get("app") or {}).get("id")
        conclusion = cr.get("conclusion")
        status = cr.get("status")
        if status != "completed":
            if cr.get("name") in required:
                return {"approved": False, "reason": f"required_check_incomplete:{cr.get('name')}"}
            continue
        if conclusion in ("failure", "timed_out", "action_required", "cancelled", "startup_failure"):
            return {"approved": False, "reason": f"failing_check_run:{cr.get('name')}:{conclusion}"}
        if app_id == 15368 and conclusion == "success":
            by_name.setdefault(cr.get("name"), []).append(cr["id"])
    for req in required:
        if req not in by_name:
            return {"approved": False, "reason": f"missing_required_check:{req}"}
    return {
        "approved": True,
        "reason": "ok",
        "scopes": sorted(scopes),
        "required_checks": required,
    }


def evaluate_owner(pr_meta, files, check_runs, workflow_blobs, base_workflow_blobs=None):
    safety = evaluate_safety(pr_meta, files, check_runs, workflow_blobs, base_workflow_blobs)
    if not safety["approved"]:
        return {"approved": False, "reason": "safety_prerequisite:" + safety["reason"]}
    author = (pr_meta.get("user") or {}).get("id")
    if author not in AUTHORIZED_AUTHORS:
        return {"approved": False, "reason": f"unauthorized_author:{author}"}
    if pr_meta.get("base", {}).get("ref") != "main":
        return {"approved": False, "reason": "wrong_target_branch"}
    names = [f["filename"] for f in files]
    touches_tools = any(n.startswith("auto_tests/tools/gaslux_") and f["status"] != "removed"
                        for n, f in zip(names, files))
    touches_tests = any(n.startswith("auto_tests/tests/test_") and f["status"] != "removed"
                        for n, f in zip(names, files))
    if touches_tools and not touches_tests:
        return {"approved": False, "reason": "tooling_change_missing_test_update"}
    return {
        "approved": True,
        "reason": "ok",
        "author_id": author,
        "scopes": safety["scopes"],
        "required_checks": safety["required_checks"],
    }


def candidate_core(pr, pr_id, head, base, tree, composition, files, scopes, required_checks):
    norm_files = normalize_files(files)
    need(type(pr) is int and 0 < pr <= 1_000_000 and type(pr_id) is int and pr_id > 0,
         "Invalid PR identifiers")
    for s in (head, base, tree, composition):
        need(type(s) is str and SHA.fullmatch(s) is not None, "Invalid candidate SHA")
    need(type(scopes) is list and 0 < len(scopes) <= len(ALLOWED_SCOPES)
         and scopes == sorted(set(scopes)) and set(scopes) <= ALLOWED_SCOPES,
         "Invalid autonomous scope list")
    need(type(required_checks) is list and "adversarial_contracts" in required_checks
         and required_checks == sorted(set(required_checks)),
         "Invalid required check list")
    return {
        "schema": "gaslux-main-autonomy-core-v1",
        "repository": REPO,
        "repository_id": RID,
        "target": "main",
        "pr": pr,
        "pr_id": pr_id,
        "head": head,
        "base": base,
        "tree": tree,
        "composition": composition,
        "files_sha256": digest(norm_files),
        "file_count": len(norm_files),
        "scopes": scopes,
        "required_checks": required_checks,
    }


def role_marker(role, pr, base, core_digest, state):
    need(role in ROLES and state in ("success", "failure")
         and type(pr) is int and pr > 0
         and type(base) is str and SHA.fullmatch(base) is not None
         and type(core_digest) is str and HEX64.fullmatch(core_digest) is not None,
         "Invalid role status marker inputs")
    marker = f"GASLUX-MAIN-V1:{role}:{pr}:{base[:12]}:{core_digest[:32]}:{state}"
    need(len(marker) <= 140, "Role status marker exceeds GitHub limit")
    return marker


def verify_execution_context(role, env=None):
    env = os.environ if env is None else env
    expected_job = f"independent_main_{role}"
    need(role in ROLES
         and env.get("GITHUB_ACTIONS") == "true"
         and env.get("RUNNER_ENVIRONMENT") == "github-hosted"
         and env.get("GITHUB_REPOSITORY") == REPO
         and env.get("GITHUB_REPOSITORY_ID") == str(RID)
         and env.get("GITHUB_REF") == "refs/heads/" + AUTHORITY_BRANCH
         and env.get("GITHUB_WORKFLOW_REF") == WORKFLOW_REF
         and env.get("GITHUB_EVENT_NAME") in ALLOWED_EVENTS
         and env.get("GITHUB_RUN_ATTEMPT") == "1"
         and env.get("GITHUB_JOB") == expected_job,
         "Wrong independent role execution context")


def verify_role_identity(role, token):
    slug = ROLE_SLUGS[role]
    app = rest("GET", "/apps/" + slug, token)
    need(app.get("id") == ROLE_APPS[role] and app.get("slug") == slug,
         f"Unexpected {role} App registration")
    repos = rest("GET", "/installation/repositories?per_page=100", token)
    need(repos.get("total_count") == 1 and len(repos.get("repositories", [])) == 1
         and repos["repositories"][0]["id"] == RID
         and repos["repositories"][0]["full_name"] == REPO,
         f"Unexpected {role} installation repository scope")
    bot = rest("GET", "/users/" + slug + "%5Bbot%5D", token)
    need(bot.get("id") == ROLE_ACTORS[role]
         and bot.get("login") == slug + "[bot]"
         and bot.get("type") == "Bot",
         f"Unexpected {role} bot actor")


def _fetch_blob_text(path, ref_sha, token):
    try:
        row = rest("GET", f"/repos/{REPO}/contents/{path}?ref={ref_sha}", token)
    except Exception:
        return None
    if not isinstance(row, dict) or row.get("encoding") != "base64":
        return None
    return base64.b64decode("".join(row["content"].split()), validate=True).decode("utf-8")


def run_role(role, token, *, publish=True, env=None):
    verify_execution_context(role, env=env)
    verify_role_identity(role, token)
    ctx = ROLE_CONTEXTS[role]
    actor = ROLE_ACTORS[role]
    evaluator = evaluate_safety if role == "safety" else evaluate_owner

    live_main = rest("GET", f"/repos/{REPO}/git/ref/heads/main", token)["object"]["sha"]
    need(SHA.fullmatch(live_main) is not None, "Invalid live main ref")
    open_prs = rest_all_open_prs(token)

    main_prs = sorted(
        [p for p in open_prs if (p.get("base") or {}).get("ref") == "main"],
        key=lambda p: p["number"],
    )

    published = []
    revoked = []
    inspected = []

    for p in main_prs:
        n = p["number"]
        if ((p.get("head") or {}).get("repo") or {}).get("id") != RID:
            inspected.append({"pr": n, "action": "skipped_foreign_fork"})
            continue
        pr = rest("GET", f"/repos/{REPO}/pulls/{n}", token)
        head = pr["head"]["sha"]
        branch = pr["head"]["ref"]

        raw_statuses = rest("GET", f"/repos/{REPO}/commits/{head}/statuses?per_page=100", token)
        own_hist = [r for r in raw_statuses if r.get("context") == ctx]
        for r in own_hist:
            need((r.get("creator") or {}).get("id") == actor, f"Foreign issuer on {ctx}")
        already_revoked = any(r.get("state") in ("failure", "error") for r in own_hist)
        prior_success = next((r for r in own_hist if r.get("state") == "success"), None)

        same_sha = [x["number"] for x in open_prs if (x.get("head") or {}).get("sha") == head]
        same_ref = [x["number"] for x in open_prs
                    if (x.get("head") or {}).get("ref") == branch
                    and ((x.get("head") or {}).get("repo") or {}).get("id") == RID]

        eligible_geometry = (
            pr.get("state") == "open"
            and pr.get("merged") is False
            and pr.get("base", {}).get("sha") == live_main
            and pr.get("mergeable") is True
            and SHA.fullmatch(pr.get("merge_commit_sha") or "") is not None
            and same_sha == [n]
            and same_ref == [n]
        )

        if not eligible_geometry:
            if publish and prior_success is not None and not already_revoked:
                desc = f"GASLUX-MAIN-V1:{role}:{n}:{live_main[:12]}:{'0'*32}:failure"
                res = rest("POST", f"/repos/{REPO}/statuses/{head}", token,
                           {"context": ctx, "state": "failure", "description": desc})
                revoked.append({"pr": n, "head": head, "status_id": res["id"], "reason": "stale_or_unmergeable"})
            else:
                inspected.append({"pr": n, "action": "skipped_geometry", "base": pr.get("base", {}).get("sha")})
            continue

        files = rest("GET", f"/repos/{REPO}/pulls/{n}/files?per_page=100", token)
        wf_blobs = {}
        base_wf_blobs = {}
        if type(files) is list and 0 < len(files) <= MAX_CHANGED_FILES:
            for f in files:
                fname = f.get("filename")
                if fname in ALLOWED_WORKFLOWS and f.get("status") != "removed":
                    wf_blobs[fname] = _fetch_blob_text(fname, head, token)
                    base_wf_blobs[fname] = _fetch_blob_text(fname, live_main, token)
        check_runs = rest_all_check_runs(head, token)
        verdict = evaluator(pr, files, check_runs, wf_blobs, base_wf_blobs)

        if not verdict["approved"]:
            if publish and prior_success is not None and not already_revoked:
                desc = f"GASLUX-MAIN-V1:{role}:{n}:{live_main[:12]}:{'0'*32}:failure"
                res = rest("POST", f"/repos/{REPO}/statuses/{head}", token,
                           {"context": ctx, "state": "failure", "description": desc})
                revoked.append({"pr": n, "head": head, "status_id": res["id"], "reason": verdict["reason"]})
            else:
                inspected.append({"pr": n, "action": "denied_or_pending", "reason": verdict["reason"]})
            continue

        head_commit = rest("GET", f"/repos/{REPO}/git/commits/{head}", token)
        merge_commit = rest("GET", f"/repos/{REPO}/git/commits/{pr['merge_commit_sha']}", token)
        if [x["sha"] for x in merge_commit.get("parents", [])] != [live_main, head]:
            inspected.append({"pr": n, "action": "skipped_merge_parents_stale"})
            continue

        core = candidate_core(
            pr=n,
            pr_id=pr["id"],
            head=head,
            base=live_main,
            tree=head_commit["tree"]["sha"],
            composition=merge_commit["sha"],
            files=files,
            scopes=verdict["scopes"],
            required_checks=verdict["required_checks"],
        )
        cdig = digest(core)

        if pr.get("draft") is True:
            inspected.append({
                "pr": n,
                "head": head,
                "action": "draft_ready_preview",
                "core_sha256": cdig,
                "scopes": verdict["scopes"],
            })
            continue

        if already_revoked:
            inspected.append({"pr": n, "head": head, "action": "skipped_terminally_revoked"})
            continue

        expected_marker = role_marker(role, n, live_main, cdig, "success")
        if prior_success is not None and prior_success.get("description") == expected_marker:
            inspected.append({"pr": n, "head": head, "action": "already_published", "status_id": prior_success["id"]})
            continue

        if not publish:
            inspected.append({"pr": n, "head": head, "action": "dry_run_eligible", "marker": expected_marker})
            continue

        need(rest("GET", f"/repos/{REPO}/git/ref/heads/main", token)["object"]["sha"] == live_main,
             "Main moved before role status publication")
        res = rest("POST", f"/repos/{REPO}/statuses/{head}", token,
                   {"context": ctx, "state": "success", "description": expected_marker})
        need((res.get("creator") or {}).get("id") == actor
             and res.get("context") == ctx
             and res.get("state") == "success"
             and res.get("description") == expected_marker,
             "Role status publication receipt mismatch")
        published.append({"pr": n, "head": head, "status_id": res["id"], "core_sha256": cdig})

    return {
        "schema": "gaslux-main-autonomy-role-report-v1",
        "role": role,
        "main_base": live_main,
        "published": published,
        "revoked": revoked,
        "inspected": inspected,
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--role", choices=ROLES, required=True)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    token = os.environ.get("GH_TOKEN", "")
    report = run_role(args.role, token, publish=not args.dry_run)
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except BaseException:
        print("GASLUX_MAIN_AUTONOMY_ROLE_DENIED", file=sys.stderr)
        raise SystemExit(1) from None
