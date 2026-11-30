#!/usr/bin/env python3
"""Inspect generated supervised scopes without executing candidate files."""
from __future__ import annotations

import argparse
import ast
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gaslux_agent_feature_factory as factory
import gaslux_distro_admission as admission
import gaslux_dynamic_development as dynamic
import gaslux_multifile_development as multi
import gaslux_candidate_repair as repair
from gaslux_development_policy import dev_merge_enabled

DYNAMIC_SCOPE = "dynamic-test-demanded-api-v1"
MULTIFILE_SCOPE = "dynamic-multifile-api-v1"
PRODUCT_SCOPES = (factory.SUPERVISED_MEDIA_SCOPE, DYNAMIC_SCOPE, MULTIFILE_SCOPE)
MULTIFILE_BRANCH = re.compile(r"bot/gaslux-multi-(mint|zorin|cachyos|popos|q4os|bazzite)-[0-9a-f]{12}-[0-9a-f]{12}(?:-r[1-9][0-9]{0,6}-[0-9a-f]{12})?")
DYNAMIC_BRANCH = re.compile(r"bot/gaslux-dynamic-(mint|zorin|cachyos|popos|q4os|bazzite)-[0-9a-f]{12}-[0-9a-f]{12}(?:-r[1-9][0-9]{0,6}-[0-9a-f]{12})?")

BRANCH = re.compile(r"bot/gaslux-(test|pins)-(mint|zorin|cachyos|popos|q4os|bazzite)-[0-9a-f]{12}")


def discover():
    rows = admission.complete_page(admission.api(
        "GET", "/pulls?state=open&base=dev&per_page=100"))
    result = {}
    for pr in rows:
        head, base = pr["head"], pr["base"]
        branch = head.get("ref")
        match = BRANCH.fullmatch(branch) if isinstance(branch, str) else None
        dynamic_match = DYNAMIC_BRANCH.fullmatch(branch) if isinstance(branch, str) else None
        multi_match = MULTIFILE_BRANCH.fullmatch(branch) if isinstance(branch, str) else None
        if not (match or dynamic_match or multi_match) or (head.get("repo") or {}).get("full_name") != admission.REPO:
            continue
        if multi_match:
            role, scope = multi_match.group(1), MULTIFILE_SCOPE
        elif dynamic_match:
            role, scope = dynamic_match.group(1), DYNAMIC_SCOPE
        else:
            kind, role = match.groups()
            scope = factory.SUPERVISED_TEST_SCOPE if kind == "test" else factory.SUPERVISED_MEDIA_SCOPE
        number = pr.get("number")
        if (type(number) is not int or not 1 <= number <= 1000000 or number in result
                or (base.get("repo") or {}).get("full_name") != admission.REPO
                or base.get("ref") != "dev" or not admission.valid_sha(head.get("sha"))):
            raise ValueError("Malformed supervised inventory")
        result[number] = (role, scope, head["sha"])
    if len(result) > 16:
        raise ValueError("Supervised candidate inventory exceeds bound")
    return result


def verify_repair_branch(pr, role, head, parent, branch, paths, scope):
    actual = pr["head"]["ref"]
    if actual == branch:
        return
    match = re.fullmatch(re.escape(branch) + r"-r([1-9][0-9]{0,6})-([0-9a-f]{12})", actual)
    if not match:
        raise ValueError("Invalid successor branch")
    n = int(match.group(1))
    if n == pr.get("number") or n > 1000000:
        raise ValueError("Invalid predecessor")
    old = admission.api("GET", f"/pulls/{n}")
    prior_head = old.get("head", {}).get("sha")
    if (old.get("number") != n or not admission.valid_sha(prior_head)
            or prior_head[:12] != match.group(2) or prior_head == head
            or old["head"]["ref"] != branch or old["base"]["ref"] != "dev"
            or old["head"]["repo"]["full_name"] != admission.REPO
            or old["base"]["repo"]["full_name"] != admission.REPO
            or not admission.publisher_ok(old.get("user") or {})
            or old.get("merged") is not False):
        raise ValueError("Unverified repair predecessor")
    reviewer, owners = configured_reviewers()
    owner = owners.get(role)
    if (reviewer is None or owner is None or reviewer == owner
            or reviewer in admission.BOTS.values() or owner in admission.BOTS.values()
            or old["user"]["id"] in (reviewer, owner)
            or not repair.negative_reviews(admission, n, prior_head, (reviewer, owner))
            or canonical_scope(old, role, scope, prior_head) != parent):
        raise ValueError("Independent predecessor rejection not verified")
    previous = {name: repair.semantic_hash(admission.source_at(name, prior_head)) for name in paths}
    if all(repair.semantic_hash(admission.source_at(name, head)) == previous[name] for name in paths):
        raise ValueError("Successor is semantically unchanged")


def dynamic_scope(pr, role, head):
    """Recover the task from immutable source/test bytes, not PR prose."""
    if pr.get("commits") != 1:
        raise ValueError("Dynamic proposal is not a single append")
    parent = admission.single_parent(head)
    source, suite, _ = factory.TASKS[role]
    admission.one_path_commit(parent, head, source)
    before, after = admission.source_at(source, parent), admission.source_at(source, head)
    prefix = before.rstrip(b"\n") + b"\n\n\n"
    if not after.startswith(prefix):
        raise ValueError("Dynamic source prefix changed")
    generated = after[len(prefix):].decode("utf-8")
    nodes = ast.parse(generated).body
    if len(nodes) != 1 or not isinstance(nodes[0], ast.FunctionDef):
        raise ValueError("Dynamic append is not one function")
    symbol = nodes[0].name
    key = factory.sha256(f"{source}:{symbol}".encode())
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        for name in (source, "auto_tests/tests/" + suite):
            p = root / name
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(admission.source_at(name, parent))
        task = dynamic.select_task(root, key)
        if (task["role"] != role
                or dynamic.candidate_bytes(before, symbol, generated) != after):
            raise ValueError("Dynamic task/branch or exact bytes mismatch")
        verify_repair_branch(pr, role, head, parent, dynamic.branch_for(task, parent),
                             [source], DYNAMIC_SCOPE)
    return parent


def multifile_scope(pr, role, head):
    if pr.get("commits") != 1:
        raise ValueError("Multifile proposal must be one commit")
    parent = admission.single_parent(head)
    comparison = admission.api("GET", f"/compare/{parent}...{head}")
    changed = admission.complete_page(comparison["files"])
    if (comparison.get("status") != "ahead" or comparison.get("ahead_by") != 1
            or comparison.get("behind_by") != 0 or comparison.get("total_commits") != 1
            or comparison.get("merge_base_commit", {}).get("sha") != parent
            or not 2 <= len(changed) <= multi.MAX_FILES):
        raise ValueError("Unexpected multifile ancestry")
    names = set()
    for f in changed:
        name = f.get("filename")
        if (not isinstance(name, str) or
                not re.fullmatch(r"assets/live/gaslux_[a-z0-9_]{1,75}\.py", name)
                or f.get("status") != "modified" or f.get("previous_filename") is not None
                or name in names):
            raise ValueError("Unexpected multifile path")
        names.add(name)
    suite = "auto_tests/tests/" + factory.TASKS[role][1]
    test = admission.source_at(suite, parent)
    imports = {n.module for n in ast.parse(test).body
               if isinstance(n, ast.ImportFrom) and n.level == 0
               and multi.MODULE.fullmatch(n.module or "")}
    if not 2 <= len(imports) <= 32 or not names <= {multi.module_path(n) for n in imports}:
        raise ValueError("Multifile test witness missing")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        path = root / suite
        path.parent.mkdir(parents=True)
        path.write_bytes(test)
        for module in sorted(imports):
            name = multi.module_path(module)
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(admission.source_at(name, parent))
        tasks = [t for t in multi.discover(root) if t["role"] == role
                 and {e["path"] for e in t["entries"]} == names]
        if len(tasks) != 1:
            raise ValueError("Multifile mission cannot be reconstructed")
        task = tasks[0]
        branch = f"bot/gaslux-multi-{role}-{task['key'][6:18]}-{parent[:12]}"
        verify_repair_branch(pr, role, head, parent, branch, names, MULTIFILE_SCOPE)
        proposed = {}
        for name in names:
            before = (root / name).read_bytes()
            after = admission.source_at(name, head)
            prefix = before.rstrip(b"\n") + b"\n\n\n"
            if not after.startswith(prefix):
                raise ValueError("Multifile source prefix modified")
            proposed[name] = after[len(prefix):].decode()
        exact = multi.reconstruct(root, task, proposed)
        if any(admission.source_at(name, head) != data for name, data in exact.items()):
            raise ValueError("Multifile bytes mismatch")
    return parent


def canonical_scope(pr, role, scope, head):
    if scope == MULTIFILE_SCOPE:
        return multifile_scope(pr, role, head)
    if scope == DYNAMIC_SCOPE:
        return dynamic_scope(pr, role, head)
    if pr.get("commits") != 1:
        raise ValueError("Supervised proposal is not a single append")
    parent = admission.single_parent(head)
    if pr["head"]["ref"] != factory.supervised_branch(role, parent, scope):
        raise ValueError("Supervised branch mismatch")
    path = factory.scope_target(role, scope)
    admission.one_path_commit(parent, head, path)
    # Materialize only fixed, bounded files as data; never import any candidate
    # or source module into this token-bearing admission process.
    source, suite, _ = factory.TASKS[role]
    paths = {source, "auto_tests/tests/" + suite}
    if scope == factory.SUPERVISED_MEDIA_SCOPE:
        paths.add("release-config.json")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        for name in paths:
            target = root / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(admission.source_at(name, parent))
        addition = factory.supervised_addition(role, scope)
        before, expected = factory.expected_source(root, role, addition, scope=scope)
        if admission.source_at(path, head) != expected or not before:
            raise ValueError("Candidate differs from exact canonical scoped append")
    return parent


VM_PLATFORMS = ("windows10-bios-mbr", "windows10-uefi-gpt", "windows11-uefi-gpt")
VM_MARKER = re.compile(
    r"GASLUX-VM-V1 role=([a-z0-9]+) platform=([a-z0-9-]+) "
    r"head=([0-9a-f]{40}) base=([0-9a-f]{40}) "
    r"run=([1-9][0-9]{0,18}) artifact=([1-9][0-9]{0,18}) "
    r"sha256=([0-9a-f]{64})"
)


def vm_acceptance_verified(reviews, role, head, base, author, safety, owner):
    """Authenticate independent installed-lifecycle evidence, not live ISO proof.

    The reviewer is an externally controlled observer who independently checks
    the archived, exact candidate's complete install/boot/update/uninstall/
    rollback evidence. GitHub metadata binds that review to immutable runs and
    artifact digests. The producer workflow must be separately provisioned and
    reviewed; a missing producer or observer is never treated as success.
    """
    try:
        observer_raw = os.getenv("GASLUX_VM_OBSERVER_ID", "")
        workflow_raw = os.getenv("GASLUX_VM_ACCEPTANCE_WORKFLOW_ID", "")
        if not all(re.fullmatch(r"[1-9][0-9]{0,18}", x)
                   for x in (observer_raw, workflow_raw)):
            return False
        observer, workflow = int(observer_raw), int(workflow_raw)
        if (role not in factory.TASKS or not all(admission.valid_sha(x) for x in (head, base))
                or any(type(x) is not int or x <= 0 for x in (author, safety, owner))
                or observer in (author, safety, owner, *admission.BOTS.values())):
            return False
        rows = admission.complete_page(reviews)
        if any(x.get("state") == "CHANGES_REQUESTED" for x in rows):
            return False
        own = [x for x in rows if x.get("user", {}).get("id") == observer
               and x.get("state") != "COMMENTED"]
        if len(own) != 1 or own[0].get("state") != "APPROVED" or own[0].get("commit_id") != head:
            return False
        platforms = VM_PLATFORMS[1:] if role == "bazzite" else VM_PLATFORMS
        receipts = {}
        for line in str(own[0].get("body", "")).splitlines():
            if not line.startswith("GASLUX-VM-V1"):
                continue
            m = VM_MARKER.fullmatch(line)
            if not m:
                return False
            distro, platform, observed_head, observed_base, run, artifact, digest = m.groups()
            if (distro != role or platform not in platforms or platform in receipts
                    or observed_head != head or observed_base != base):
                return False
            receipts[platform] = (int(run), int(artifact), digest)
        if set(receipts) != set(platforms) or len({v[1] for v in receipts.values()}) != len(platforms):
            return False
        # Extend the existing Lifecycle workflow, but only a separately
        # reviewed installed-guest job can satisfy the acceptance contract.
        definition = admission.api("GET", f"/actions/workflows/{workflow}")
        path = definition.get("path")
        if (definition.get("id") != workflow or definition.get("state") != "active"
                or path != ".github/workflows/gaslux-agent-lifecycle-research.yml"):
            return False
        # Refuse a candidate with a different lab workflow than trusted main.
        trusted = admission.api("GET", "/git/ref/heads/main")["object"]["sha"]
        if not admission.valid_sha(trusted) or admission.source_at(path, head) != admission.source_at(path, trusted):
            return False
        for platform, (run_id, artifact_id, digest) in receipts.items():
            run = admission.api("GET", f"/actions/runs/{run_id}")
            attempt = run.get("run_attempt")
            if (run.get("id") != run_id or run.get("workflow_id") != workflow
                    or run.get("head_sha") != head or run.get("event") != "pull_request"
                    or run.get("repository", {}).get("id") != admission.REPOSITORY_ID
                    or run.get("head_repository", {}).get("id") != admission.REPOSITORY_ID
                    or run.get("status") != "completed" or run.get("conclusion") != "success"
                    or type(attempt) is not int or attempt <= 0):
                return False
            job_data = admission.api("GET", f"/actions/runs/{run_id}/attempts/{attempt}/jobs?per_page=100")
            jobs = admission.complete_page(job_data.get("jobs"))
            if job_data.get("total_count") != len(jobs):
                return False
            required = f"full-installed-lifecycle ({role}, {platform})"
            matching = [j for j in jobs if j.get("name") == required]
            if (len(matching) != 1 or any(j.get("head_sha") != head
                    or j.get("run_id") != run_id or j.get("run_attempt") != attempt
                    or j.get("status") != "completed" or j.get("conclusion") != "success"
                    for j in matching)):
                return False
            data = admission.api("GET", f"/actions/runs/{run_id}/artifacts?per_page=100")
            artifacts = admission.complete_page(data.get("artifacts"))
            if data.get("total_count") != len(artifacts):
                return False
            matching = [a for a in artifacts if a.get("id") == artifact_id]
            if len(matching) != 1:
                return False
            artifact = matching[0]
            if (artifact.get("name") != f"gaslux-full-vm-{role}-{platform}"
                    or artifact.get("expired") is not False
                    or artifact.get("digest") != "sha256:" + digest
                    or type(artifact.get("size_in_bytes")) is not int
                    or not 0 < artifact["size_in_bytes"] <= 64 * 1024 * 1024):
                return False
        return True
    except (OSError, RuntimeError, ValueError, TypeError, KeyError, AttributeError):
        return False


def inspect(number, role, scope, head, reviewer=None, owner=None, *, allow_ready=False):
    row = {"pr": number, "role": role, "scope": scope, "head": head,
           "base": None, "exact_scope_verified": False, "current_base_verified": False,
           "ci_workflow_provenance_verified": False, "ci_verified": False,
           "technical_objection": None, "safety_review_verified": False,
           "backend_owner_verified": False, "full_vm_acceptance_verified": False,
           "merge_authorized": False,
           "release_eligible": False, "next_action": "VERIFY_SUPERVISED_SCOPE"}
    try:
        if not admission.valid_sha(head) or role not in factory.TASKS or scope not in (*factory.SUPERVISED_SCOPES, DYNAMIC_SCOPE, MULTIFILE_SCOPE):
            raise ValueError("Unknown supervised scope")
        pr = admission.api("GET", f"/pulls/{number}")
        base = admission.api("GET", "/git/ref/heads/dev")["object"]["sha"]
        row["base"] = base
        if (not admission.valid_sha(base) or pr.get("number") != number
                or pr.get("state") != "open"
                or (pr.get("draft") is not True and not (allow_ready and pr.get("draft") is False))
                or not admission.publisher_ok(pr.get("user") or {})
                or pr["head"]["sha"] != head or pr["base"]["ref"] != "dev"
                or pr["head"]["repo"]["full_name"] != admission.REPO
                or pr["base"]["repo"]["full_name"] != admission.REPO):
            raise ValueError("Supervised candidate identity mismatch")
        parent = canonical_scope(pr, role, scope, head)
        row["exact_scope_verified"] = True
        row["current_base_verified"] = parent == base
        row["ci_workflow_provenance_verified"] = admission.ci_workflow_provenance(
            head, role, supervised=True)
        row["ci_verified"] = row["ci_workflow_provenance_verified"] and admission.checks_ok(
            admission.api("GET", f"/commits/{head}/check-runs?per_page=100"), head, role)
        reviews = admission.complete_page(admission.api(
            "GET", f"/pulls/{number}/reviews?per_page=100"))
        comments = admission.complete_page(admission.api(
            "GET", f"/issues/{number}/comments?per_page=100"))
        hold = ("SAFETY_DENIED", "BLOCKED_SAFETY", "DO_NOT_MERGE", "SAFETY HOLD", "SECURITY HOLD")
        row["technical_objection"] = (any(r.get("state") == "CHANGES_REQUESTED" for r in reviews)
                                      or any(m in str(c.get("body", "")).upper()
                                             for m in hold for c in comments))
        if not row["technical_objection"]:
            author = pr["user"]["id"]
            row["safety_review_verified"] = admission.review_ok(reviews, reviewer, author, head, base)
            row["backend_owner_verified"] = admission.owner_review_ok(
                reviews, owner, reviewer, author, None, role, head, base, supervised=True)
            if (scope in PRODUCT_SCOPES
                    and row["safety_review_verified"] and row["backend_owner_verified"]):
                row["full_vm_acceptance_verified"] = vm_acceptance_verified(
                    reviews, role, head, base, author, reviewer, owner)
        if (admission.api("GET", "/git/ref/heads/dev")["object"]["sha"] != base
                or admission.api("GET", f"/pulls/{number}")["head"]["sha"] != head):
            raise ValueError("Candidate drift during inspection")
        row["next_action"] = (
            "RESOLVE_TECHNICAL_OBJECTION" if row["technical_objection"] else
            "REFRESH_SUPERVISED_SCOPE" if not row["current_base_verified"] else
            "WAIT_OR_REPAIR_SCOPE_CI" if not row["ci_verified"] else
            "INDEPENDENT_SAFETY_REVIEW" if not row["safety_review_verified"] else
            "BACKEND_OWNER_REVIEW" if not row["backend_owner_verified"] else
            ("PRODUCT_INTEGRATION_ELIGIBLE" if row["full_vm_acceptance_verified"] else
             "COLLECT_VM_EVIDENCE") if scope in PRODUCT_SCOPES else
            "TEST_ONLY_INTEGRATION_ELIGIBLE"
        )
    except (OSError, RuntimeError, ValueError, TypeError, KeyError, AttributeError, SyntaxError):
        for key in row:
            if key.endswith("_verified"):
                row[key] = False
        row["technical_objection"] = None
        row["next_action"] = "VERIFY_SUPERVISED_SCOPE"
    return row


def configured_reviewers():
    raw = os.getenv("GASLUX_SAFETY_REVIEWER_ID", "")
    reviewer = int(raw) if re.fullmatch(r"[1-9][0-9]{0,18}", raw) else None
    owners = admission.parse_owner_ids(
        os.getenv("GASLUX_SUPERVISED_OWNER_IDS") or os.getenv("GASLUX_BACKEND_OWNER_IDS", ""),
        allowed_roles=factory.TASKS)
    return reviewer, owners


def inventory():
    reviewer, owners = configured_reviewers()
    try:
        candidates = discover()
        return {"schema": "gaslux-supervised-admission-v1", "inventory_verified": True,
                "merge_authorized": False, "release_eligible": False,
                "candidates": [inspect(n, role, scope, head, reviewer, owners.get(role))
                               for n, (role, scope, head) in candidates.items()]}
    except (OSError, RuntimeError, ValueError, TypeError, KeyError, AttributeError):
        return {"schema": "gaslux-supervised-admission-v1", "inventory_verified": False,
                "merge_authorized": False, "release_eligible": False, "candidates": []}


def eligible_test(row):
    """A read-only receipt is never merge authority on its own."""
    return (
        row.get("scope") == factory.SUPERVISED_TEST_SCOPE
        and row.get("next_action") == "TEST_ONLY_INTEGRATION_ELIGIBLE"
        and all(row.get(key) is True for key in (
            "exact_scope_verified", "current_base_verified",
            "ci_workflow_provenance_verified", "ci_verified",
            "safety_review_verified", "backend_owner_verified"))
        and row.get("technical_objection") is False
        and admission.valid_sha(row.get("head"))
        and admission.valid_sha(row.get("base"))
    )


def eligible_product(row):
    return (
        row.get("scope") in PRODUCT_SCOPES
        and row.get("next_action") == "PRODUCT_INTEGRATION_ELIGIBLE"
        and all(row.get(key) is True for key in (
            "exact_scope_verified", "current_base_verified",
            "ci_workflow_provenance_verified", "ci_verified",
            "safety_review_verified", "backend_owner_verified",
            "full_vm_acceptance_verified"))
        and row.get("technical_objection") is False
        and admission.valid_sha(row.get("head"))
        and admission.valid_sha(row.get("base"))
    )


# REST merge only pins the PR head. Require GitHub to enforce strict
# up-to-date checks on dev itself; a client-side GET is not a base lock.
STRICT_DEV_QUERY = """
query {
  repository(owner: "LMhdez", name: "gaslux") {
    nameWithOwner
    ref(qualifiedName: "refs/heads/dev") {
      name
      prefix
      target { oid }
      branchProtectionRule {
        isAdminEnforced
        requiresStatusChecks
        requiresStrictStatusChecks
        requiredApprovingReviewCount
        dismissesStaleReviews
        requireLastPushApproval
        requiresConversationResolution
        requiredStatusCheckContexts
        allowsForcePushes
        allowsDeletions
        bypassPullRequestAllowances(first: 1) { totalCount }
        bypassForcePushAllowances(first: 1) { totalCount }
      }
      refUpdateRule {
        requiredStatusCheckContexts
        allowsForcePushes
        allowsDeletions
      }
    }
  }
}
"""


RULESET_BYPASS_QUERY = """
query($id: ID!) {
  node(id: $id) {
    __typename
    ... on RepositoryRuleset {
      id
      databaseId
      enforcement
      source { ... on Repository { nameWithOwner } }
      bypassActors(first: 1) {
        totalCount
        nodes { id }
        pageInfo { hasNextPage hasPreviousPage }
      }
    }
  }
}
"""


def ruleset_bypass_evidence(detail):
    """Use an explicit live GraphQL connection if REST conceals bypass actors.

    Do not infer an empty list from an omitted field, a null connection, a
    permission error, or the current actor's own inability to bypass.
    No alternate token, administrative permission or mutation is used.
    """
    if ("current_user_can_bypass" in detail
            and detail["current_user_can_bypass"] != "never"):
        return "nonempty"
    if "bypass_actors" in detail:
        return "rest_empty" if detail["bypass_actors"] == [] else "nonempty"
    node_id, rid = detail.get("node_id"), detail.get("id")
    if (type(rid) is not int or rid <= 0 or not isinstance(node_id, str)
            or not re.fullmatch(r"[A-Za-z0-9_+/=-]{1,180}", node_id)):
        return "unknown"
    try:
        raw = subprocess.run(["gh", "api", "graphql", "-f", "query=" + RULESET_BYPASS_QUERY,
                              "-f", "id=" + node_id],
                             check=True, timeout=30, capture_output=True).stdout
        if len(raw) > 65536:
            return "unknown"
        data = json.loads(raw)
        if data.get("errors"):
            return "unknown"
        node = data["data"]["node"]
        if (node["__typename"] != "RepositoryRuleset" or node["id"] != node_id
                or type(node["databaseId"]) is not int or node["databaseId"] != rid
                or node["enforcement"] != "ACTIVE"
                or node["source"]["nameWithOwner"] != admission.REPO):
            return "unknown"
        actors = node["bypassActors"]
        if type(actors["totalCount"]) is not int:
            return "unknown"
        if actors["totalCount"] > 0:
            return "nonempty"
        if (actors["totalCount"] != 0 or actors["nodes"] != []
                or actors["pageInfo"] != {"hasNextPage": False, "hasPreviousPage": False}):
            return "unknown"
        # Bind the second observation to the same complete REST policy and
        # reject concurrent ruleset updates, including bypass-only changes.
        fresh = admission.api("GET", f"/rulesets/{rid}?includes_parents=false")
        if (not isinstance(detail.get("updated_at"), str) or not detail["updated_at"]
                or fresh != detail):
            return "unknown"
        return "graphql_empty"
    except (OSError, subprocess.SubprocessError, RuntimeError, ValueError, TypeError, KeyError, AttributeError):
        return "unknown"


def readonly_gh_json(endpoint):
    """Fixed caller-selected GET endpoints only; never return credential material."""
    raw = subprocess.run(["gh", "api", "--method", "GET", endpoint],
                         check=True, timeout=30, capture_output=True).stdout
    if len(raw) > 262144:
        raise ValueError("Oversized GitHub response")
    return json.loads(raw)


def required_role_teams_verified(reviews, role_ids):
    """Require separate server-enforced singleton teams, covering every path.

    A generic approval count is not an atomic named-role gate. Missing team
    support (including user-owned repositories), hidden membership, alternate
    members or incomplete membership must deny autonomous merge. Membership
    and policy administration must remain trusted throughout the merge.
    """
    if (len(role_ids) != 2 or any(type(x) is not int or x <= 0 for x in role_ids)
            or len(set(role_ids)) != 2 or set(role_ids) & set(admission.BOTS.values())):
        return False
    required = reviews.get("required_reviewers")
    if not isinstance(required, list) or not 2 <= len(required) <= 15:
        return False
    matched, seen = set(), set()
    for row in required:
        if (row.get("file_patterns") != ["**"] or row.get("minimum_approvals") != 1
                or row.get("reviewer", {}).get("type") != "Team"):
            continue
        tid = row["reviewer"].get("id")
        if type(tid) is not int or tid <= 0 or tid in seen:
            return False
        seen.add(tid)
        members = admission.complete_page(readonly_gh_json(f"teams/{tid}/members?per_page=100"))
        if len(members) == 1:
            actor = members[0].get("id")
            if type(actor) is int and actor in role_ids:
                matched.add(actor)
    return matched == set(role_ids)


def required_role_codeowners_verified(base, head, reviews, role_ids):
    """Personal-repository alternative for distinct existing changed files.

    Accept a deliberately small, unambiguous CODEOWNERS grammar: rooted
    literal file paths and exactly one individual owner per line. The base
    branch policy must be server-enforced, error-free and immutable within
    this candidate. Single-file proposals cannot meet both roles this way.
    """
    if (reviews.get("require_code_owner_review") is not True
            or not admission.valid_sha(base) or not admission.valid_sha(head)
            or len(role_ids) != 2 or len(set(role_ids)) != 2
            or any(type(x) is not int or x <= 0 or x in admission.BOTS.values()
                   for x in role_ids)):
        return False
    comparison = admission.api("GET", f"/compare/{base}...{head}")
    changed = admission.complete_page(comparison["files"])
    if (comparison.get("status") != "ahead" or comparison.get("ahead_by") != 1
            or comparison.get("behind_by") != 0 or comparison.get("total_commits") != 1
            or comparison.get("merge_base_commit", {}).get("sha") != base
            or not 2 <= len(changed) <= 3):
        return False
    names = set()
    for row in changed:
        name = row.get("filename")
        if (not isinstance(name, str)
                or not re.fullmatch(r"assets/live/gaslux_[a-z0-9_]{1,75}\.py", name)
                or row.get("status") != "modified" or row.get("previous_filename") is not None
                or name in names):
            return False
        names.add(name)
    # .github/CODEOWNERS has GitHub's highest lookup precedence.
    manifest = admission.source_at(".github/CODEOWNERS", base)
    if not 0 < len(manifest) <= 32768 or admission.source_at(".github/CODEOWNERS", head) != manifest:
        return False
    mapping = {}
    for line in manifest.decode("utf-8").splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        match = re.fullmatch(r"/([A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*)[ \t]+@([A-Za-z0-9-]{1,39})", line)
        if not match:
            return False
        path, login = match.groups()
        if any(part in (".", "..") for part in path.split("/")) or path in mapping:
            return False
        mapping[path] = login.lower()
    if ".github/CODEOWNERS" not in mapping or not names <= mapping.keys():
        return False
    identities = {}
    for actor in role_ids:
        user = readonly_gh_json(f"user/{actor}")
        login = user.get("login")
        if (user.get("id") != actor or user.get("type") != "User"
                or not isinstance(login, str) or not re.fullmatch(r"[A-Za-z0-9-]{1,39}", login)):
            return False
        # Read live collaborator permissions; an invalid code owner must never
        # be mistaken for an enforced one. Missing access fails closed.
        permission = readonly_gh_json(f"repos/{admission.REPO}/collaborators/{login}/permission")
        if (permission.get("user", {}).get("id") != actor
                or permission.get("permission") != "write"):
            return False
        identities[login.lower()] = actor
    if len(identities) != 2 or mapping[".github/CODEOWNERS"] != next(
            login for login, actor in identities.items() if actor == role_ids[0]):
        return False
    if {identities.get(mapping[name]) for name in names} != set(role_ids):
        return False
    errors = readonly_gh_json(f"repos/{admission.REPO}/codeowners/errors?ref={base}")
    return errors.get("errors") == []


def role_review_protected(base, reviewer, owner, *, head=None):
    """No classic count-only fallback for named-role authorization."""
    return strict_ruleset_protected(base, role_ids=(reviewer, owner), candidate_head=head)


REVIEW_APP_PERMISSIONS = {"metadata": "read", "contents": "read",
                          "pull_requests": "write", "actions": "read",
                          "checks": "read", "issues": "read"}


def review_app_actor(kind, *, status_permission=False, registration=False):
    """Resolve a bot from the trusted pinned token-mint step, not /user.

    The workflow binds the token, slug and installation ID to the same
    action invocation. Public bot lookup alone is not authentication.
    The live installation token must be scoped to this exact repository.
    No token or private key is printed or returned.
    """
    if kind not in ("safety", "owner") or not os.getenv("GH_TOKEN"):
        raise ValueError("Independent App credential required")
    clients = {role: os.getenv(f"GASLUX_{role.upper()}_APP_CLIENT_ID", "")
               for role in ("safety", "owner", "publish")}
    if (not all(re.fullmatch(r"[A-Za-z0-9_.-]{8,128}", value) for value in clients.values())
            or len(set(clients.values())) != 3):
        raise ValueError("Separate configured GitHub Apps required")
    slug = os.getenv("GASLUX_MINTED_APP_SLUG", "")
    installation = os.getenv("GASLUX_MINTED_INSTALLATION_ID", "")
    if (not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,99}", slug)
            or not re.fullmatch(r"[1-9][0-9]{0,18}", installation)
            or slug + "[bot]" in admission.BOTS):
        raise ValueError("Invalid or publisher App identity")
    app = readonly_gh_json("apps/" + slug)
    if (app.get("slug") != slug or app.get("client_id") != clients[kind]
            or type(app.get("id")) is not int or app["id"] <= 0
            or app.get("permissions") not in (
                ({**REVIEW_APP_PERMISSIONS, "statuses": "write"},) if status_permission else
                (REVIEW_APP_PERMISSIONS, {**REVIEW_APP_PERMISSIONS, "statuses": "write"})
                if (os.getenv("GASLUX_APP_STATUS_GATES_ENABLED") == "true"
                    or (os.getenv("GASLUX_STATUS_PILOT_ENABLED") == "true"
                        and os.getenv("GASLUX_AUTONOMY_PAUSED") == "true"))
                else (REVIEW_APP_PERMISSIONS,))):
        raise ValueError("App registration or least-privilege permissions unverified")
    repositories = readonly_gh_json("installation/repositories?per_page=100")
    rows = repositories.get("repositories")
    if (repositories.get("total_count") != 1 or not isinstance(rows, list)
            or len(rows) != 1 or rows[0].get("full_name") != admission.REPO):
        raise ValueError("App token is not scoped to the exact repository")
    actor = readonly_gh_json("users/" + slug + "%5Bbot%5D")
    if (actor.get("type") != "Bot" or actor.get("login") != slug + "[bot]"
            or type(actor.get("id")) is not int or actor["id"] <= 0
            or actor["id"] in admission.BOTS.values()):
        raise ValueError("Independent App bot identity unverified")
    if registration:
        return {"actor": actor["id"], "app_id": app["id"], "slug": slug}
    return actor["id"]


def credential_probe(kind):
    """During pause, check the actual independent token using GET only."""
    report = {"kind": kind, "read_only": True, "merge_authorized": False,
              "credential_verified": False, "review_capability_verified": False,
              "server_role_enforcement_verified": False, "roles": []}
    if (kind not in ("safety", "owner")
            or os.getenv("GITHUB_REPOSITORY") != admission.REPO
            or os.getenv("GITHUB_REF") != "refs/heads/main"
            or os.getenv("GITHUB_EVENT_NAME") not in ("push", "workflow_dispatch")
            or os.getenv("GASLUX_AUTONOMY_PAUSED", "").strip().lower() != "true"):
        raise ValueError("Trusted paused main probe required")
    reviewer, owners = configured_reviewers()
    if (type(reviewer) is not int or reviewer in admission.BOTS.values()
            or reviewer in owners.values() or not os.getenv("GH_TOKEN")):
        return {**report, "status": "identity_or_credential_missing"}
    try:
        identity = review_app_actor(kind)
        roles = sorted(role for role, value in owners.items() if value == identity)
        if ((kind == "safety" and identity != reviewer)
                or (kind == "owner" and (identity == reviewer or not roles))):
            return {**report, "status": "identity_mismatch"}
        return {**report, "status": "identity_verified", "credential_verified": True,
                "roles": roles if kind == "owner" else []}
    except (OSError, subprocess.SubprocessError, RuntimeError, ValueError, TypeError, KeyError, AttributeError):
        return {**report, "status": "probe_unavailable"}


# Production registration IDs must come from the authenticated production
# App pilot, not the different laboratory Apps or bot user IDs.
APP_STATUS_CONTEXTS = {kind: "gaslux-dev/" + kind + "-v1" for kind in ("safety", "owner")}
MAIN_REQUIRED_CHECK = "adversarial_contracts"


def configured_status_sources():
    ids = {}
    for kind, context in APP_STATUS_CONTEXTS.items():
        raw = os.getenv("GASLUX_" + kind.upper() + "_APP_ID", "")
        if not re.fullmatch(r"[1-9][0-9]{0,15}", raw):
            return {}
        value = int(raw)
        if value in (15368, 5938492, 5938509, 361554749, 361556198):
            return {}
        ids[context] = value
    return ids if len(set(ids.values())) == 2 else {}


def exact_required_checks(checks, *, require_app_statuses=False):
    if not isinstance(checks, list) or not 0 < len(checks) < 100:
        return False
    sources = {}
    expected = configured_status_sources()
    reserved = set(APP_STATUS_CONTEXTS.values())
    for item in checks:
        if not isinstance(item, dict):
            return False
        context, source = item.get("context"), item.get("integration_id")
        if (not isinstance(context, str) or not context.strip() or context in sources
                or type(source) is not int
                or (context in reserved and (context not in expected or source != expected[context]))
                or (context not in reserved and source != 15368)):
            return False
        sources[context] = source
    pinned = set(sources) & reserved
    return (admission.COMMON_CHECKS <= sources.keys()
            and (pinned == reserved if require_app_statuses
                 else not pinned or pinned == reserved))


def strict_ruleset_protected(base, *, role_ids=None, candidate_head=None,
                             require_app_statuses=None):
    """Accept only an active exact-dev repository ruleset with visible no-bypass policy.

    Effective rule listing alone does not expose bypass actors. Never infer
    that a missing bypass_actors field means an empty list, and never acquire
    administrative credentials to make this check succeed.
    """
    if require_app_statuses is None:
        require_app_statuses = os.getenv("GASLUX_APP_STATUS_GATES_ENABLED") == "true"
    try:
        if not admission.valid_sha(base):
            return False
        if admission.api("GET", "/git/ref/heads/dev")["object"]["sha"] != base:
            return False
        rows = admission.complete_page(admission.api(
            "GET", "/rules/branches/dev?per_page=100"))
        groups = {}
        for row in rows:
            if (row.get("ruleset_source_type") != "Repository"
                    or row.get("ruleset_source") != admission.REPO):
                continue
            rid = row.get("ruleset_id")
            if type(rid) is not int or rid <= 0:
                return False
            groups.setdefault(rid, []).append(row)
        if len(groups) > 16:
            return False
        for rid, active in sorted(groups.items()):
            kinds = {row.get("type") for row in active}
            if not {"deletion", "non_fast_forward", "pull_request",
                    "required_status_checks"} <= kinds:
                continue
            detail = admission.api("GET", f"/rulesets/{rid}?includes_parents=false")
            if (detail.get("id") != rid or detail.get("source_type") != "Repository"
                    or detail.get("source") != admission.REPO
                    or detail.get("target") != "branch" or detail.get("enforcement") != "active"
                    or detail.get("conditions") != {
                        "ref_name": {"include": ["refs/heads/dev"], "exclude": []}}):
                continue
            declared = admission.complete_page(detail["rules"])
            by_type = {row["type"]: row for row in declared}
            active_by_type = {row["type"]: row for row in active}
            if (len(by_type) != len(declared) or len(active_by_type) != len(active)
                    or set(by_type) != set(active_by_type)
                    or any(row.get("parameters", {}) != active_by_type[kind].get("parameters", {})
                           for kind, row in by_type.items())):
                continue
            # Do not accept a ruleset that restricts all updates, even PR merges.
            if "update" in by_type:
                continue
            reviews = by_type["pull_request"].get("parameters", {})
            if (type(reviews.get("required_approving_review_count")) is not int
                    or reviews["required_approving_review_count"] < 2
                    or any(reviews.get(key) is not True for key in (
                        "dismiss_stale_reviews_on_push", "require_last_push_approval",
                        "required_review_thread_resolution"))):
                continue
            params = by_type["required_status_checks"]["parameters"]
            checks = params["required_status_checks"]
            if (params.get("strict_required_status_checks_policy") is not True
                    or params.get("do_not_enforce_on_create") is True
                    or not exact_required_checks(checks, require_app_statuses=require_app_statuses)):
                continue
            if ruleset_bypass_evidence(detail) not in ("rest_empty", "graphql_empty"):
                continue
            if role_ids is not None and not (
                    required_role_teams_verified(reviews, role_ids)
                    or required_role_codeowners_verified(base, candidate_head, reviews, role_ids)):
                continue
            # Recheck the exact base, not an inferred merge base. The GitHub
            # server enforces the strict rule at merge time.
            return admission.api("GET", "/git/ref/heads/dev")["object"]["sha"] == base
        return False
    except (OSError, subprocess.SubprocessError, RuntimeError, ValueError, TypeError, KeyError, AttributeError):
        return False


def strict_dev_protected(base):
    """Read effective server policy with the same token used to merge.

    Unknown, missing, unreadable or bypassable policy is not merge authority.
    The safety argument assumes trusted admins do not disable the rules during
    integration; the server rejects concurrent ordinary updates to dev and
    enforces independent review count, stale dismissal and conversation resolution.
    Exact role/HEAD review checks remain separate application gates.
    """
    try:
        if not admission.valid_sha(base):
            return False
        if os.getenv("GASLUX_APP_STATUS_GATES_ENABLED") == "true":
            return strict_ruleset_protected(base, require_app_statuses=True)
        raw = subprocess.run(
            ["gh", "api", "graphql", "-f", "query=" + STRICT_DEV_QUERY],
            check=True, timeout=30, capture_output=True,
        ).stdout
        if len(raw) > 65536:
            return False
        data = json.loads(raw)
        if data.get("errors"):
            return False
        repo = data["data"]["repository"]
        ref = repo["ref"]
        if (repo["nameWithOwner"] != admission.REPO
                or ref["name"] != "dev" or ref["prefix"] != "refs/heads/"
                or ref["target"]["oid"] != base):
            return False
        rule, effective = ref["branchProtectionRule"], ref["refUpdateRule"]
        if rule is None:
            return strict_ruleset_protected(base)
        checks = rule["requiredStatusCheckContexts"]
        enforced = effective["requiredStatusCheckContexts"]
        return (
            repo["nameWithOwner"] == admission.REPO
            and ref["name"] == "dev" and ref["prefix"] == "refs/heads/"
            and ref["target"]["oid"] == base
            and all(rule[k] is True for k in (
                "isAdminEnforced", "requiresStatusChecks", "requiresStrictStatusChecks",
                "dismissesStaleReviews", "requireLastPushApproval", "requiresConversationResolution"))
            and type(rule["requiredApprovingReviewCount"]) is int
            and rule["requiredApprovingReviewCount"] >= 2
            and all(rule[k] is False and effective[k] is False for k in (
                "allowsForcePushes", "allowsDeletions"))
            and all(type(rule[k]["totalCount"]) is int and rule[k]["totalCount"] == 0
                    for k in ("bypassPullRequestAllowances", "bypassForcePushAllowances"))
            and type(checks) is list and 0 < len(checks) <= 100
            and all(type(x) is str and x.strip() for x in checks)
            and admission.COMMON_CHECKS <= set(checks)
            and type(enforced) is list and set(checks) <= set(enforced)
        )
    except (OSError, subprocess.SubprocessError, ValueError, TypeError, KeyError, AttributeError):
        return False


def production_merge_policy(base):
    """Explicit opt-in is necessary but never sufficient for a production merge."""
    return (os.getenv("GASLUX_PRODUCTION_MERGE_ENABLED") == "true"
            and os.getenv("GASLUX_AUTONOMY_PAUSED") == "false"
            and os.getenv("GASLUX_APP_STATUS_GATES_ENABLED") == "true"
            and production_policy_observed(base)
            and strict_ruleset_protected(base, require_app_statuses=True))


def production_policy_observed(base):
    """Read-only observation of trusted main and target confinement policy.

    A SHA-pinned PR merge does not atomically pin its target ref. Require
    an active server-side all-branches update restriction excluding only dev.
    Policy administrators are trusted not to edit rules during the operation.
    This is a policy observation, not proof of a successful live pilot.
    """
    if not admission.valid_sha(base):
        return False
    api = admission.api
    try:
        # Parameterless update is the observed REST representation. Only
        # admit it on the exact standalone repository, never on a fork
        # where fetch-and-merge exceptions could have different semantics.
        repo = api("GET", "")
        if (repo.get("id") != admission.REPOSITORY_ID
                or repo.get("full_name") != admission.REPO
                or repo.get("fork") is not False
                or repo.get("default_branch") != "main"):
            return False
        if api("GET", "/git/ref/heads/dev")["object"]["sha"] != base:
            return False
        main = api("GET", "/git/ref/heads/main")["object"]["sha"]
        if not admission.valid_sha(main) or main != os.getenv("GITHUB_SHA"):
            return False
        # Require repository-local exact main protection for trusted workflow
        # changes, and a separate wildcard restriction against PR retargeting.
        inventory = admission.complete_page(api("GET", "/rulesets?includes_parents=false&per_page=100"))
        if len(inventory) > 16:
            return False
        main_rules = admission.complete_page(api("GET", "/rules/branches/main?per_page=100"))
        dev_rules = admission.complete_page(api("GET", "/rules/branches/dev?per_page=100"))
        seen = set()
        trusted_main = confined = False
        matched = []
        for item in inventory:
            rid = item.get("id")
            if type(rid) is not int or rid <= 0 or rid in seen:
                return False
            seen.add(rid)
            if (item.get("source_type") != "Repository" or item.get("source") != admission.REPO
                    or item.get("target") != "branch" or item.get("enforcement") != "active"):
                continue
            detail = api("GET", f"/rulesets/{rid}?includes_parents=false")
            if (detail.get("id") != rid or detail.get("source") != admission.REPO
                    or detail.get("source_type") != "Repository" or detail.get("target") != "branch"
                    or detail.get("enforcement") != "active"
                    or detail.get("current_user_can_bypass") != "never"):
                continue
            rules = admission.complete_page(detail["rules"])
            by_type = {row["type"]: row.get("parameters", {}) for row in rules}
            effective_rows = [row for row in main_rules if row.get("ruleset_id") == rid]
            effective = {row["type"]: row.get("parameters", {}) for row in effective_rows}
            if (len(by_type) != len(rules) or len(effective) != len(effective_rows)
                    or by_type != effective
                    or any(row.get("ruleset_source") != admission.REPO
                           or row.get("ruleset_source_type") != "Repository" for row in effective_rows)):
                continue
            conditions = detail.get("conditions")
            if (conditions == {"ref_name": {"include": ["~ALL"], "exclude": ["refs/heads/dev"]}}
                    and "update" in by_type
                    and by_type["update"] in ({}, {"update_allows_fetch_and_merge": False})
                    and not any(row.get("ruleset_id") == rid for row in dev_rules)):
                confined = True
                matched.append((rid, detail))
            if (conditions == {"ref_name": {"include": ["refs/heads/main"], "exclude": []}}
                    and {"deletion", "non_fast_forward", "pull_request", "required_status_checks"} <= set(by_type)
                    and ruleset_bypass_evidence(detail) in ("rest_empty", "graphql_empty")):
                reviews = by_type["pull_request"]
                checks = by_type["required_status_checks"]
                required = checks.get("required_status_checks")
                if (type(reviews.get("required_approving_review_count")) is int
                        and reviews["required_approving_review_count"] >= 1
                        and all(reviews.get(key) is True for key in (
                            "dismiss_stale_reviews_on_push", "require_last_push_approval",
                            "required_review_thread_resolution"))
                        and checks.get("strict_required_status_checks_policy") is True
                        and checks.get("do_not_enforce_on_create") is False
                        and isinstance(required, list) and 0 < len(required) < 100
                        and all(isinstance(row, dict) and isinstance(row.get("context"), str)
                                and row["context"].strip()
                                and row.get("integration_id") == 15368 for row in required)
                        and MAIN_REQUIRED_CHECK in {row["context"] for row in required}
                        and len({row["context"] for row in required}) == len(required)):
                    trusted_main = True
                    matched.append((rid, detail))
        return (trusted_main and confined
                and all(api("GET", f"/rulesets/{rid}?includes_parents=false") == detail
                        for rid, detail in matched)
                and api("GET", "/git/ref/heads/main")["object"]["sha"] == main
                and api("GET", "/git/ref/heads/dev")["object"]["sha"] == base)
    except (OSError, RuntimeError, ValueError, TypeError, KeyError, AttributeError):
        return False


def independent_status_receipts_verified(number, role, head, base):
    """Require the exact two live production receipts, not the inert pilot."""
    try:
        import gaslux_app_status_gate as statuses
        statuses.frozen(number, head, base)
        first = statuses.status_receipts(head)
        if not all(statuses.receipt_ok(first.get(k), k, number, role, base)
                   for k in statuses.ROLES):
            return False
        statuses.frozen(number, head, base)
        return statuses.status_receipts(head) == first
    except (OSError, RuntimeError, ValueError, TypeError, KeyError, AttributeError):
        return False


def integrate_one(*, product=False, reserve_only=False, reservation=None):
    """Trusted-main-only bounded integration, never executes candidate code."""
    lane = dev_merge_enabled()
    if lane:
        from gaslux_dev_lane import merge_policy as active_policy, test_role_policy, send_merge_once, verify_merge_actor
        if product:
            return {"status": "separate_product_authority_required", "release_eligible": False}
    else:
        active_policy = production_merge_policy
    if reserve_only or reservation is not None:
        if not lane or product:
            raise ValueError("Reservation is exclusive to canonical dev tests")
    if lane and not reserve_only and reservation is None:
        raise ValueError("Durable dev merge reservation required")
    if (os.getenv("GITHUB_REPOSITORY") != admission.REPO
            or os.getenv("GITHUB_REF") != "refs/heads/main"
            or os.getenv("GITHUB_EVENT_NAME") not in ("schedule", "workflow_dispatch", "push")
            or (os.getenv("GASLUX_AUTONOMY_PAUSED", "").lower() == "true" and not lane)):
        raise ValueError("Untrusted integration context")
    reviewer, owners = configured_reviewers()
    expected_scopes = PRODUCT_SCOPES if product else (factory.SUPERVISED_TEST_SCOPE,)
    eligible = eligible_product if product else eligible_test
    for number, (role, scope, head) in sorted(discover().items()):
        if reservation is not None and (number,head) != (reservation["pr"],reservation["head"]):
            continue
        if scope not in expected_scopes:
            continue
        row = inspect(number, role, scope, head, reviewer, owners.get(role), allow_ready=True)
        if not eligible(row):
            continue
        base = row["base"]
        if reservation is not None and base != reservation["base"]:
            return {"status":"reservation_base_drift"}
        if not active_policy(base):
            return {"status": "dev_lane_policy_required" if lane else "production_merge_policy_required", "pr": number, "head": head}
        if not strict_dev_protected(base):
            return {"status": "strict_base_protection_required", "pr": number, "head": head}
        roles_ok = (test_role_policy(number, role, scope, head, base) if lane else
                    role_review_protected(base, reviewer, owners.get(role), head=head))
        if not roles_ok:
            return {"status": "dev_app_role_proof_required" if lane else "server_role_review_protection_required",
                    "pr": number, "head": head}
        if not independent_status_receipts_verified(number, role, head, base):
            return {"status": "independent_status_receipts_required", "pr": number, "head": head}
        pr = admission.api("GET", f"/pulls/{number}")
        if pr["head"]["sha"] != head or pr["base"]["sha"] != base or (lane and pr["base"]["ref"] != "dev"):
            raise ValueError("Candidate drift before ready")
        if reserve_only:
            return {"status":"reserved","pr":number,"head":head,"base":base}
        if pr.get("draft") is True:
            # No candidate code, no shell interpolation, fixed repository.
            subprocess.run(["gh", "pr", "ready", str(number), "--repo", admission.REPO],
                           check=True, timeout=60)
        checked = inspect(number, role, scope, head, reviewer, owners.get(role), allow_ready=True)
        if not eligible(checked) or checked["base"] != base:
            return {"status": "drift_before_merge", "pr": number, "head": head}
        pr = admission.api("GET", f"/pulls/{number}")
        if (pr.get("draft") is not False or pr.get("mergeable_state") != "clean"
                or (lane and pr["base"]["ref"] != "dev")
                or pr["head"]["sha"] != head or pr["base"]["sha"] != base
                or admission.api("GET", "/git/ref/heads/dev")["object"]["sha"] != base):
            return {"status": "waiting_for_github", "pr": number, "head": head}
        if not strict_dev_protected(base):
            return {"status": "strict_base_protection_required", "pr": number, "head": head}
        roles_ok = (test_role_policy(number, role, scope, head, base) if lane else
                    role_review_protected(base, reviewer, owners.get(role), head=head))
        if not roles_ok:
            return {"status": "dev_app_role_proof_required" if lane else "server_role_review_protection_required",
                    "pr": number, "head": head}
        if not independent_status_receipts_verified(number, role, head, base):
            return {"status": "independent_status_receipts_required", "pr": number, "head": head}
        if not active_policy(base):
            return {"status": "dev_lane_policy_required" if lane else "production_merge_policy_required", "pr": number, "head": head}
        if lane:
            # Reconcile the persistent journal before the final live role
            # proof; a history scan must not age that final proof.
            from gaslux_dev_attempt import require_current_reservation
            require_current_reservation(reservation)
            # Native strict checks and two source-pinned states enforce at PUT.
            if not test_role_policy(number,role,scope,head,base):
                return {"status":"dev_app_role_proof_required","pr":number,"head":head}
            import gaslux_app_status_gate as statuses
            statuses.frozen(number,head,base)
        # Do not retry with an updated base or bypass protection. A concurrent
        # dev advance makes the exact single-parent head out of date; GitHub's
        # strict rule must reject this request at merge time.
        result = (send_merge_once(number, head, base) if lane else
                  admission.api("PUT", f"/pulls/{number}/merge",
                                {"sha": head, "merge_method": "squash"}))
        if result.get("merged") is not True or not admission.valid_sha(result.get("sha")):
            raise RuntimeError("GitHub did not confirm merge")
        if admission.single_parent(result["sha"]) != base:
            raise RuntimeError("Merged commit parent differs from reviewed base; investigate")
        merged_tree = admission.api("GET", f"/git/commits/{result['sha']}")["tree"]["sha"]
        reviewed_tree = admission.api("GET", f"/git/commits/{head}")["tree"]["sha"]
        if not admission.valid_sha(merged_tree) or merged_tree != reviewed_tree:
            raise RuntimeError("Merged tree differs from reviewed tree; investigate")
        closed = admission.api("GET", f"/pulls/{number}")
        if (closed.get("state") != "closed" or closed.get("merged") is not True
                or closed.get("merge_commit_sha") != result["sha"]
                or closed.get("head", {}).get("sha") != head
                or closed.get("base", {}).get("ref") != "dev"):
            raise RuntimeError("Post-merge PR closure not verified; investigate")
        if lane:
            verify_merge_actor(closed)
        live = admission.api("GET", "/git/ref/heads/dev")["object"]["sha"]
        if not admission.valid_sha(live):
            raise RuntimeError("Post-merge dev ref invalid")
        if live != result["sha"]:
            relation = admission.api("GET", f"/compare/{result['sha']}...{live}")
            if (relation.get("status") != "ahead"
                    or relation.get("behind_by") != 0
                    or relation.get("merge_base_commit", {}).get("sha") != result["sha"]):
                raise RuntimeError("Merged commit not proven in live dev")
        return {"status": "merged", "pr": number, "head": head,
                "reviewed_base": base, "merge_sha": result["sha"], "live_dev": live,
                "strict_base_protection_verified": True, "reviewed_tree_verified": True,
                "pr_closure_verified": True, "dev_ancestry_verified": True,
                "scope": scope, "role": role, "release_eligible": False,
                **({"merge_actor_verified": True,
                    "merged_by": closed["merged_by"]["login"],
                    "merge_response_reconciled": result.get("response_reconciled",False)} if lane else {})}
    return {"status": "idle"}


def dynamic_safety_findings(number, role, head):
    """Recompute structural Safety facts from the live exact candidate.

    No candidate code is executed. Test success or a restricted AST is not
    a semantic proof that a new API can safely control installation.
    """
    pr = admission.api("GET", f"/pulls/{number}")
    base = admission.api("GET", "/git/ref/heads/dev")["object"]["sha"]
    author = pr.get("user") or {}
    if (pr.get("state") != "open" or pr.get("number") != number
            or not admission.publisher_ok(author)
            or pr["head"]["sha"] != head or pr["base"]["sha"] != base
            or pr["base"]["ref"] != "dev"
            or pr["head"]["repo"]["full_name"] != admission.REPO
            or pr["base"]["repo"]["full_name"] != admission.REPO
            or not admission.valid_sha(base)):
        raise ValueError("Dynamic Safety identity mismatch")
    parent = dynamic_scope(pr, role, head)
    if parent != base:
        raise ValueError("Dynamic Safety stale parent")
    source = factory.TASKS[role][0]
    before, after = admission.source_at(source, base), admission.source_at(source, head)
    prefix = before.rstrip(b"\n") + b"\n\n\n"
    addition = after[len(prefix):].decode("utf-8")
    fn = ast.parse(addition).body[0]
    dynamic.validate_function(fn.name, addition)
    # Report safety-sensitive names as review leads, not evidence of an exploit.
    sensitive = re.compile(r"authoriz|permission|allow|release|install|disk|partition|boot|recover|rollback|write|sign|verify|trust", re.I)
    signals = set()
    for node in ast.walk(fn):
        value = (node.id if isinstance(node, ast.Name) else
                 node.arg if isinstance(node, ast.arg) else
                 node.value if isinstance(node, ast.Constant) and isinstance(node.value, str)
                 else None)
        if value and sensitive.search(value):
            signals.add(str(value)[:80])
    if sensitive.search(fn.name):
        signals.add(fn.name)
    return {"schema": "gaslux-dynamic-safety-v1", "pr": number, "head": head,
            "base": base, "role": role, "symbol": fn.name,
            "candidate_sha256": factory.sha256(after),
            "source_prefix_preserved": True, "restricted_ast_verified": True,
            "safety_sensitive_names": sorted(signals)[:20],
            "semantic_approval": False, "merge_authorized": False,
            "status": "SEMANTIC_AND_VM_REVIEW_REQUIRED"}


def independent_dynamic_assessment(reviewer, owners):
    """Publish a bounded technical finding with the independent Safety actor."""
    for number, (role, scope, head) in sorted(discover().items()):
        if scope not in (DYNAMIC_SCOPE, MULTIFILE_SCOPE):
            continue
        row = inspect(number, role, scope, head, reviewer, owners.get(role), allow_ready=True)
        if (row.get("technical_objection") is not False
                or row.get("safety_review_verified") is True
                or not all(row.get(k) is True for k in (
                    "exact_scope_verified", "current_base_verified",
                    "ci_workflow_provenance_verified", "ci_verified"))):
            continue
        base = row["base"]
        pr = admission.api("GET", f"/pulls/{number}")
        if pr["user"]["id"] == reviewer:
            continue
        marker = f"GASLUX-DYNAMIC-SAFETY-V1 head={head} base={base}"
        reviews = admission.complete_page(admission.api("GET", f"/pulls/{number}/reviews?per_page=100"))
        if any((r.get("user") or {}).get("id") == reviewer and
               (r.get("state") != "COMMENTED" or
                str(r.get("body", "")).splitlines()[:1] == [marker])
               for r in reviews):
            continue
        if scope == MULTIFILE_SCOPE:
            parent = multifile_scope(pr, role, head)
            findings = {"schema": "gaslux-multifile-safety-v1", "pr": number,
                        "head": head, "base": parent, "role": role,
                        "restricted_ast_verified": True, "source_prefix_preserved": True,
                        "semantic_approval": False, "merge_authorized": False,
                        "status": "SEMANTIC_AND_VM_REVIEW_REQUIRED"}
        else:
            findings = dynamic_safety_findings(number, role, head)
        if (findings["base"] != base or
                inspect(number, role, scope, head, reviewer, owners.get(role), allow_ready=True) != row):
            return {"status": "dynamic_assessment_drift", "pr": number}
        # COMMENT is intentionally not APPROVE. A test-demanded helper can
        # affect a safety-sensitive caller even when its AST is side-effect free.
        result = admission.api("POST", f"/pulls/{number}/reviews", {
            "commit_id": head, "event": "COMMENT",
            "body": marker + "\n\n" + json.dumps(findings, sort_keys=True)})
        if (result.get("user", {}).get("id") != reviewer
                or result.get("commit_id") != head or result.get("state") != "COMMENTED"):
            raise RuntimeError("GitHub did not confirm dynamic Safety finding")
        return {"status": "dynamic_assessed", "pr": number, "head": head,
                "base": base, "review_id": result.get("id"), "semantic_approval": False}
    return {"status": "idle"}


def independent_safety_review():
    """Separate credential and exact canonical review; never approve product writers."""
    if (os.getenv("GITHUB_REPOSITORY") != admission.REPO
            or os.getenv("GITHUB_REF") != "refs/heads/main"
            or os.getenv("GITHUB_EVENT_NAME") not in ("schedule", "workflow_dispatch", "push")
            or (os.getenv("GASLUX_AUTONOMY_PAUSED", "").strip().lower() == "true" and not dev_merge_enabled())):
        raise ValueError("Untrusted Safety execution context")
    reviewer, owners = configured_reviewers()
    if reviewer is None or reviewer in admission.BOTS.values() or reviewer in owners.values():
        return {"status": "independent_identity_required"}
    if not os.getenv("GH_TOKEN"):
        return {"status": "independent_credential_required"}
    # The trusted mint step and exact configured independent bot must agree.
    # No PAT, github.token or publisher fallback.
    if review_app_actor("safety") != reviewer:
        raise ValueError("Safety credential identity mismatch")
    if dev_merge_enabled():
        import gaslux_app_status_gate as statuses
        from gaslux_dev_lane import ROLE_APPS
        if configured_status_sources() != ROLE_APPS:
            raise ValueError("Exact dev role App sources required")
        statuses.identities()
    allowed_scopes = ((factory.SUPERVISED_TEST_SCOPE,) if dev_merge_enabled()
                      else factory.SUPERVISED_SCOPES)
    for number, (role, scope, head) in sorted(discover().items()):
        if scope not in allowed_scopes:
            continue
        row = inspect(number, role, scope, head, reviewer, owners.get(role), allow_ready=True)
        if (row.get("next_action") != "INDEPENDENT_SAFETY_REVIEW"
                or row.get("technical_objection") is not False
                or not all(row.get(k) is True for k in (
                    "exact_scope_verified", "current_base_verified",
                    "ci_workflow_provenance_verified", "ci_verified"))):
            continue
        base = row["base"]
        pr = admission.api("GET", f"/pulls/{number}")
        if (pr["user"]["id"] == reviewer or pr["head"]["sha"] != head
                or pr["base"]["sha"] != base or pr.get("state") != "open"):
            raise ValueError("Safety candidate identity drift")
        # Prior stale or adverse reviews are not overwritten by automation.
        reviews = admission.complete_page(admission.api(
            "GET", f"/pulls/{number}/reviews?per_page=100"))
        if any(item.get("user", {}).get("id") == reviewer
               and item.get("state") != "COMMENTED" for item in reviews):
            continue
        if scope == factory.SUPERVISED_MEDIA_SCOPE and (
                not row.get("backend_owner_verified")
                or not vm_acceptance_verified(reviews, role, head, base,
                                              pr["user"]["id"], reviewer, owners.get(role))):
            continue
        if inspect(number, role, scope, head, reviewer, owners.get(role),
                   allow_ready=True) != row:
            return {"status": "review_drift", "pr": number}
        if admission.api("GET", "/git/ref/heads/dev")["object"]["sha"] != base:
            return {"status": "review_drift", "pr": number}
        result = admission.api("POST", f"/pulls/{number}/reviews", {
            "commit_id": head, "event": "APPROVE",
            "body": (f"GASLUX-SAFETY-V1 head={head} base={base}\n"
                     "Automated independent exact-byte canonical scope review: "
                     "scope, current parent, trusted CI provenance and required checks verified. "
                     "No product writer, installation or release authority.")})
        if (result.get("user", {}).get("id") != reviewer
                or result.get("commit_id") != head or result.get("state") != "APPROVED"):
            raise RuntimeError("GitHub did not confirm independent review")
        return {"status": "reviewed", "pr": number, "head": head, "base": base,
                "reviewer": reviewer, "review_id": result.get("id")}
    if dev_merge_enabled():
        return {"status": "idle"}
    return independent_dynamic_assessment(reviewer, owners)


def independent_owner_review():
    """One separately authenticated backend owner; only canonical scopes."""
    if (os.getenv("GITHUB_REPOSITORY") != admission.REPO
            or os.getenv("GITHUB_REF") != "refs/heads/main"
            or os.getenv("GITHUB_EVENT_NAME") not in ("schedule", "workflow_dispatch", "push")
            or (os.getenv("GASLUX_AUTONOMY_PAUSED", "").strip().lower() == "true" and not dev_merge_enabled())):
        raise ValueError("Untrusted backend review context")
    safety, owners = configured_reviewers()
    if safety is None or not os.getenv("GH_TOKEN"):
        return {"status": "owner_identity_or_credential_required"}
    owner = review_app_actor("owner")
    if (type(owner) is not int or owner <= 0 or owner == safety
            or owner in admission.BOTS.values() or owner not in owners.values()):
        raise ValueError("Independent backend owner credential mismatch")
    if dev_merge_enabled():
        import gaslux_app_status_gate as statuses
        from gaslux_dev_lane import ROLE_APPS
        if configured_status_sources() != ROLE_APPS:
            raise ValueError("Exact dev role App sources required")
        statuses.identities()
    allowed_scopes = ((factory.SUPERVISED_TEST_SCOPE,) if dev_merge_enabled()
                      else factory.SUPERVISED_SCOPES)
    for number, (role, scope, head) in sorted(discover().items()):
        if owners.get(role) != owner or scope not in allowed_scopes:
            continue
        row = inspect(number, role, scope, head, safety, owner, allow_ready=True)
        if (row.get("backend_owner_verified") or row.get("technical_objection") is not False
                or not all(row.get(k) is True for k in (
                    "exact_scope_verified", "current_base_verified",
                    "ci_workflow_provenance_verified", "ci_verified"))):
            continue
        base = row["base"]
        pr = admission.api("GET", f"/pulls/{number}")
        author = pr["user"]["id"]
        if (author == owner or author == safety or pr["head"]["sha"] != head
                or pr["base"]["sha"] != base or pr.get("state") != "open"):
            raise ValueError("Backend candidate drift")
        reviews = admission.complete_page(admission.api(
            "GET", f"/pulls/{number}/reviews?per_page=100"))
        if any(item.get("user", {}).get("id") == owner
               and item.get("state") != "COMMENTED" for item in reviews):
            continue
        if scope == factory.SUPERVISED_MEDIA_SCOPE and not vm_acceptance_verified(
                reviews, role, head, base, author, safety, owner):
            continue
        if inspect(number, role, scope, head, safety, owner, allow_ready=True) != row:
            return {"status": "owner_review_drift", "pr": number}
        if admission.api("GET", "/git/ref/heads/dev")["object"]["sha"] != base:
            return {"status": "owner_review_drift", "pr": number}
        receipt = admission.api("POST", f"/pulls/{number}/reviews", {
            "commit_id": head, "event": "APPROVE",
            "body": (f"GASLUX-BACKEND-OWNER-V1 role={role} head={head} base={base}\n"
                     "Automated canonical backend scope and independent required CI review. "
                     "No installation or release authority.")})
        if (receipt.get("user", {}).get("id") != owner
                or receipt.get("commit_id") != head or receipt.get("state") != "APPROVED"):
            raise RuntimeError("GitHub did not confirm backend review")
        return {"status": "owner_reviewed", "pr": number, "role": role, "head": head,
                "base": base, "owner": owner, "review_id": receipt.get("id")}
    return {"status": "idle"}


def audit_completed_integrations():
    """Read-only reconstruction of actual merged candidate receipts.

    A green fixture, draft, missing approval, or successful workflow alone
    cannot be reported as a completed engineering integration.
    """
    live = admission.api("GET", "/git/ref/heads/dev")["object"]["sha"]
    if not admission.valid_sha(live):
        raise ValueError("Invalid audit dev ref")
    reviewer, owners = configured_reviewers()
    prs = admission.api("GET", "/pulls?state=closed&base=dev&sort=updated&direction=desc&per_page=50")
    if not isinstance(prs, list) or len(prs) > 50:
        raise ValueError("Invalid closed PR audit page")
    findings = []
    for summary in prs:
        ref = summary.get("head", {}).get("ref", "")
        match = BRANCH.fullmatch(ref) if isinstance(ref, str) else None
        dm = DYNAMIC_BRANCH.fullmatch(ref) if isinstance(ref, str) else None
        mm = MULTIFILE_BRANCH.fullmatch(ref) if isinstance(ref, str) else None
        if not (match or dm or mm) or not admission.publisher_ok(summary.get("user") or {}):
            continue
        n = summary["number"]
        if type(n) is not int or not 1 <= n <= 1000000:
            raise ValueError("Invalid closed PR number")
        if mm:
            role, scope = mm.group(1), MULTIFILE_SCOPE
        elif dm:
            role, scope = dm.group(1), DYNAMIC_SCOPE
        else:
            kind, role = match.groups()
            scope = factory.SUPERVISED_TEST_SCOPE if kind == "test" else factory.SUPERVISED_MEDIA_SCOPE
        pr = admission.api("GET", f"/pulls/{n}")
        head, merged = pr["head"]["sha"], pr.get("merge_commit_sha")
        row = {"pr": n, "role": role, "scope": scope, "head": head,
               "status": "CLOSED_WITHOUT_VERIFIED_MERGE", "integration_verified": False,
               "release_eligible": False}
        findings.append(row)
        if (pr.get("merged") is not True or pr.get("state") != "closed"
                or pr.get("number") != n or pr["base"]["ref"] != "dev"
                or pr["head"]["repo"]["full_name"] != admission.REPO
                or pr["base"]["repo"]["full_name"] != admission.REPO
                or not admission.publisher_ok(pr.get("user") or {})
                or not all(admission.valid_sha(x) for x in (head, merged))):
            continue
        try:
            base = canonical_scope(pr, role, scope, head)
            if admission.single_parent(merged) != base:
                raise ValueError("Wrong integrated parent")
            a = admission.api("GET", f"/git/commits/{head}")["tree"]["sha"]
            b = admission.api("GET", f"/git/commits/{merged}")["tree"]["sha"]
            if not admission.valid_sha(a) or a != b:
                raise ValueError("Wrong integrated tree")
            if live != merged:
                relation = admission.api("GET", f"/compare/{merged}...{live}")
                if (relation.get("status") != "ahead" or relation.get("behind_by") != 0
                        or relation.get("merge_base_commit", {}).get("sha") != merged):
                    raise ValueError("Integrated commit not in live dev")
            reviews = admission.complete_page(admission.api("GET", f"/pulls/{n}/reviews?per_page=100"))
            author = pr["user"]["id"]
            owner = owners.get(role)
            if not (admission.review_ok(reviews, reviewer, author, head, base)
                    and admission.owner_review_ok(reviews, owner, reviewer, author, None,
                                                  role, head, base, supervised=True)
                    and admission.ci_workflow_provenance(head, role, supervised=True)
                    and admission.checks_ok(admission.api("GET", f"/commits/{head}/check-runs?per_page=100"),
                                             head, role)):
                raise ValueError("Exact review or CI no longer verifiable")
            if scope in PRODUCT_SCOPES and not vm_acceptance_verified(
                    reviews, role, head, base, author, reviewer, owner):
                raise ValueError("Independent VM evidence not verified")
            comments = admission.complete_page(admission.api("GET", f"/issues/{n}/comments?per_page=100"))
            if any(marker in str(c.get("body", "")).upper() for c in comments for marker in
                   ("SAFETY_DENIED", "BLOCKED_SAFETY", "DO_NOT_MERGE", "SAFETY HOLD", "SECURITY HOLD")):
                raise ValueError("Unresolved technical objection")
            row.update(status="EXACT_INTEGRATION_VERIFIED", integration_verified=True,
                       reviewed_base=base, merge_sha=merged, tree_sha=a,
                       independent_reviews_verified=True, exact_ci_verified=True,
                       vm_acceptance_verified=scope in PRODUCT_SCOPES)
        except (OSError, RuntimeError, ValueError, TypeError, KeyError, AttributeError, SyntaxError):
            row["status"] = "MERGED_BUT_EVIDENCE_INCOMPLETE"
    if admission.api("GET", "/git/ref/heads/dev")["object"]["sha"] != live:
        raise ValueError("Audit base changed; retry")
    return {"schema": "gaslux-operational-integration-audit-v1", "read_only": True,
            "live_dev": live, "bounded_recent_closed_prs": len(prs),
            "findings": findings,
            "verified_integrations": sum(r["integration_verified"] for r in findings),
            "verified_product_integrations": sum(r["integration_verified"] and
                                                r["scope"] in PRODUCT_SCOPES for r in findings),
            "release_eligible": False}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--integrate-test", action="store_true")
    modes.add_argument("--integrate-product", action="store_true")
    modes.add_argument("--independent-safety", action="store_true")
    modes.add_argument("--independent-owner", action="store_true")
    modes.add_argument("--audit-completed-integrations", action="store_true")
    modes.add_argument("--probe-credential", choices=("safety", "owner"))
    args = parser.parse_args()
    result = (credential_probe(args.probe_credential) if args.probe_credential else
              audit_completed_integrations() if args.audit_completed_integrations else
              independent_owner_review() if args.independent_owner else
              independent_safety_review() if args.independent_safety else
              integrate_one(product=True) if args.integrate_product else
              integrate_one() if args.integrate_test else inventory())
    print(json.dumps(result, indent=2, sort_keys=True))
    if args.probe_credential and not result.get("credential_verified"):
        sys.exit(1)
