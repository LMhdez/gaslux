#!/usr/bin/env python3
"""Replay reviewed historical non-writer changes and integrate into dev after CI."""

import argparse
import json
import os
import sys
from pathlib import Path
from urllib.parse import urlencode

sys.path.insert(0, str(Path(__file__).resolve().parent))
from gaslux_agent_integrate import REPO, SHA, api  # noqa: E402
from gaslux_agent_history import ROLES, task_context  # noqa: E402
from gaslux_history_ast import blob_bytes  # noqa: E402
from gaslux_dev_reuse_queue import CAPABILITY_TESTS, OWNER_ID, discover  # noqa: E402

HISTORICAL_BASE = "d89f1547c50787e4640164e34bfd1863134e2908"
TASKS = (
    ("q4os-rootfs", 444, "5a182fe8c34abd139847ba36b4f357db1b7cb2de"),
    ("cachyos-preflight", 440, "938189d09db5ffd6443f1e6d90e6e1fc75f74b5a"),
)
WORKFLOWS = {
    "windows-guest-recovery-evidence.yml": {"evidence-python", "evidence-powershell"},
    "cachyos-windows-recovery-evidence.yml": {
        "Windows recovery evidence rules (fixtures only)",
    },
    "gaslux-dev-autonomy-ci.yml": {"gaslux-dev-offline"},
    "core-source-provenance-offline.yml": {"windows-wpf-build"},
}
CHECKS = set.union(*WORKFLOWS.values())
PREFIX = "bot/gaslux-reuse-"
DEV_CI = ".github/workflows/gaslux-dev-autonomy-ci.yml"
MAX_REPLAY_BASES = 3


def tree(commit):
    if not SHA.fullmatch(commit):
        raise ValueError("Invalid tree ref")
    result = api("GET", f"/git/trees/{commit}?recursive=1")
    if result["truncated"]:
        raise RuntimeError("Incomplete tree")
    return {
        item["path"]: (item["mode"], item["type"], item["sha"])
        for item in result["tree"]
        if item["type"] != "tree"
    }


def delta(before, after):
    return {
        path: after.get(path)
        for path in before.keys() | after.keys()
        if before.get(path) != after.get(path)
    }


def recipe(task, original):
    changes = delta(original, tree(task[2]))
    if not changes or any(
        item is None
        or item[:2] != ("100644", "blob")
        or not path.startswith(("assets/live/", "auto_tests/tests/"))
        for path, item in changes.items()
    ):
        raise RuntimeError(f"Unexpected historical scope for #{task[1]}")
    return changes


def remaining_changes(changes, original, live):
    pending = {path: blob for path, blob in changes.items() if live.get(path) != blob}
    if not pending:
        return "present", pending
    if all(live.get(path) == original.get(path) for path in pending):
        return "ready", pending
    return "diverged", {}


def candidate_branch(task, base):
    return f"{PREFIX}{task[0]}-{base}"


def pull_requests(base=None):
    query = "/pulls?state=open&per_page=100"
    if base:
        query += f"&base={base}"
    for page in range(1, 21):
        rows = api("GET", f"{query}&page={page}")
        yield from rows
        if len(rows) < 100:
            return
    raise RuntimeError("Cannot establish complete PR inventory")


def same_repo(pr):
    return (pr["head"].get("repo") or {}).get("full_name") == REPO


def policy_ready():
    rules = api("GET", "/rules/branches/dev")
    review = [r["parameters"] for r in rules if r["type"] == "pull_request"]
    checks = [r["parameters"] for r in rules if r["type"] == "required_status_checks"]
    if len(review) != 1 or len(checks) != 1:
        return False
    review, checks = review[0], checks[0]
    return (
        {"deletion", "non_fast_forward"} <= {r["type"] for r in rules}
        and review["required_approving_review_count"] == 0
        and not review["require_last_push_approval"]
        and not review["require_code_owner_review"]
        and not review["required_reviewers"]
        and "merge" in review["allowed_merge_methods"]
        and checks["strict_required_status_checks_policy"]
        and not checks["do_not_enforce_on_create"]
        and {(row["context"], row["integration_id"]) for row in checks["required_status_checks"]}
        == {(name, 15368) for name in CHECKS}
    )


def current_base():
    return api("GET", "/git/ref/heads/dev")["object"]["sha"]


def report(**info):
    print(json.dumps(info, sort_keys=True))


def publish(task, base, changes):
    branch = candidate_branch(task, base)
    # Reuse an orphan ref if publishing the PR previously failed after creating it.
    scope = f"refs/heads/{PREFIX}{task[0]}-"
    refs = api("GET", "/git/matching-refs/" + scope.removeprefix("refs/"))
    attempts = {row["ref"]: row["object"]["sha"] for row in refs
                if row["ref"].startswith(scope) and SHA.fullmatch(row["ref"].removeprefix(scope))}
    head = attempts.get(f"refs/heads/{branch}")
    if head is not None:
        if not exact_candidate(head, base, changes):
            raise RuntimeError("Existing ref does not contain the exact reviewed recipe")
    else:
        if len(attempts) >= MAX_REPLAY_BASES:
            report(status="replay_limit_reached", source=task[2], bases=len(attempts))
            return False
        candidate_tree = api(
            "POST",
            "/git/trees",
            {
                "base_tree": api("GET", f"/git/commits/{base}")["tree"]["sha"],
                "tree": [
                    {"path": path, "mode": blob[0], "type": blob[1], "sha": blob[2]}
                    for path, blob in sorted(changes.items())
                ],
            },
        )["sha"]
        head = api(
            "POST", "/git/commits",
            {"message": f"Reuse Gaslux change from #{task[1]}", "tree": candidate_tree,
             "parents": [base]},
        )["sha"]
        if current_base() != base:
            return False
        api("POST", "/git/refs", {"ref": f"refs/heads/{branch}", "sha": head})

    if current_base() != base:
        return False
    previous = api("GET", f"/pulls?state=all&head=LMhdez:{branch}&base=dev&per_page=1")
    if previous:
        report(status="existing_pr", pr=previous[0]["number"], head=head)
        return previous[0]["state"] == "open"
    pr = api("POST", "/pulls", {
        "head": branch, "base": "dev", "draft": False,
        "title": f"dev: reuse {task[0]} from #{task[1]}",
        "body": (
            f"Factory replay of the remaining changes in #{task[1]} at `{task[2]}` "
            f"onto `dev@{base}`. Each changed path still matches its historical preimage. "
            "Experimental offline validation only. The existing stable catalog and installer "
            "authorization are outside the scope of this PR."
        ),
    })
    report(status="published", pr=pr["number"], head=head, base=base, source=task[2])
    return True


def exact_candidate(head, base, changes):
    if not SHA.fullmatch(head) or not SHA.fullmatch(base):
        return False
    commit = api("GET", f"/git/commits/{head}")
    return (
        [p["sha"] for p in commit["parents"]] == [base]
        and delta(tree(base), tree(head)) == changes
    )


def ci_state(pr):
    head = pr["head"]["sha"]
    branch = pr["head"]["ref"]
    query = urlencode({"head_sha": head, "branch": branch, "event": "pull_request", "per_page": 30})
    for workflow, required in WORKFLOWS.items():
        runs = api("GET", f"/actions/workflows/{workflow}/runs?{query}")
        # GitHub's pull_requests field lists currently associated open PRs, not
        # the trigger. These workflows run on PRs to dev, and only the exact
        # replay on the current dev parent can reach the protected merge call.
        exact = [
            run for run in runs["workflow_runs"]
            if run["event"] == "pull_request"
            and run["path"] == f".github/workflows/{workflow}"
            and run["head_sha"] == head and run["head_branch"] == branch
            and (run["repository"] or {}).get("full_name") == REPO
            and (run["head_repository"] or {}).get("full_name") == REPO
            and run["created_at"] >= pr["created_at"]
        ]
        if not exact:
            return "waiting"
        run = max(exact, key=lambda row: row["id"])
        if run["status"] != "completed":
            return "waiting"
        if run["conclusion"] != "success":
            report(status="ci_unsuccessful", pr=pr["number"], head=head, workflow=workflow,
                   run=run["id"], attempt=run["run_attempt"], conclusion=run["conclusion"])
            return "failed"
        jobs = api("GET", f"/actions/runs/{run['id']}/attempts/{run['run_attempt']}/jobs?per_page=100")
        if jobs["total_count"] > len(jobs["jobs"]):
            raise RuntimeError("Incomplete CI jobs")
        for name in sorted(required):
            verdicts = [job["conclusion"] for job in jobs["jobs"] if job["name"] == name]
            if verdicts != ["success"]:
                report(status="ci_required_job_unsuccessful", pr=pr["number"], head=head,
                       workflow=workflow, run=run["id"], attempt=run["run_attempt"], job=name, conclusions=verdicts)
                return "failed"
    return "passed"


def integrate(pr, base):
    verdict = ci_state(pr)
    if verdict != "passed":
        report(status=verdict, pr=pr["number"], head=pr["head"]["sha"])
        return False

    head = pr["head"]["sha"]
    pr = api("GET", f"/pulls/{pr['number']}")
    if pr["head"]["sha"] != head:
        return False
    if not same_repo(pr) or pr["state"] != "open" or pr["draft"] or pr["base"]["ref"] != "dev":
        return False
    if pr["base"]["sha"] != base or current_base() != base:
        return False
    if pr["mergeable_state"] != "clean" or ci_state(pr) != "passed":
        return False
    if not policy_ready():
        return False
    result = api("PUT", f"/pulls/{pr['number']}/merge", {"sha": head, "merge_method": "merge"})
    if not result["merged"]:
        raise RuntimeError(f"GitHub rejected merge of #{pr['number']}")
    report(status="merged", pr=pr["number"], head=head, base=base, merge=result["sha"])
    return True


def close_superseded(prs, task, changes, original):
    """Only close exact replays whose entire diff is already in dev."""
    prefix = f"{PREFIX}{task[0]}-"
    for pr in prs:
        branch = pr["head"]["ref"]
        if not branch.startswith(prefix):
            continue
        base = branch.removeprefix(prefix)
        head = pr["head"]["sha"]
        if not SHA.fullmatch(base) or not SHA.fullmatch(head):
            continue
        status, pending = remaining_changes(changes, original, tree(base))
        if status != "ready" or not exact_candidate(head, base, pending):
            continue
        current = api("GET", f"/pulls/{pr['number']}")
        live = tree(current_base())
        if (
            current["state"] == "open" and same_repo(current)
            and current["base"]["ref"] == "dev"
            and current["head"]["sha"] == head
            and not current["review_comments"]
            and not current["comments"]
            and not api("GET", f"/pulls/{pr['number']}/reviews?per_page=1")
            and all(live.get(path) == blob for path, blob in changes.items())
        ):
            api("PATCH", f"/pulls/{pr['number']}", {"state": "closed"})
            report(status="redundant_replay_closed", pr=pr["number"], head=head)


def discovery_test_covered(live):
    fixture = live.get(DEV_CI)
    if not fixture or fixture[:2] != ("100644", "blob") or not SHA.fullmatch(fixture[2]):
        return False
    sha = fixture[2]
    contents = blob_bytes(sha, api("GET", f"/git/blobs/{sha}"))
    _, found, tail = contents.partition(b"tests=(\n")
    fixtures, closed, runner = tail.partition(b"\n          )")
    return bool(found and closed
                and CAPABILITY_TESTS.encode() in {line.strip() for line in fixtures.splitlines()}
                and b' -m pytest ' in runner and b'"${tests[@]}"' in runner)


def close_dynamic_source(task, changes):
    """Close an exact, undiscussed historic source only after its full delta lands."""
    _, number, head = task
    pr = api("GET", f"/pulls/{number}")
    if (pr["state"] != "open" or pr["head"]["sha"] != head or not same_repo(pr)
            or pr["base"]["ref"] != "dev" or pr["user"]["id"] != OWNER_ID
            or pr["comments"] or pr["review_comments"]
            or api("GET", f"/pulls/{number}/reviews?per_page=1")):
        return
    live = tree(current_base())
    if all(live.get(path) == blob for path, blob in changes.items()):
        api("PATCH", f"/pulls/{number}", {"state": "closed"})
        report(status="historical_source_reconciled", pr=number, head=head)


def available_tasks(base, original, live, prs):
    for task in TASKS:
        yield task, original, recipe(task, original)
    yield from discover(base, live, prs, api, tree)


def tick(role):
    base = current_base()
    original, live = tree(HISTORICAL_BASE), tree(base)
    if role != "lifecycle" and not policy_ready():
        raise RuntimeError("dev does not have the authorized technical-check-only ruleset")
    prs = [pr for pr in pull_requests("dev") if same_repo(pr)]
    tasks = available_tasks(base, original, live, prs)
    if role == "lifecycle":
        for task, preimages, changes in tasks:
            status, pending = remaining_changes(changes, preimages, live)
            report(task=task[0], base=base, source=task[2],
                   state=status, remaining_paths=len(pending))
        for distro in ROLES:
            leads = task_context(distro)
            inventory = leads["reuse_inventory"]
            report(status="reuse_leads", distro=distro, inventory_base=inventory["snapshot_dev"],
                   backend_source=inventory["backend_source"], external_sources=inventory["external_sources"],
                   historical_prs=leads["role_pr_leads"],
                   dependency_leads=leads["historical_comparisons"])
        return
    for task, preimages, changes in tasks:
        status, pending = remaining_changes(changes, preimages, live)
        if status != "ready":
            if status == "present" and role == "integrator":
                close_superseded(prs, task, changes, preimages)
                if task not in TASKS:
                    close_dynamic_source(task, changes)
            report(task=task[0], status=status, base=base, source=task[2])
            continue
        if task not in TASKS and not discovery_test_covered(live):
            report(task=task[0], status="required_fixture_missing", base=base, source=task[2])
            continue
        branch = candidate_branch(task, base)
        current = next((pr for pr in prs if pr["head"]["ref"] == branch), None)
        if current:
            if role == "integrator" and exact_candidate(current["head"]["sha"], base, pending):
                if integrate(current, base):
                    return
            continue
        if role == "factory" and publish(task, base, pending):
            return


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("role", choices=("lifecycle", "factory", "integrator"))
    role = parser.parse_args().role
    if (
        os.environ.get("GITHUB_REPOSITORY") != REPO
        or os.environ.get("GITHUB_REF") != "refs/heads/main"
        or os.environ.get("GASLUX_DEV_AUTONOMY_ENABLED") != "true"
        or os.environ.get("GASLUX_PRODUCTION_MERGE_ENABLED") != "false"
    ):
        parser.error("Experimental autonomy requires trusted main and a disabled production merge flag")
    tick(role)


if __name__ == "__main__":
    main()
