#!/usr/bin/env python3
"""Replay, conflict-resolve, CI-repair, and import reviewed changes into dev."""

import argparse
import base64
import json
import os
from pathlib import Path
import sys
from urllib.parse import urlencode

sys.path.insert(0, str(Path(__file__).resolve().parent))
from gaslux_agent_integrate import REPO, SHA, api  # noqa: E402
from gaslux_agent_history import ROLES, task_context  # noqa: E402
import gaslux_ci_repair as ci_repair  # noqa: E402
import gaslux_conflict_resolver as resolver  # noqa: E402
from gaslux_history_ast import blob_bytes  # noqa: E402
from gaslux_dev_reuse_queue import CAPABILITY_TESTS, OWNER_ID, discover  # noqa: E402
from gaslux_public_reuse_sources import configured_sources, safe_scan  # noqa: E402
import gaslux_upstream_importer as upstream_importer  # noqa: E402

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


def remaining_changes(changes, original, live):
    pending = {path: blob for path, blob in changes.items() if live.get(path) != blob}
    if not pending:
        return "present", pending
    if all(live.get(path) == original.get(path) for path in pending):
        return "ready", pending
    return "diverged", {}


def _is_blob_ref(entry):
    return (
        isinstance(entry, tuple)
        and len(entry) == 3
        and entry[1] == "blob"
        and isinstance(entry[2], str)
        and bool(SHA.fullmatch(entry[2]))
    )


def _fetch_blob_map(entries, api_fn=api):
    out = {}
    for path, entry in entries.items():
        if entry is None:
            out[path] = None
        elif _is_blob_ref(entry):
            sha = entry[2]
            out[path] = blob_bytes(sha, api_fn("GET", f"/git/blobs/{sha}"))
        else:
            raise ValueError(f"Unsupported tree entry for {path}")
    return out


def resolve_changes(changes, original, live, *, api_fn=api):
    """Attempt deterministic conflict resolution when remaining_changes diverges."""
    status, pending = remaining_changes(changes, original, live)
    if status in ("present", "ready"):
        return status, pending, {}
    paths = sorted(changes.keys())
    try:
        base_map = _fetch_blob_map({p: original.get(p) for p in paths}, api_fn=api_fn)
        live_map = _fetch_blob_map({p: live.get(p) for p in paths}, api_fn=api_fn)
        src_map = _fetch_blob_map({p: changes.get(p) for p in paths}, api_fn=api_fn)
    except (ValueError, KeyError, OSError):
        return "diverged", {}, {}
    res_status, updates, strategies = resolver.resolve_patch_set(
        paths, base_bytes=base_map, live_bytes=live_map, source_bytes=src_map
    )
    if res_status == "present":
        return "present", {}, strategies
    if res_status == "ready":
        return "resolved", updates, strategies
    return "diverged", {}, strategies


def candidate_branch(task, base, *, prefix=PREFIX):
    return f"{prefix}{task[0]}-{base}"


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


def publish_updates(task_id, source_sha, base, updates_bytes, *, prefix, commit_msg, title, body):
    """Materialize resolved/repaired/imported byte updates and open a dev PR."""
    branch = f"{prefix}{task_id}-{base}"
    scope = f"refs/heads/{prefix}{task_id}-"
    refs = api("GET", "/git/matching-refs/" + scope.removeprefix("refs/"))
    attempts = {
        row["ref"]: row["object"]["sha"]
        for row in refs
        if row["ref"].startswith(scope) and SHA.fullmatch(row["ref"].removeprefix(scope))
    }
    if f"refs/heads/{branch}" not in attempts and len(attempts) >= MAX_REPLAY_BASES:
        report(status="replay_limit_reached", source=source_sha, bases=len(attempts), prefix=prefix)
        return False

    tree_entries = []
    for path, content in sorted(updates_bytes.items()):
        if content is None:
            tree_entries.append({"path": path, "mode": "100644", "type": "blob", "sha": None})
            continue
        blob_res = api(
            "POST",
            "/git/blobs",
            {"content": base64.b64encode(content).decode("ascii"), "encoding": "base64"},
        )
        mode = "100755" if path.endswith(".sh") else "100644"
        tree_entries.append({"path": path, "mode": mode, "type": "blob", "sha": blob_res["sha"]})

    changes = {
        row["path"]: (row["mode"], row["type"], row["sha"])
        for row in tree_entries
        if row["sha"] is not None
    }
    head = attempts.get(f"refs/heads/{branch}")
    if head is not None:
        if not exact_candidate(head, base, changes):
            raise RuntimeError("Existing ref does not match resolved updates")
    else:
        candidate_tree = api(
            "POST",
            "/git/trees",
            {"base_tree": api("GET", f"/git/commits/{base}")["tree"]["sha"], "tree": tree_entries},
        )["sha"]
        head = api(
            "POST",
            "/git/commits",
            {"message": commit_msg, "tree": candidate_tree, "parents": [base]},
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
        "head": branch,
        "base": "dev",
        "draft": False,
        "title": title,
        "body": body,
    })
    report(status="published", pr=pr["number"], head=head, base=base, source=source_sha, prefix=prefix)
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


def _bot_repair_candidates(prs, base, live):
    """Inspect open bot PRs for deterministic repair opportunities."""
    for pr in prs:
        branch = pr["head"]["ref"]
        if not (branch.startswith(PREFIX) or branch.startswith(upstream_importer.IMPORT_PREFIX)):
            continue
        state = pr.get("mergeable_state")
        verdict = ci_state(pr)
        if verdict != "failed" and state not in ("behind", "dirty"):
            continue
        pr_base = pr["base"]["sha"]
        head = pr["head"]["sha"]
        if not SHA.fullmatch(pr_base) or not SHA.fullmatch(head):
            continue
        files = api("GET", f"/pulls/{pr['number']}/files?per_page=20")
        paths = [row["filename"] for row in files if row.get("filename")]
        if not paths:
            continue
        try:
            base_tree = tree(pr_base)
            head_tree = tree(head)
            base_map = _fetch_blob_map({p: base_tree.get(p) for p in paths})
            pr_map = _fetch_blob_map({p: head_tree.get(p) for p in paths})
            live_paths = set(paths) | ({DEV_CI} if DEV_CI in live else set())
            live_map = _fetch_blob_map({p: live.get(p) for p in live_paths})
        except (ValueError, KeyError, OSError):
            continue
        plan = ci_repair.repair_candidate(
            pr_files=pr_map,
            base_files=base_map,
            live_files=live_map,
            mergeable_state=state,
            failed_jobs=["ci_failed"] if verdict == "failed" else [],
            log_text="",
        )
        if plan.get("repairable"):
            yield pr, plan


def tick(role):
    base = current_base()
    live = tree(base)
    if role != "lifecycle" and not policy_ready():
        raise RuntimeError("dev does not have the authorized technical-check-only ruleset")
    prs = [pr for pr in pull_requests("dev") if same_repo(pr)]
    tasks = discover(base, live, prs, api, tree)
    if role == "lifecycle":
        for task, preimages, changes in tasks:
            status, pending, _ = resolve_changes(changes, preimages, live)
            report(task=task[0], base=base, source=task[2],
                   state=status, remaining_paths=len(pending))
        for distro in ROLES:
            leads = task_context(distro)
            inventory = leads["reuse_inventory"]
            report(status="reuse_leads", distro=distro, inventory_base=inventory["snapshot_dev"],
                   backend_source=inventory["backend_source"], external_sources=inventory["external_sources"],
                   historical_prs=leads["role_pr_leads"],
                   dependency_leads=leads["historical_comparisons"])
        for item in upstream_importer.discover_imports(set(live.keys()), scan_deltas=False):
            report(status="upstream_import_ready", id=item["id"], repository=item["repository"],
                   roles=item["roles"], files=sorted(item["updates"].keys()))
        run = os.getenv("GITHUB_RUN_NUMBER", "")
        if os.getenv("GITHUB_EVENT_NAME") == "schedule" and run.isdecimal():
            sources = configured_sources()
            if sources:
                report(status="public_reuse_delta", source=safe_scan(sources[int(run) % len(sources)]))
        return

    if role == "integrator":
        for pr in prs:
            branch = pr["head"]["ref"]
            if branch.startswith((ci_repair.REPAIR_PREFIX, upstream_importer.IMPORT_PREFIX)):
                if integrate(pr, base):
                    return

    for task, preimages, changes in tasks:
        status, pending, strategies = resolve_changes(changes, preimages, live)
        if status == "diverged":
            report(task=task[0], status=status, base=base, source=task[2])
            continue
        if status == "present":
            if role == "integrator":
                close_superseded(prs, task, changes, preimages)
                close_dynamic_source(task, changes)
            report(task=task[0], status=status, base=base, source=task[2])
            continue
        if not discovery_test_covered(live):
            report(task=task[0], status="required_fixture_missing", base=base, source=task[2])
            continue
        branch = candidate_branch(task, base)
        current = next((pr for pr in prs if pr["head"]["ref"] == branch), None)
        if current:
            if role == "integrator" and (
                status == "resolved" or exact_candidate(current["head"]["sha"], base, pending)
            ):
                if integrate(current, base):
                    return
            continue
        if role == "factory":
            if status == "ready" and publish(task, base, pending):
                return
            if status == "resolved" and publish_updates(
                task[0],
                task[2],
                base,
                pending,
                prefix=PREFIX,
                commit_msg=f"Resolve and reuse Gaslux change from #{task[1]}",
                title=f"dev: resolve & reuse {task[0]} from #{task[1]}",
                body=(
                    f"Deterministic conflict-resolved replay of #{task[1]} at `{task[2]}` onto "
                    f"`dev@{base}` ({json.dumps(strategies, sort_keys=True)}). "
                    "Experimental offline validation only."
                ),
            ):
                return

    if role == "factory":
        for failed_pr, plan in _bot_repair_candidates(prs, base, live):
            repair_id = f"pr-{failed_pr['number']}-{failed_pr['head']['sha'][:12]}"
            repair_branch = f"{ci_repair.REPAIR_PREFIX}{repair_id}-{base}"
            if any(p["head"]["ref"] == repair_branch for p in prs):
                continue
            if publish_updates(
                repair_id,
                failed_pr["head"]["sha"],
                base,
                plan["updates"],
                prefix=ci_repair.REPAIR_PREFIX,
                commit_msg=f"Repair dev candidate #{failed_pr['number']}",
                title=f"dev: repair CI/base for #{failed_pr['number']}",
                body=(
                    f"Deterministic repair of #{failed_pr['number']} onto `dev@{base}` "
                    f"(applied: {', '.join(plan['applied'])}). "
                    "Experimental offline validation only."
                ),
            ):
                return

        def _fetch_live_bytes(path):
            entry = live.get(path)
            if not _is_blob_ref(entry):
                return None
            return blob_bytes(entry[2], api("GET", f"/git/blobs/{entry[2]}"))

        for item in upstream_importer.discover_imports(
            set(live.keys()),
            fetch_live_bytes=_fetch_live_bytes,
            scan_deltas=(os.getenv("GITHUB_EVENT_NAME") == "schedule"),
        ):
            import_branch = f"{upstream_importer.IMPORT_PREFIX}{item['id']}-{base}"
            if any(p["head"]["ref"] == import_branch for p in prs):
                continue
            if publish_updates(
                item["id"],
                item["commit"],
                base,
                item["updates"],
                prefix=upstream_importer.IMPORT_PREFIX,
                commit_msg=f"Import verified upstream reuse from {item['repository']}@{item['commit'][:12]}",
                title=f"dev: import {item['source_id']} from {item['repository']}",
                body=(
                    f"Verified upstream import from `{item['repository']}@{item['commit']}` "
                    f"(license: `{item['license']['spdx']}` at `{item['license']['path']}`; "
                    f"roles: {', '.join(item['roles'])}). Experimental non-writer offline validation only."
                ),
            ):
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
