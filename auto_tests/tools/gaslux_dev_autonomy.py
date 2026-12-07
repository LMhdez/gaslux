#!/usr/bin/env python3
"""Replay, conflict-resolve, CI-repair, and import reviewed changes into dev."""

import argparse
import base64
import json
import os
from pathlib import Path
import re
import sys
from urllib.error import HTTPError
from urllib.parse import urlencode, urlparse
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

sys.path.insert(0, str(Path(__file__).resolve().parent))
from gaslux_agent_integrate import REPO, SHA, api as github_api  # noqa: E402
from gaslux_agent_history import ROLES, task_context  # noqa: E402
import gaslux_ci_repair as ci_repair  # noqa: E402
import gaslux_conflict_resolver as resolver  # noqa: E402
from gaslux_history_ast import blob_bytes  # noqa: E402
from gaslux_dev_reuse_queue import (  # noqa: E402
    CAPABILITIES, CAPABILITY_SCOPE, CAPABILITY_TESTS, OWNER_ID, _has_blocking_marker,
    diagnostics_only, discover, offline_fixture, offline_python,
)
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
PUBLISHER_ID = 360620437
PUBLISHER_LOGIN = "gaslux-autonomous-publisher[bot]"


def api(method, route, body=None, *, cache=True):
    read_token = os.getenv("GASLUX_DEV_READ_TOKEN") if method == "GET" else None
    return github_api(method, route, body, access_token=read_token, cache=cache)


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


def _fetch_blob_map(entries, api_fn=None):
    if api_fn is None:
        api_fn = api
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


def publisher_created(pr):
    user = pr.get("user") or {}
    return (user.get("id"), user.get("login"), user.get("type")) == (PUBLISHER_ID, PUBLISHER_LOGIN, "Bot")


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
    return api("GET", "/git/ref/heads/dev", cache=False)["object"]["sha"]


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


def byte_updates(updates_bytes, live):
    """Convert a byte plan into its full expected Git delta, including deletions."""
    changes = {}
    for path, content in sorted(updates_bytes.items()):
        existing = live.get(path)
        if existing and (not _is_blob_ref(existing) or existing[0] not in {"100644", "100755"}):
            raise ValueError(f"Unsupported preimage mode for {path}")
        entry = None if content is None else (
            existing[0] if existing else "100644", "blob", upstream_importer.git_blob_sha(content),
        )
        if entry != existing:
            changes[path] = entry
    return changes


def publish_updates(task_id, source_sha, base, updates_bytes, *, live, prefix, commit_msg, title, body):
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

    changes = byte_updates(updates_bytes, live)
    if not changes:
        return False
    head = attempts.get(f"refs/heads/{branch}")
    if head is not None:
        if not exact_candidate(head, base, changes):
            raise RuntimeError("Existing ref does not match resolved updates")
    else:
        tree_entries = []
        for path, entry in changes.items():
            if entry is None:
                tree_entries.append({"path": path, "mode": live[path][0], "type": "blob", "sha": None})
                continue
            mode, kind, expected_sha = entry
            content = base64.b64encode(updates_bytes[path]).decode("ascii")
            if api("POST", "/git/blobs", {"content": content, "encoding": "base64"})["sha"] != expected_sha:
                raise RuntimeError(f"Uploaded blob identity changed for {path}")
            tree_entries.append({"path": path, "mode": mode, "type": kind, "sha": expected_sha})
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


MAX_JOB_LOG_BYTES = 2_000_000
ALLOWED_LOG_HOSTS = (".actions.githubusercontent.com", ".blob.core.windows.net", "github.com")
TEST_DELTA_RE = re.compile(r"auto_tests/(?:tests/)?test_[a-z0-9_]+\.py\Z")
SHELL_DELTA_RE = re.compile(r"assets/live/[A-Za-z0-9_.-]+\.sh\Z")


class _CaptureRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def fetch_job_log(job_id):
    if type(job_id) is not int or job_id <= 0:
        raise ValueError("Invalid job ID")
    token = os.getenv("GASLUX_DEV_READ_TOKEN") or os.environ.get("GH_TOKEN")
    if not token:
        raise RuntimeError("GitHub token absent")
    opener = build_opener(ProxyHandler({}), _CaptureRedirect())
    req = Request(
        f"https://api.github.com/repos/{REPO}/actions/jobs/{job_id}/logs",
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        },
    )
    try:
        with opener.open(req, timeout=20) as resp:
            return resp.read(MAX_JOB_LOG_BYTES + 1)[:MAX_JOB_LOG_BYTES].decode("utf-8", errors="replace")
    except HTTPError as exc:
        if exc.code not in (301, 302, 303, 307, 308):
            raise
        location = exc.headers.get("Location") or ""
        parsed = urlparse(location)
        host = (parsed.hostname or "").lower()
        if parsed.scheme != "https" or not any(host == h or host.endswith(h) for h in ALLOWED_LOG_HOSTS):
            raise ValueError("Untrusted job log redirect") from exc
        with opener.open(Request(location), timeout=20) as resp:
            return resp.read(MAX_JOB_LOG_BYTES + 1)[:MAX_JOB_LOG_BYTES].decode("utf-8", errors="replace")


CURATED_REF_TESTS = {
    "auto_tests/tools/hop_calamares_vm_ref.py": "auto_tests/tests/test_hop_calamares_vm_ref.py",
}


def _matching_behavioral_test(path):
    if path.startswith("assets/live/gaslux_") and path.endswith(".py"):
        stem = path.removeprefix("assets/live/gaslux_").removesuffix(".py")
        return f"auto_tests/tests/test_{stem}.py"
    if path.startswith("auto_tests/tools/") and path.endswith(".py"):
        stem = path.removeprefix("auto_tests/tools/").removesuffix(".py")
        return f"auto_tests/tests/test_{stem}.py"
    return None


def verify_offline_execution(pr, job_id):
    base_sha = (pr.get("base") or {}).get("sha", "")
    head_sha = (pr.get("head") or {}).get("sha", "")
    if not SHA.fullmatch(base_sha) or not SHA.fullmatch(head_sha):
        return False
    changed = delta(tree(base_sha), tree(head_sha))
    head_tree = tree(head_sha)
    expected_tests = [p for p, entry in sorted(changed.items()) if entry is not None and TEST_DELTA_RE.fullmatch(p)]
    for ref_path, ref_test in CURATED_REF_TESTS.items():
        if changed.get(ref_path) is not None and ref_test not in expected_tests:
            expected_tests.append(ref_test)
    for path, entry in sorted(changed.items()):
        if entry is None:
            continue
        beh_test = _matching_behavioral_test(path)
        if beh_test and beh_test in head_tree and beh_test not in expected_tests:
            expected_tests.append(beh_test)
    expected_shells = [p for p, entry in sorted(changed.items()) if entry is not None and SHELL_DELTA_RE.fullmatch(p)]
    if not expected_tests and not expected_shells:
        return True
    try:
        log_text = fetch_job_log(job_id)
    except (OSError, ValueError, RuntimeError):
        return False
    for test_path in expected_tests:
        if f"GASLUX_TEST_PASSED:{test_path}" not in log_text:
            return False
        passed_re = re.compile(rf"(?:^|\s){re.escape(test_path)}::\S+\s+PASSED(?:\s|$)", re.MULTILINE)
        failed_re = re.compile(
            rf"(?:^|\s){re.escape(test_path)}::\S+\s+(?:FAILED|ERROR|SKIPPED)(?:\s|$)", re.MULTILINE
        )
        if not passed_re.search(log_text) or failed_re.search(log_text):
            return False
    for sh_path in expected_shells:
        if f"GASLUX_SHELL_SYNTAX_OK:{sh_path}" not in log_text:
            return False
    return True


def ci_state(pr, failures=None):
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
            if failures is not None:
                failures.append((run["id"], run["run_attempt"]))
            report(status="ci_unsuccessful", pr=pr["number"], head=head, workflow=workflow,
                   run=run["id"], attempt=run["run_attempt"], conclusion=run["conclusion"])
            return "failed"
        jobs = api("GET", f"/actions/runs/{run['id']}/attempts/{run['run_attempt']}/jobs?per_page=100")
        if jobs["total_count"] > len(jobs["jobs"]):
            raise RuntimeError("Incomplete CI jobs")
        for name in sorted(required):
            matching_jobs = [job for job in jobs["jobs"] if job["name"] == name]
            verdicts = [job["conclusion"] for job in matching_jobs]
            if verdicts != ["success"]:
                if failures is not None:
                    failures.append((run["id"], run["run_attempt"]))
                report(status="ci_required_job_unsuccessful", pr=pr["number"], head=head,
                       workflow=workflow, run=run["id"], attempt=run["run_attempt"], job=name, conclusions=verdicts)
                return "failed"
            if workflow == "gaslux-dev-autonomy-ci.yml" and name == "gaslux-dev-offline":
                if not verify_offline_execution(pr, matching_jobs[0].get("id")):
                    report(status="ci_test_execution_unverified", pr=pr["number"], head=head,
                           workflow=workflow, run=run["id"], job=matching_jobs[0].get("id"))
                    return "failed"
    return "passed"


def integrate(pr, base):
    if not publisher_created(pr):
        return False
    verdict = ci_state(pr)
    if verdict != "passed":
        report(status=verdict, pr=pr["number"], head=pr["head"]["sha"])
        return False

    head = pr["head"]["sha"]
    pr = api("GET", f"/pulls/{pr['number']}")
    if pr["head"]["sha"] != head:
        return False
    if not publisher_created(pr) or not same_repo(pr) or pr["state"] != "open" or pr["draft"] or pr["base"]["ref"] != "dev":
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


NOTICE_PATH_RE = re.compile(r"docs/upstream-licenses/[a-z0-9-]{1,80}-[0-9a-f]{12}\.txt\Z")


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
        base_tree = tree(base)
        status, pending = remaining_changes(changes, original, base_tree)
        if status != "ready":
            continue
        expected = dict(pending)
        fixture = None
        if not exact_candidate(head, base, expected):
            head_delta = delta(base_tree, tree(head))
            if DEV_CI not in head_delta or DEV_CI in expected:
                continue
            fixture = CAPABILITY_TESTS if set(changes) == CAPABILITY_SCOPE else offline_fixture(changes)
            old_ci = required_ci_bytes(base_tree)
            if not fixture or old_ci is None:
                continue
            registered = ci_repair._register_missing_tests(old_ci[0], [fixture])
            if registered is None:
                continue
            expected[DEV_CI] = ("100644", "blob", upstream_importer.git_blob_sha(registered))
            if not exact_candidate(head, base, expected):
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
            and (DEV_CI not in expected or (
                (req := required_ci_bytes(live)) is not None and fixture in req[1]
            ))
        ):
            api("PATCH", f"/pulls/{pr['number']}", {"state": "closed"})
            report(status="redundant_replay_closed", pr=pr["number"], head=head)


def _source_pr_number(branch):
    match = re.match(r"bot/gaslux-(?:reuse|repair)-pr-([1-9][0-9]*)-", str(branch or ""))
    return int(match[1]) if match else None


def _source_pr_rejected(branch):
    seen = set()
    num = _source_pr_number(branch)
    while num is not None and num not in seen:
        seen.add(num)
        try:
            src = api("GET", f"/pulls/{num}")
        except RuntimeError:
            return False
        if any(_has_blocking_marker(v) for v in (
            src.get("title"), src.get("body"), (src.get("head") or {}).get("ref")
        )):
            return True
        if src.get("state") == "closed" and src.get("merged_at") is None:
            return True
        num = _source_pr_number((src.get("head") or {}).get("ref"))
    return False


def close_superseded_generated(prs, base, live):
    """Close undiscussed stale import/repair bot PRs once their full delta has landed or source was rejected."""
    live_ci = required_ci_bytes(live)
    live_sh = set(ci_repair._extract_workflow_shell_checks(live_ci[0]) or ()) if live_ci else set()
    live_tests = set(live_ci[1]) if live_ci else set()
    for pr in prs:
        branch = pr["head"]["ref"]
        if not publisher_created(pr):
            continue
        if branch.startswith((PREFIX, ci_repair.REPAIR_PREFIX)) and _source_pr_rejected(branch):
            head = pr["head"]["sha"]
            current = api("GET", f"/pulls/{pr['number']}")
            if (
                current["state"] == "open" and same_repo(current)
                and current["base"]["ref"] == "dev"
                and current["head"]["sha"] == head
                and not current["review_comments"]
                and not current["comments"]
                and not api("GET", f"/pulls/{pr['number']}/reviews?per_page=1")
                and current_base() == base
            ):
                api("PATCH", f"/pulls/{pr['number']}", {"state": "closed"})
                report(status="rejected_source_closed", pr=pr["number"], head=head)
            continue
        if not branch.startswith((ci_repair.REPAIR_PREFIX, upstream_importer.IMPORT_PREFIX)):
            continue
        pr_base = branch.rsplit("-", 1)[-1]
        head = pr["head"]["sha"]
        if not SHA.fullmatch(pr_base) or not SHA.fullmatch(head) or pr_base == base:
            continue
        base_tree = tree(pr_base)
        head_delta = delta(base_tree, tree(head))
        if not head_delta:
            continue
        non_ci = {p: b for p, b in head_delta.items() if p != DEV_CI}
        if not all(live.get(p) == b for p, b in non_ci.items()):
            continue
        if DEV_CI in head_delta:
            if live_ci is None:
                continue
            added_tests = [p for p in non_ci if ci_repair.TEST_FILE_RE.fullmatch(p)]
            added_sh = [p for p in non_ci if ci_repair.SAFE_SHELL_CHECK_RE.fullmatch(p)]
            if not set(added_tests) <= live_tests or not set(added_sh) <= live_sh:
                continue
        current = api("GET", f"/pulls/{pr['number']}")
        if (
            current["state"] == "open" and same_repo(current)
            and current["base"]["ref"] == "dev"
            and current["head"]["sha"] == head
            and not current["review_comments"]
            and not current["comments"]
            and not api("GET", f"/pulls/{pr['number']}/reviews?per_page=1")
            and current_base() == base
        ):
            api("PATCH", f"/pulls/{pr['number']}", {"state": "closed"})
            report(status="redundant_generated_closed", pr=pr["number"], head=head)


def required_ci_bytes(live):
    fixture = live.get(DEV_CI)
    if not fixture or fixture[:2] != ("100644", "blob") or not SHA.fullmatch(fixture[2]):
        return None
    sha = fixture[2]
    contents = blob_bytes(sha, api("GET", f"/git/blobs/{sha}"))
    parsed = resolver._extract_workflow_tests(contents)
    if parsed is None or ' -m pytest ' not in parsed[2] or '"${tests[@]}"' not in parsed[2]:
        return None
    return contents, parsed[1]


def discovery_test_covered(live):
    required = required_ci_bytes(live)
    return required is not None and CAPABILITY_TESTS in required[1]


def prepare_replay(changes, preimages, live):
    """Keep the existing gate or validate a test-bound/doc-only replay without workflow writes."""
    status, pending, _ = resolve_changes(changes, preimages, live)
    if status == "diverged":
        return status, pending
    if set(changes) == CAPABILITY_SCOPE:
        if not discovery_test_covered(live):
            return "required_fixture_missing", {}
        if status == "resolved" and bind_generated_updates(pending, live) is None:
            return "non_writer_scope_unverified", {}
        return status, pending
    required = required_ci_bytes(live)
    if required is None:
        return "required_fixture_missing", {}
    fixture = offline_fixture(changes)
    if fixture and not any(preimages.values()):
        source_bytes = _fetch_blob_map(changes, api_fn=api)
        tool = next(path for path in changes if path != fixture)
        updates = _fetch_blob_map(pending, api_fn=api) if status == "ready" else pending.copy()
        if not all(offline_python(path, updates.get(path, raw), tool) for path, raw in source_bytes.items()):
            return "non_writer_scope_unverified", {}
        return ("resolved", updates) if updates else ("present", {})
    has_test_binding = any(
        ci_repair.TEST_FILE_RE.fullmatch(p)
        or (p.startswith("Libertix.Tests/") and p.endswith(".cs"))
        or (p.startswith("PowerShell.Tests/") and p.endswith(".ps1"))
        for p in changes
    )
    has_product_with_live_tests = bool(changes) and all(
        resolver.is_allowed_path(p) for p in changes
    ) and (
        any(p.startswith("Installation/") and p.endswith(".cs") for p in changes)
        and any(p.startswith("Libertix.Tests/") and p.endswith(".cs") for p in live)
        or any(p.startswith("Scripts/") and p.endswith((".ps1", ".psm1")) for p in changes)
        and any(p.startswith("PowerShell.Tests/") and p.endswith(".ps1") for p in live)
    )
    docs_only = bool(changes) and all(p.startswith("docs/") for p in changes)
    if not (has_test_binding or has_product_with_live_tests or docs_only):
        return "no_required_fixture_binding", {}
    source_bytes = _fetch_blob_map(changes, api_fn=api)
    updates = _fetch_blob_map(pending, api_fn=api) if status == "ready" else pending.copy()
    if not updates:
        return "present", {}
    for path, raw in source_bytes.items():
        candidate_raw = updates.get(path, raw)
        if candidate_raw is None:
            return "non_writer_scope_unverified", {}
        try:
            resolver._validate_merged_bytes(path, candidate_raw)
        except resolver.ConflictResolutionError:
            return "non_writer_scope_unverified", {}
    return "resolved", updates


def close_dynamic_source(task, changes):
    """Close an exact, undiscussed historic non-main source only after its full delta lands."""
    _, number, head = task
    pr = api("GET", f"/pulls/{number}")
    if (pr["state"] != "open" or pr["head"]["sha"] != head or not same_repo(pr)
            or pr["base"]["ref"] == "main" or pr["user"]["id"] != OWNER_ID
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
        if not publisher_created(pr) or not branch.startswith((PREFIX, upstream_importer.IMPORT_PREFIX)):
            continue
        if _source_pr_rejected(branch):
            continue
        detail = api("GET", f"/pulls/{pr['number']}")
        if detail.get("state") != "open" or (detail.get("head") or {}).get("sha") != pr["head"]["sha"]:
            continue
        state = detail.get("mergeable_state")
        failures = []
        verdict = ci_state(pr, failures)
        if verdict != "failed" and state not in ("behind", "dirty"):
            continue
        head = pr["head"]["sha"]
        pr_base = branch.rsplit("-", 1)[-1]
        if not SHA.fullmatch(pr_base) or not SHA.fullmatch(head):
            continue
        parents = api("GET", f"/git/commits/{head}")["parents"]
        if [parent["sha"] for parent in parents] != [pr_base]:
            continue
        if pr_base != base and api("GET", f"/compare/{pr_base}...{base}")["merge_base_commit"]["sha"] != pr_base:
            continue
        try:
            base_tree = tree(pr_base)
            head_tree = tree(head)
            paths = sorted(delta(base_tree, head_tree))
            if not 1 <= len(paths) <= 20 or not all(resolver.is_allowed_path(path) for path in paths):
                continue
            base_map = _fetch_blob_map({p: base_tree.get(p) for p in paths})
            pr_map = _fetch_blob_map({p: head_tree.get(p) for p in paths})
            live_paths = set(paths) | ({DEV_CI} if DEV_CI in live else set())
            live_map = _fetch_blob_map({p: live.get(p) for p in live_paths})
        except (ValueError, KeyError, OSError):
            continue
        failed_jobs, annotations = repair_annotations(failures)
        plan = ci_repair.repair_candidate(
            pr_files=pr_map,
            base_files=base_map,
            live_files=live_map,
            mergeable_state=state,
            failed_jobs=(failed_jobs or ["ci_failed"]) if verdict == "failed" else [],
            log_text=annotations,
        )
        if plan.get("repairable"):
            yield pr, plan


def repair_annotations(failures):
    jobs = []
    messages = []
    for run, attempt in failures:
        result = api("GET", f"/actions/runs/{run}/attempts/{attempt}/jobs?per_page=100")
        if result["total_count"] > len(result["jobs"]):
            continue
        selected = [job for job in result["jobs"] if job["conclusion"] == "failure" and job["name"] in CHECKS]
        for job in selected:
            jobs.append(job["name"])
            match = re.fullmatch(r"https://api\.github\.com/repos/LMhdez/gaslux/check-runs/([1-9][0-9]*)",
                                 job.get("check_run_url") or "")
            if match:
                annotations = api("GET", f"/check-runs/{match[1]}/annotations?per_page=20")
                messages.extend(str(row.get("message", ""))[:2048] for row in annotations)
            job_id = job.get("id")
            if type(job_id) is int and job_id > 0:
                try:
                    log_tail = fetch_job_log(job_id)[-ci_repair.MAX_LOG_BYTES:]
                    if log_tail:
                        messages.append(log_tail)
                except (OSError, ValueError, RuntimeError):
                    pass
    return jobs, "\n".join(messages)[-ci_repair.MAX_LOG_BYTES:]


def inference_available():
    """Check whether an inference endpoint is configured and reachable without blocking deterministic autonomy."""
    endpoint = os.getenv("GASLUX_INFERENCE_ENDPOINT", "").strip()
    if not endpoint:
        return False
    parsed = urlparse(endpoint)
    return parsed.scheme in ("http", "https") and bool(parsed.hostname)


def bind_generated_updates(updates, live):
    """Validate non-workflow product/test/notice updates without touching workflows."""
    if DEV_CI in updates:
        return None
    notices = {path: raw for path, raw in updates.items() if NOTICE_PATH_RE.fullmatch(path)}
    for path, raw in notices.items():
        if raw is None or b"\x00" in raw or len(raw) > 65536:
            return None
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            return None
        if not text.startswith("Source: https://github.com/"):
            return None
    product = {path: raw for path, raw in updates.items() if path not in notices}
    if not product or any(raw is None for raw in product.values()):
        return None
    if any(path.startswith(".github/workflows/") for path in product):
        return None
    required = required_ci_bytes(live)
    if required is None:
        return None
    if all(ci_repair.SAFE_SHELL_CHECK_RE.fullmatch(path) for path in product):
        for path, raw in product.items():
            try:
                resolver._validate_merged_bytes(path, raw)
            except resolver.ConflictResolutionError:
                return None
        bound = dict(product)
        bound.update(notices)
        return bound
    if set(product) <= set(CURATED_REF_TESTS) and all(CURATED_REF_TESTS[p] in live for p in product):
        for path, raw in product.items():
            try:
                resolver._validate_merged_bytes(path, raw)
            except resolver.ConflictResolutionError:
                return None
        bound = dict(product)
        bound.update(notices)
        return bound
    if set(product) <= CAPABILITY_SCOPE:
        fixture = CAPABILITY_TESTS
        before = _fetch_blob_map({path: live.get(path) for path in product}, api_fn=api)
        if CAPABILITIES in product and (not before[CAPABILITIES]
                                        or not diagnostics_only(before[CAPABILITIES], product[CAPABILITIES])):
            return None
        if fixture in product and (not before[fixture]
                                   or not product[fixture].startswith(before[fixture].rstrip(b"\n") + b"\n")):
            return None
    elif (
        any(
            ci_repair.TEST_FILE_RE.fullmatch(p)
            or (p.startswith("Libertix.Tests/") and p.endswith(".cs"))
            or (p.startswith("PowerShell.Tests/") and p.endswith(".ps1"))
            for p in product
        )
        or all(p.startswith("docs/") for p in product)
        or (
            all(resolver.is_allowed_path(p) for p in product)
            and (
                (any(p.startswith("Installation/") and p.endswith(".cs") for p in product)
                 and any(p.startswith("Libertix.Tests/") and p.endswith(".cs") for p in live))
                or (any(p.startswith("Scripts/") and p.endswith((".ps1", ".psm1")) for p in product)
                    and any(p.startswith("PowerShell.Tests/") and p.endswith(".ps1") for p in live))
            )
        )
    ):
        fixture = offline_fixture(product)
        if fixture:
            tool = next(path for path in product if path != fixture)
            if not all(offline_python(path, raw, tool) for path, raw in product.items()):
                return None
        else:
            for path, raw in product.items():
                try:
                    resolver._validate_merged_bytes(path, raw)
                except resolver.ConflictResolutionError:
                    return None
    else:
        return None
    bound = dict(product)
    bound.update(notices)
    return bound


def update_plans(prs, base, live, *, scan_deltas):
    for source, plan in _bot_repair_candidates(prs, base, live):
        number, sha = source["number"], source["head"]["sha"]
        non_workflow = {k: v for k, v in plan["updates"].items() if k != DEV_CI}
        if not non_workflow:
            continue
        updates = bind_generated_updates(non_workflow, live)
        if updates is None:
            report(status="repair_fixture_scope_unverified", pr=number, head=sha)
            continue
        yield {
            "task_id": f"pr-{number}-{sha[:12]}", "source_sha": sha, "updates_bytes": updates,
            "prefix": ci_repair.REPAIR_PREFIX, "commit_msg": f"Repair dev candidate #{number}",
            "title": f"dev: repair CI/base for #{number}",
            "body": f"Deterministic repair of #{number} onto `dev@{base}`. Applied: {', '.join(plan['applied'])}.",
        }

    def fetch_live_bytes(path):
        entry = live.get(path)
        if not _is_blob_ref(entry):
            return None
        return blob_bytes(entry[2], api("GET", f"/git/blobs/{entry[2]}"))

    def _upstream_get(repo_name, route):
        token = os.getenv("GASLUX_DEV_READ_TOKEN")
        if not token:
            return upstream_importer.reuse.public_get(repo_name, route)
        url = f"https://api.github.com/repos/{repo_name}{route}"
        req = Request(
            url,
            headers={
                "Authorization": f"Bearer {token}",
                "Accept": "application/vnd.github+json",
                "User-Agent": "gaslux-upstream-reuse",
                "X-GitHub-Api-Version": "2022-11-28",
            },
        )
        opener = build_opener(ProxyHandler({}), upstream_importer.reuse.NoRedirect())
        with opener.open(req, timeout=15) as resp:
            return json.loads(resp.read(upstream_importer.reuse.MAX_RESPONSE + 1))

    try:
        discovered_imports = upstream_importer.discover_imports(
            set(live), fetch_live_bytes=fetch_live_bytes, get=_upstream_get, scan_deltas=scan_deltas
        )
    except (HTTPError, OSError, RuntimeError, ValueError) as exc:
        report(status="upstream_discovery_error", error=type(exc).__name__)
        discovered_imports = []

    for item in discovered_imports:
        repository, commit, source = item["repository"], item["commit"], item["source_id"]
        license_record = item["license"]
        try:
            notice = upstream_importer.license_notice(
                repository,
                commit,
                license_record,
                item["updates"],
                get=_upstream_get,
                require_file_spdx=not item.get("curated", False),
            )
            if notice is None:
                report(status="upstream_file_license_unverified", repository=repository, source=commit)
                continue
            notice_path, notice_bytes = notice
            if notice_path in live and fetch_live_bytes(notice_path) != notice_bytes:
                report(status="upstream_license_notice_conflict", repository=repository, source=commit)
                continue
        except (HTTPError, OSError, RuntimeError, ValueError) as exc:
            report(status="upstream_import_error", repository=repository, source=commit, error=type(exc).__name__)
            continue
        updates = bind_generated_updates({**item["updates"], notice_path: notice_bytes}, live)
        if updates is None:
            report(status="upstream_fixture_scope_unverified", repository=repository, source=commit)
            continue
        yield {
            "task_id": item["id"], "source_sha": commit, "updates_bytes": updates,
            "prefix": upstream_importer.IMPORT_PREFIX,
            "commit_msg": f"Import upstream reuse from {repository}@{commit[:12]}",
            "title": f"dev: import {source} from {repository}",
            "body": (f"Source `{repository}@{commit}`, license `{license_record['spdx']}` at "
                     f"`{license_record['path']}`. Roles: {', '.join(item['roles'])}."),
        }


def tick(role):
    base = current_base()
    live = tree(base)
    if role != "lifecycle" and not policy_ready():
        raise RuntimeError("dev does not have the authorized technical-check-only ruleset")
    all_prs = [pr for pr in pull_requests() if same_repo(pr)]
    prs = [pr for pr in all_prs if (pr.get("base") or {}).get("ref") == "dev"]
    non_main_prs = [pr for pr in all_prs if (pr.get("base") or {}).get("ref") != "main"]
    tasks = discover(base, live, non_main_prs, api, tree)
    if role == "lifecycle":
        for task, preimages, changes in tasks:
            status, pending = prepare_replay(changes, preimages, live)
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

    for task, preimages, changes in tasks:
        status, pending = prepare_replay(changes, preimages, live)
        if status not in {"present", "ready", "resolved"}:
            report(task=task[0], status=status, base=base, source=task[2])
            continue
        if status == "present":
            if role == "integrator":
                close_superseded(prs, task, changes, preimages)
                close_dynamic_source(task, changes)
            report(task=task[0], status=status, base=base, source=task[2])
            continue
        branch = candidate_branch(task, base)
        current = next((pr for pr in prs if pr["head"]["ref"] == branch), None)
        if current:
            if role == "integrator" and publisher_created(current):
                expected = byte_updates(pending, live) if status == "resolved" else pending
                if expected and exact_candidate(current["head"]["sha"], base, expected) and integrate(current, base):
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
                live=live,
                prefix=PREFIX,
                commit_msg=f"Resolve and reuse Gaslux change from #{task[1]}",
                title=f"dev: resolve & reuse {task[0]} from #{task[1]}",
                body=(
                    f"Deterministic conflict-resolved replay of #{task[1]} at `{task[2]}` onto "
                    f"`dev@{base}`. "
                    "Experimental offline validation only."
                ),
            ):
                return

    if role == "integrator":
        close_superseded_generated(prs, base, live)

    open_branches = {pr["head"]["ref"]: pr for pr in prs}
    generated = any(branch.startswith((ci_repair.REPAIR_PREFIX, upstream_importer.IMPORT_PREFIX))
                    and publisher_created(pr) for branch, pr in open_branches.items())
    if role == "integrator" and not generated:
        return
    scan_deltas = generated if role == "integrator" else os.getenv("GITHUB_EVENT_NAME") == "schedule"
    for plan in update_plans(prs, base, live, scan_deltas=scan_deltas):
        branch = f"{plan['prefix']}{plan['task_id']}-{base}"
        current = open_branches.get(branch)
        if role == "integrator" and current and publisher_created(current):
            expected = byte_updates(plan["updates_bytes"], live)
            if expected and exact_candidate(current["head"]["sha"], base, expected) and integrate(current, base):
                return
        if role == "factory" and not current and publish_updates(base=base, live=live, **plan):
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
