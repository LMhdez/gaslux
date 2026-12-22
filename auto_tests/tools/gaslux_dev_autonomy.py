#!/usr/bin/env python3
"""Replay, conflict-resolve, CI-repair, and import reviewed changes into dev."""

import argparse
import ast
import shutil
import base64
from functools import lru_cache
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
from urllib.error import HTTPError
from urllib.parse import quote, urlencode, urlparse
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
import gaslux_functional_contracts as functional  # noqa: E402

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
GEN_PREFIX = "bot/gaslux-gen-"
GEN_FORMAT = "ruff"
DEV_CI = ".github/workflows/gaslux-dev-autonomy-ci.yml"
MAX_REPLAY_BASES = 3
PUBLISHER_ID = 360620437
PUBLISHER_LOGIN = "gaslux-autonomous-publisher[bot]"
LAB_WORKFLOW = ".github/workflows/compact-ovmf-target-disk.yml"
LAB_JOB = "allocate-verified-disposable-qcow2"
# Trusted main policy: exact reviewed non-writer transition, not a PR-number,
# author-text, or candidate-supplied authorization. Dependencies must retain
# the byte identities audited with the successful real quota experiment.
LAB_BEFORE = "7d2489fceb8259badfc6bc3406e082fee400216f"
LAB_AFTER = "ee2d5d3b40c82e05f280f837f1fd4a83b7d7a486"
LAB_DEPENDENCIES = {
    "auto_tests/tests/test_compact_fullscale_quota_lab.py": "7346e3225ab7441471efdf63de9b47d973e78e6d",
    "auto_tests/tests/test_compact_ovmf_target.py": "9ff7ba7dbb43c7dc3feb9eb4902e9567312aee1f",
    "auto_tests/tests/test_compact_qcow2_quota_lab.py": "2afd3c5c8cf01e6b0ff609ed0a40f7c4d2b96337",
    "auto_tests/tests/test_gaslux_lab_readiness.py": "351502033f2616de9cb76c2ebde06a5daa2c9093",
    "auto_tests/tests/test_windows_media_intake.py": "d04310e43432068c3ad1946401914b5830d39cac",
    "auto_tests/tools/compact_fullscale_quota_lab.py": "482820aba5697b38ee4b5d530fc47db9fb0abec0",
    "auto_tests/tools/compact_ovmf_target.py": "a3541aefb7f11be30fb198c0f7ebca24dba06b66",
    "auto_tests/tools/compact_qcow2_quota_lab.py": "c5562b788d6f6dfae4695433bb9466134bd76f4d",
    "auto_tests/tools/gaslux_lab_readiness.py": "03a9dd1e41f5ea25abf6efe0a1983ee9d6bb16c9",
    "auto_tests/tools/windows_media_intake.py": "9dfef78eb3c64ba09f46942750cf1ff416e4363e",
}
MAINTAINER_IDS = frozenset({OWNER_ID, 159291314})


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


def pending_dev_backlog(prs):
    """Existing same-repository open product PRs, including historical stacks."""
    return sorted(
        (pr for pr in prs if (pr.get("base") or {}).get("ref") != "main"),
        key=lambda pr: pr["number"],
    )


def backlog_snapshot(prs):
    return {"all": sorted(pr["number"] for pr in prs),
            "product": [pr["number"] for pr in pending_dev_backlog([p for p in prs if same_repo(p)])]}


def backlog_delta(before, after):
    for snapshot in (before, after):
        if (type(snapshot) is not dict or set(snapshot) != {"all", "product"}
                or any(type(ids) is not list or len(ids) > 2000
                       or any(type(n) is not int or n <= 0 for n in ids)
                       or len(set(ids)) != len(ids) for ids in snapshot.values())
                or not set(snapshot["product"]) <= set(snapshot["all"])):
            raise ValueError("Invalid backlog snapshot")
    return {"before": len(before["all"]), "after": len(after["all"]),
            "net_reduction": len(before["all"]) - len(after["all"]),
            "product_before": len(before["product"]), "product_after": len(after["product"]),
            "removed_from_open": sorted(set(before["all"]) - set(after["all"])),
            "new_open": sorted(set(after["all"]) - set(before["all"]))}


def backlog_exit_evidence(removed):
    """Distinguish verified merge from closure, without attributing either to a bot."""
    evidence = {"merged": [], "closed_without_merge": [], "reopened_or_unknown": []}
    for number in removed:
        try:
            row = api("GET", f"/pulls/{number}", cache=False)
            if (row.get("number") != number or row.get("state") != "closed"
                    or type(row.get("merged")) is not bool):
                bucket = "reopened_or_unknown"
            elif row["merged"] and SHA.fullmatch(row.get("merge_commit_sha") or ""):
                bucket = "merged"
            elif row["merged"] is False:
                bucket = "closed_without_merge"
            else:
                bucket = "reopened_or_unknown"
        except (RuntimeError, ValueError, OSError, TypeError, KeyError):
            bucket = "reopened_or_unknown"
        evidence[bucket].append(number)
    return evidence


def record_backlog_delta(before=None, *, scope="cycle"):
    if before is None:
        raw = os.getenv("GASLUX_BACKLOG_START", "") if scope == "cycle" else ""
        if not raw:
            report(status="backlog_metrics_unavailable", reason="no_start_snapshot", scope=scope)
            return
        before = json.loads(raw)
    after = backlog_snapshot(list(pull_requests()))
    result = backlog_delta(before, after)
    report(status="backlog_cycle_delta", scope=scope, **result)
    exits = backlog_exit_evidence(result["removed_from_open"][:100])
    report(status="backlog_exit_evidence", scope=scope, **exits,
           omitted=max(0, len(result["removed_from_open"]) - 100),
           attribution="unverified")
    summary = os.getenv("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as out:
            out.write(f"### Backlog {scope} (observed, not proof of attribution)\n\n")
            out.write(f"Open PRs: {result['before']} → {result['after']}; "
                      f"net reduction: {result['net_reduction']}.\n\n")
            out.write(f"Removed from open: {result['removed_from_open']}; "
                      f"new open: {result['new_open']}.\n")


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


BACKLOG_REPORT_STATUSES = frozenset({
    "backlog_first", "backlog_inventory", "backlog_blocked",
    "backlog_existing_candidate", "backlog_candidate_state",
    "backlog_failure_investigation", "backlog_investigation_unavailable",
    "backlog_cycle_delta", "backlog_metrics_unavailable", "backlog_exit_evidence",
    "backlog_replay_audit", "backlog_closure_review_required", "backlog_closure_observation",
    "backlog_immutable_recovery_review_required", "backlog_native_ref_preflight",
    "backlog_repair_no_effect", "backlog_investigation_routed",
    "redundant_replay_closed",
    "redundant_generated_closed", "rejected_source_closed", "published", "merged",
})


def report(**info):
    line = json.dumps(info, sort_keys=True)
    print(line)
    destination = os.getenv("GASLUX_BACKLOG_REPORT")
    if destination and info.get("status") in BACKLOG_REPORT_STATUSES:
        # Only controller-created structured events; no raw CI output,
        # candidate code, or model-supplied diagnostic text.
        target = Path(destination)
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("a", encoding="utf-8") as out:
            out.write(line + "\n")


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


def verify_lab_execution(job_id):
    """Check actual pinned-workflow evidence; do not infer guest admission."""
    try:
        log = fetch_job_log(job_id)
        rows = []
        for line in log.splitlines():
            match = re.match(r"^\d{4}-\d\d-\d\dT\S+Z (\{.*\})$", line)
            if match:
                try:
                    row = json.loads(match[1])
                except ValueError:
                    continue
                if isinstance(row, dict):
                    rows.append(row)
        def unique(schema):
            matching = [row for row in rows if row.get("schema") == schema]
            if len(matching) != 1:
                raise ValueError("Missing or repeated lab report")
            return matching[0]
        scaled = unique("gaslux-private-ext4-quota-fixture-v1")
        quota = unique("gaslux-private-60gib-quota-readiness-v1")
        media = unique("gaslux-windows-media-source-intake-v1")
        readiness = unique("gaslux-windows-mint-lab-checkpoints-v1")
        return (
            all(scaled.get(k) is True for k in (
                "loop_source_exact_verified", "ext4_capacity_bound_tested",
                "qemu_io_enospc_observed", "baseline_unchanged_after_enospc",
                "overlay_recreated_and_canary_restored"))
            and scaled.get("disk_writes_to_host_devices") == 0
            and scaled.get("lab_writer_admitted") is False
            and quota.get("status") == "PRIVATE_60GIB_QUOTA_AND_QCOW2_VERIFIED"
            and quota.get("private_quota_exact_file_bytes") == 60 * 1024**3
            and type(quota.get("physical_preallocation_proven_bytes")) is int
            and quota["physical_preallocation_proven_bytes"] >= 60 * 1024**3 * 99 // 100
            and all(quota.get(k) is True for k in (
                "exact_private_loop_mount_verified", "same_size_60gib_backing_overlay_chain_verified",
                "qemu_io_actual_overlay_write_verified", "baseline_integrity_and_reset_verified"))
            and quota.get("guest_writer_admitted") is False
            and quota.get("windows_guest_booted") is False
            and quota.get("mint_guest_installed") is False
            and media.get("status") == "BLOCKED_MEDIA"
            and media.get("file_verified") is False
            and media.get("guest_writer_admitted") is False
            and readiness.get("evidence_verified_count") == 2
            and readiness.get("evidence_required_count") == 11
            and readiness.get("next_blocking_gate") == "windows_iso_exact_microsoft_hash"
            and all(readiness.get(k) is False for k in (
                "guest_writer_admitted", "installation_verified", "windows_return_verified", "release_eligible"))
        )
    except (OSError, ValueError, RuntimeError, TypeError):
        return False


def ci_state(pr, failures=None, *, lab=False):
    head = pr["head"]["sha"]
    branch = pr["head"]["ref"]
    query = urlencode({"head_sha": head, "branch": branch, "event": "pull_request", "per_page": 30})
    workflows = WORKFLOWS
    if branch.startswith(tuple(f"{GEN_PREFIX}{task}-" for task in (
        "q4os-calamares-integration", "hop-shrink-integration", "cachyos-archiso-integration",
    ))):
        workflows = {**workflows, "gaslux-lab-media-probe.yml": {"read-only-contracts"}}
    if branch.startswith(f"{GEN_PREFIX}mint-live-installer-integration-"):
        # The Mint consumer is in this workflow's explicit pull_request paths.
        workflows = {**workflows, "multidistro-legacy-backend.yml": {"python-contracts", "windows-contracts"}}
    if lab:
        workflows = {**workflows, LAB_WORKFLOW.rsplit("/", 1)[-1]: {LAB_JOB}}
    for workflow, required in workflows.items():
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
            if lab and name == LAB_JOB and not verify_lab_execution(matching_jobs[0].get("id")):
                report(status="lab_execution_unverified", pr=pr["number"], head=head, job=matching_jobs[0].get("id"))
                return "failed"
            if workflow == "gaslux-dev-autonomy-ci.yml" and name == "gaslux-dev-offline":
                if not verify_offline_execution(pr, matching_jobs[0].get("id")):
                    report(status="ci_test_execution_unverified", pr=pr["number"], head=head,
                           workflow=workflow, run=run["id"], job=matching_jobs[0].get("id"))
                    return "failed"
    return "passed"


def safety_approved(pr):
    """Require a current GitHub review from the independent Safety identity."""
    reviewer = os.getenv("GASLUX_SAFETY_REVIEWER_ID", "")
    if not reviewer.isascii() or not reviewer.isdecimal():
        return False
    reviewer_id = int(reviewer)
    if reviewer_id < 1 or reviewer_id == pr["user"]["id"]:
        return False

    reviews = api("GET", f"/pulls/{pr['number']}/reviews?per_page=100", cache=False)
    if not isinstance(reviews, list) or len(reviews) >= 100:
        return False
    decisions = {}
    for review in reviews:
        user_id = (review.get("user") or {}).get("id")
        if review["state"] in {"APPROVED", "CHANGES_REQUESTED", "DISMISSED"}:
            decisions[user_id] = review
    approval = decisions.get(reviewer_id, {})
    return (
        approval.get("state") == "APPROVED"
        and approval.get("commit_id") == pr["head"]["sha"]
        and not any(review["state"] == "CHANGES_REQUESTED" for review in decisions.values())
    )


Q4OS_SAFETY_TEST = "auto_tests/tests/test_q4os_calamares_adapter.py"
Q4OS_SAFETY_ADAPTER = "assets/live/gaslux_q4os_calamares_adapter.py"
Q4OS_SAFETY_CONSUMER = "assets/live/gaslux_q4os_preflight.py"


def q4os_read_only_scope(sources, original):
    """Preserve the existing preflight and allow only an optional read-only result."""
    product = {path for path in sources if not NOTICE_PATH_RE.fullmatch(path)}
    if product != {Q4OS_SAFETY_TEST, Q4OS_SAFETY_ADAPTER, Q4OS_SAFETY_CONSUMER}:
        return False

    before = ast.parse(original)
    expected = next(node for node in before.body if isinstance(node, ast.FunctionDef)
                    and node.name == "probe_q4os")
    expected.args.kwonlyargs.append(ast.arg(arg="calamares_partitions"))
    expected.args.kw_defaults.append(ast.Constant(value=None))
    expected.body.insert(-1, ast.parse(
        "if calamares_partitions is not None:\n"
        "    from gaslux_q4os_calamares_adapter import root_uuid\n"
        "    result['calamaresRootUuid'] = root_uuid(calamares_partitions)\n"
    ).body[0])
    if ast.dump(before) != ast.dump(ast.parse(sources[Q4OS_SAFETY_CONSUMER])):
        return False

    module = ast.parse(sources[Q4OS_SAFETY_ADAPTER])
    imports = {"import re", "from gaslux_lab_media_probe import ProbeRefusal"}
    functions = [node for node in module.body if isinstance(node, ast.FunctionDef)]
    if (len(functions) != 1 or functions[0].name != "root_uuid" or functions[0].decorator_list
            or any(ast.unparse(node) not in imports for node in module.body if node is not functions[0])):
        return False
    return all(
        not isinstance(node, (ast.Import, ast.ImportFrom, ast.Global, ast.Nonlocal))
        and (not isinstance(node, ast.Attribute) or node.attr in {"get", "fullmatch", "lower"})
        and (not isinstance(node, ast.Call) or isinstance(node.func, ast.Attribute)
             or (isinstance(node.func, ast.Name) and node.func.id in {"isinstance", "ProbeRefusal"}))
        for node in ast.walk(functions[0])
    )


def independently_check_q4os(checkout):
    """Run the trusted preflight oracle against the exact PR in a credential-free sandbox."""
    from gaslux_opencode_native_dev import q4os_check

    base = current_base()
    if subprocess.check_output(["git", "-C", str(checkout), "rev-parse", "HEAD"], text=True).strip() != base:
        return
    live = tree(base)
    for candidate in pull_requests("dev"):
        if (candidate["draft"] or not validate_published_gen_pr(candidate, base, live)
                or ci_state(candidate) != "passed"):
            continue
        head = candidate["head"]["sha"]
        changes = delta(live, tree(head))
        if Q4OS_SAFETY_CONSUMER not in changes or Q4OS_SAFETY_ADAPTER in live:
            continue
        sources = _fetch_blob_map(changes)
        original = _fetch_blob_map({Q4OS_SAFETY_CONSUMER: live[Q4OS_SAFETY_CONSUMER]})
        if not q4os_read_only_scope(sources, original[Q4OS_SAFETY_CONSUMER]):
            continue
        with tempfile.TemporaryDirectory(prefix="gaslux-safety-") as directory:
            root = Path(directory)
            product = root / "product"
            shutil.copytree(checkout / "assets" / "live", product / "assets" / "live", symlinks=True)
            for path in (Q4OS_SAFETY_ADAPTER, Q4OS_SAFETY_CONSUMER):
                target = product / path
                if target.is_symlink():
                    raise ValueError("Unexpected Q4OS symlink")
                target.write_bytes(sources[path])
            if q4os_check(product, root) != "PASS":
                report(status="q4os_safety_rejected", pr=candidate["number"], head=head)
                return
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
            output.write(f"q4os_receipt={candidate['number']}:{base}:{head}\n")
        return True


def registered_scope(row, updates, live):
    product = {path: raw for path, raw in updates.items() if not NOTICE_PATH_RE.fullmatch(path)}
    if (row["consumer"] not in live or row["adapter"] in live or row["test"] in live
            or set(product) != functional.paths(row)):
        return False
    original = _fetch_blob_map({row["consumer"]: live[row["consumer"]]})[row["consumer"]]
    return functional.scope(row, product, original)


def independently_check_registered(checkout):
    """Evaluate exact generated metadata changes with trusted cross-distro assertions."""
    base = current_base()
    if subprocess.check_output(["git", "-C", str(checkout), "rev-parse", "HEAD"], text=True).strip() != base:
        return False
    live = tree(base)
    for candidate in pull_requests("dev"):
        row = functional.task_for_id(candidate["head"]["ref"].removeprefix(GEN_PREFIX))
        if (row is None or candidate["draft"] or not validate_published_gen_pr(candidate, base, live)
                or ci_state(candidate) != "passed"):
            continue
        head = candidate["head"]["sha"]
        changes = delta(live, tree(head))
        if any(entry is None or entry[:2] != ("100644", "blob") for entry in changes.values()):
            continue
        sources = _fetch_blob_map(changes)
        if not registered_scope(row, sources, live):
            continue
        with tempfile.TemporaryDirectory(prefix="gaslux-functional-safety-") as directory:
            root = Path(directory)
            product = root / "product"
            shutil.copytree(checkout / "assets" / "live", product / "assets" / "live", symlinks=True)
            for path in (row["adapter"], row["consumer"]):
                target = product / path
                if target.is_symlink():
                    raise ValueError("Unexpected functional symlink")
                target.write_bytes(sources[path])
            if not functional.check(row, product, root):
                report(status="functional_safety_rejected", task=row["task"], pr=candidate["number"], head=head)
                continue
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
            output.write(f"functional_receipt={row['task']}:{candidate['number']}:{base}:{head}\n")
        return True
    return False


def additional_actor(pr):
    user = pr.get("user") or {}
    return publisher_created(pr) or (user.get("id") in MAINTAINER_IDS and user.get("type") == "User")


def additional_candidate(pr, base, live):
    """Admit reviewed lab transitions and fresh offline historical diagnostics.

    Never trust arbitrary candidate workflow changes or CI alone. Reject
    stale parents, forks, drafts, hold markers and unknown scopes.
    """
    if (not additional_actor(pr) or not same_repo(pr) or pr.get("state") != "open"
            or pr.get("draft") is not False or pr["base"]["ref"] != "dev"
            or pr["base"]["sha"] != base or not SHA.fullmatch(pr["head"]["sha"])):
        return None
    if any(_has_blocking_marker(v) for v in (pr.get("title"), pr.get("body"), pr["head"]["ref"])):
        return None
    branch = pr["head"]["ref"]
    historical = None
    if publisher_created(pr):
        # The fast path must not bypass recomputed repair/import plans.
        # Admit historical replay only when its original exact addition is
        # independently recoverable and matches the current candidate.
        historical = re.fullmatch(r"bot/gaslux-reuse-pr-([1-9][0-9]*)-([0-9a-f]{40})-([0-9a-f]{40})", branch)
        if historical is None or _source_pr_rejected(branch):
            return None
    head = pr["head"]["sha"]
    parents = [p["sha"] for p in api("GET", f"/git/commits/{head}")["parents"]]
    if parents != [base] or (historical and historical[3] != base):
        return None
    changes = delta(live, tree(head))
    if (not historical and changes == {LAB_WORKFLOW: ("100644", "blob", LAB_AFTER)}
            and live.get(LAB_WORKFLOW) == ("100644", "blob", LAB_BEFORE)
            and all(live.get(path) == ("100644", "blob", sha) for path, sha in LAB_DEPENDENCIES.items())):
        return "compact-lab"
    fixture = offline_fixture(changes)
    if (not fixture or any(path in live for path in changes)
            or any(entry is None or entry[:2] != ("100644", "blob") for entry in changes.values())):
        return None
    if historical:
        source_number, source_head = int(historical[1]), historical[2]
        source = api("GET", f"/pulls/{source_number}", cache=False)
        if (not same_repo(source) or source["head"]["sha"] != source_head
                or (source.get("user") or {}).get("id") not in MAINTAINER_IDS
                or not additional_unobstructed(source)):
            return None
        # Reconstruct the historical source independently on the current
        # exact dev tree. Never trust a Factory claim or a filtered patch.
        inventory = [row for row in pull_requests() if same_repo(row)]
        status, checked = exact_historical_source(source, base, inventory=inventory, live=live)
        if (status != "source_verified" or checked is None
                or checked[2].get("LICENSE") != live.get("LICENSE")
                or any(path in checked[2] for path in changes)
                or historical_pending_delta(checked[2], checked[3], live) != changes):
            return None
    try:
        sources = _fetch_blob_map(changes)
        tool = next(path for path in changes if path != fixture)
        if all(resolver.is_allowed_path(path) and offline_python(path, raw, tool)
               for path, raw in sources.items()):
            # The existing exact-head CI verifier also requires actual test
            # execution; unregistered historical fixtures fail closed.
            return "offline-diagnostic"
    except (ValueError, KeyError, TypeError, OSError, SyntaxError, RecursionError):
        return None
    return None


def additional_unobstructed(pr):
    """Respect explicit holds even on non-Publisher PRs."""
    for route in (f"/issues/{pr['number']}/comments?per_page=100",
                  f"/pulls/{pr['number']}/comments?per_page=100"):
        comments = api("GET", route, cache=False)
        if not isinstance(comments, list) or len(comments) >= 100 or any(
            _has_blocking_marker(row.get("body")) for row in comments
        ):
            return False
    return True


GENERAL_PYTHON_FORBIDDEN_IMPORTS = frozenset({
    "subprocess", "os", "ctypes", "winreg", "socket", "urllib", "http",
    "requests", "shutil", "tempfile", "ftplib", "ssl", "multiprocessing",
    "signal", "pty", "fcntl", "resource", "importlib", "runpy", "code",
})
GENERAL_PYTHON_FORBIDDEN_CALLS = frozenset({"eval", "exec", "__import__", "compile", "open"})


def general_python_scope(changes, sources):
    """Strict read-only AST/path check for multi-file Python/test generated PRs."""
    if not changes or not sources or set(changes) != set(sources):
        return False
    has_test = False
    has_product = False
    for path, entry in changes.items():
        if entry is None or entry[:2] != ("100644", "blob"):
            return False
        if not resolver.is_allowed_path(path) or not path.endswith(".py"):
            return False
        if path.startswith("auto_tests/tests/test_"):
            has_test = True
        elif path.startswith("assets/live/gaslux_"):
            has_product = True
        else:
            return False
        raw = sources[path]
        if not isinstance(raw, (bytes, bytearray)) or not raw or len(raw) > 131072 or b"\x00" in raw:
            return False
        try:
            text = raw.decode("utf-8")
            tree_ast = ast.parse(text, filename=path)
        except (UnicodeDecodeError, SyntaxError):
            return False
        for node in ast.walk(tree_ast):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    root = alias.name.split(".", 1)[0]
                    if root in GENERAL_PYTHON_FORBIDDEN_IMPORTS:
                        return False
            elif isinstance(node, ast.ImportFrom) and node.module:
                root = node.module.split(".", 1)[0]
                if root in GENERAL_PYTHON_FORBIDDEN_IMPORTS:
                    return False
            elif isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name) and node.func.id in GENERAL_PYTHON_FORBIDDEN_CALLS:
                    return False
            elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                if "/dev/" in node.value:
                    return False
    return has_test and has_product


def review_generated_candidate(reviewer):
    """Review independently under the Safety App without executing candidate code."""
    if str(reviewer) != os.getenv("GASLUX_SAFETY_REVIEWER_ID") or reviewer == PUBLISHER_ID:
        raise ValueError("Safety credential identity mismatch")
    base = current_base()
    live = tree(base)
    for candidate in sorted(pull_requests("dev"), key=lambda pr: pr["number"]):
        generated = validate_published_gen_pr(candidate, base, live)
        extra = None if generated else additional_candidate(candidate, base, live)
        if not generated and not extra:
            continue
        number = candidate["number"]
        head = candidate["head"]["sha"]
        changes = delta(live, tree(head))
        q4os = os.getenv("GASLUX_Q4OS_SAFETY_RECEIPT") == f"{number}:{base}:{head}"
        row = functional.task_for_id(candidate["head"]["ref"].removeprefix(GEN_PREFIX))
        registered = bool(row and os.getenv("GASLUX_FUNCTIONAL_SAFETY_RECEIPT") ==
                          f"{row['task']}:{number}:{base}:{head}")
        if registered and not registered_scope(row, _fetch_blob_map(changes), live):
            continue
        general_python = False
        if not q4os and not registered and not extra:
            fixture = offline_fixture(changes)
            if fixture and not any(path in live for path in changes):
                sources = _fetch_blob_map(changes)
                tool = next(path for path in changes if path != fixture)
                if not all(offline_python(path, raw, tool) for path, raw in sources.items()):
                    continue
            else:
                if not all(
                    entry is not None
                    and entry[:2] == ("100644", "blob")
                    and resolver.is_allowed_path(path)
                    and path.endswith(".py")
                    and (path.startswith("auto_tests/tests/test_") or path.startswith("assets/live/gaslux_"))
                    for path, entry in changes.items()
                ):
                    continue
                sources = _fetch_blob_map(changes)
                if not general_python_scope(changes, sources):
                    continue
                general_python = True
        if (ci_state(candidate, lab=True) if extra == "compact-lab" else ci_state(candidate)) != "passed":
            continue
        fresh = api("GET", f"/pulls/{number}", cache=False)
        if (fresh["state"] != "open" or fresh["draft"] or not (additional_actor(fresh) if extra else publisher_created(fresh))
                or not same_repo(fresh) or fresh["head"]["sha"] != head
                or fresh["base"]["ref"] != "dev" or fresh["base"]["sha"] != base
                or current_base() != base):
            continue
        if extra and (additional_candidate(fresh, base, live) != extra or not additional_unobstructed(fresh)):
            continue
        reviews = api("GET", f"/pulls/{number}/reviews?per_page=100", cache=False)
        if not isinstance(reviews, list) or len(reviews) >= 100 or any(
            row["state"] == "CHANGES_REQUESTED"
            or ((row.get("user") or {}).get("id") == reviewer and row["state"] != "COMMENTED")
            for row in reviews
        ):
            continue
        receipt = api("POST", f"/pulls/{number}/reviews", {
            "commit_id": head, "event": "APPROVE",
            "body": ("Independent Safety verified the reviewed non-writer lab transition, exact dependencies, required CI and real quota/restoration evidence. Windows media remains blocked; no guest authority."
                     if extra == "compact-lab" else "Independent Safety verified exact-parent offline diagnostic scope and executed CI tests."
                     if extra else "Independent Safety verified trusted CI and the isolated Q4OS preflight contract."
                     if q4os else "Independent Safety verified trusted CI and the isolated six-distribution metadata contract."
                     if registered else "Independent Safety verified trusted CI and the read-only multi-file Python/test scope."
                     if general_python else "Independent Safety verified trusted CI and the read-only diagnostic scope."),
        })
        if (receipt.get("state") != "APPROVED" or receipt.get("commit_id") != head
                or (receipt.get("user") or {}).get("id") != reviewer):
            raise RuntimeError("GitHub did not confirm the exact Safety review")
        report(status="safety_approved", pr=number, head=head, review=receipt.get("id"))
        return


def integrate(pr, base, *, extra=None):
    if extra:
        if additional_candidate(pr, base, tree(base)) != extra or not additional_unobstructed(pr):
            return False
    elif not publisher_created(pr):
        return False
    verdict = ci_state(pr, lab=True) if extra == "compact-lab" else ci_state(pr)
    if verdict != "passed":
        report(status=verdict, pr=pr["number"], head=pr["head"]["sha"])
        return False

    head = pr["head"]["sha"]
    pr = api("GET", f"/pulls/{pr['number']}")
    if pr["head"]["sha"] != head:
        return False
    if not (additional_actor(pr) if extra else publisher_created(pr)) or not same_repo(pr) or pr["state"] != "open" or pr["draft"] or pr["base"]["ref"] != "dev":
        return False
    if pr["base"]["sha"] != base or current_base() != base:
        return False
    if extra and (additional_candidate(pr, base, tree(base)) != extra or not additional_unobstructed(pr)):
        return False
    if pr["mergeable_state"] != "clean" or (ci_state(pr, lab=True) if extra == "compact-lab" else ci_state(pr)) != "passed":
        return False
    if not policy_ready():
        return False
    if not safety_approved(pr):
        report(status="waiting_for_independent_safety", pr=pr["number"], head=head)
        return False
    result = api("PUT", f"/pulls/{pr['number']}/merge", {"sha": head, "merge_method": "merge"})
    if not result["merged"]:
        raise RuntimeError(f"GitHub rejected merge of #{pr['number']}")
    report(status="merged", pr=pr["number"], head=head, base=base, merge=result["sha"])
    return True


APP_STATUS_ACTORS = {
    "gaslux-dev/owner-v1": (361556198, "gaslux-independent-owner[bot]"),
    "gaslux-dev/safety-v1": (361554749, "gaslux-independent-safety[bot]"),
}


def app_status_approved(pr, base):
    """Require both authentic effective App status receipts bound to this PR and base."""
    head = pr["head"]["sha"]
    number = pr["number"]
    summary = api("GET", f"/commits/{head}/status?per_page=100")
    history = api("GET", f"/commits/{head}/statuses?per_page=100")
    if not isinstance(summary, dict) or not isinstance(history, list):
        return False
    rows = summary.get("statuses")
    if not isinstance(rows, list):
        return False
    by_id = {
        item.get("id"): item
        for item in history
        if isinstance(item, dict) and type(item.get("id")) is int
    }
    matched = set()
    for row in rows:
        if not isinstance(row, dict):
            continue
        ctx = row.get("context")
        if ctx not in APP_STATUS_ACTORS:
            continue
        expected_id, expected_login = APP_STATUS_ACTORS[ctx]
        detail = by_id.get(row.get("id"))
        if not isinstance(detail, dict):
            return False
        creator = detail.get("creator") or {}
        desc = str(row.get("description") or "")
        if (
            row.get("state") != "success"
            or detail.get("state") != "success"
            or creator.get("id") != expected_id
            or creator.get("login") != expected_login
            or creator.get("type") != "Bot"
            or f"PR={number} " not in desc
            or f"base={base}" not in desc
        ):
            return False
        matched.add(ctx)
    return matched == set(APP_STATUS_ACTORS)


STALE_BOT_TEST_RE = re.compile(r"\Abot/gaslux-(?:test|pins)-[a-z0-9]+-([0-9a-f]{12})\Z")
FORBIDDEN_PRODUCT_PATCH_RE = re.compile(
    r"\b(?:subprocess|os\.system|os\.popen|os\.remove|os\.unlink|os\.replace|os\.rename|shutil|"
    r"diskpart|bcdedit|efibootmgr|mkfs|fdisk|parted|sgdisk|open\s*\()\b|/dev/"
)


def supervised_automerge_files_ok(pr, files):
    """Allow auto_tests/**/*.py for bot/gaslux-test-* and read-only assets/live/*.py for bot/gaslux-pins-*."""
    ref = str((pr.get("head") or {}).get("ref") or "")
    if not isinstance(files, list) or not (1 <= len(files) <= 20):
        return False
    if ref.startswith("bot/gaslux-test-"):
        return all(
            isinstance(f, dict)
            and str(f.get("filename", "")).startswith("auto_tests/")
            and str(f.get("filename", "")).endswith(".py")
            for f in files
        )
    if ref.startswith("bot/gaslux-pins-") and len(files) <= 5:
        for f in files:
            if not isinstance(f, dict):
                return False
            name = str(f.get("filename", ""))
            if not (name.startswith("assets/live/") and name.endswith(".py") and "/" not in name[len("assets/live/"):]):
                return False
            patch = f.get("patch")
            if not isinstance(patch, str) or not patch:
                return False
            added = "\n".join(
                line[1:] for line in patch.splitlines()
                if line.startswith("+") and not line.startswith("+++")
            )
            if FORBIDDEN_PRODUCT_PATCH_RE.search(added):
                return False
        return True
    return False


def integrate_app_approved_test_pr(pr, base):
    """Auto-merge a confined test-only or read-only-product Publisher PR on exact dev with CI and both App approvals."""
    if not publisher_created(pr) or not same_repo(pr):
        return False
    if pr.get("state") != "open" or (pr.get("base") or {}).get("ref") != "dev":
        return False
    if pr["base"].get("sha") != base or current_base() != base:
        return False
    files = api("GET", f"/pulls/{pr['number']}/files?per_page=100")
    if not supervised_automerge_files_ok(pr, files):
        return False
    if ci_state(pr) != "passed" or not policy_ready():
        return False
    if not app_status_approved(pr, base):
        return False
    head = pr["head"]["sha"]
    pr = api("GET", f"/pulls/{pr['number']}")
    if (
        not publisher_created(pr)
        or not same_repo(pr)
        or pr.get("state") != "open"
        or pr["base"].get("ref") != "dev"
        or pr["base"].get("sha") != base
        or pr["head"].get("sha") != head
        or current_base() != base
        or ci_state(pr) != "passed"
        or not app_status_approved(pr, base)
    ):
        return False
    if pr.get("draft") is True:
        subprocess.run(
            ["gh", "pr", "ready", str(pr["number"]), "--repo", REPO],
            check=True,
            timeout=60,
        )
        pr = api("GET", f"/pulls/{pr['number']}")
    if pr.get("draft") is True or pr.get("mergeable_state") != "clean" or pr["head"].get("sha") != head:
        return False
    result = api("PUT", f"/pulls/{pr['number']}/merge", {"sha": head, "merge_method": "merge"})
    if not result.get("merged"):
        raise RuntimeError(f"GitHub rejected merge of #{pr['number']}")
    report(status="merged_app_approved_test", pr=pr["number"], head=head, base=base, merge=result["sha"])
    return True


def close_stale_bot_test_prs(prs, base):
    """Close open bot/gaslux-test-* and bot/gaslux-pins-* PRs whose pinned base no longer matches dev."""
    closed = []
    for pr in prs:
        if not publisher_created(pr) or not same_repo(pr) or pr.get("state") != "open":
            continue
        if (pr.get("base") or {}).get("ref") != "dev":
            continue
        ref = str((pr.get("head") or {}).get("ref") or "")
        match = STALE_BOT_TEST_RE.fullmatch(ref)
        if not match:
            continue
        pinned = match.group(1)
        if pinned == base[:12] and pr["base"].get("sha") == base:
            continue
        number = pr["number"]
        api("POST", f"/issues/{number}/comments", {
            "body": (
                f"Closing as stale: branch `{ref}` is pinned to base `{pinned}` "
                f"which no longer matches current `dev` (`{base[:12]}`). "
                "Branch preserved for traceability; Factory will regenerate cleanly."
            )
        })
        api("PATCH", f"/pulls/{number}", {"state": "closed"})
        report(status="stale_bot_test_closed", pr=number, ref=ref, pinned_base=pinned, base=base)
        closed.append(number)
    return closed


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
        if not branch.startswith((PREFIX, ci_repair.REPAIR_PREFIX, upstream_importer.IMPORT_PREFIX, GEN_PREFIX)):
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
        if not publisher_created(pr) or not branch.startswith((PREFIX, upstream_importer.IMPORT_PREFIX, GEN_PREFIX)):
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


DEFAULT_INFERENCE_ENDPOINT = "http://127.0.0.1:11434"
_UI_EXCLUDE_RE = re.compile(r"(?:^|/)(?:gui|gtk|qt|qml|ui_|mainform|po|locale)(?:/|_|\.)", re.I)


def _inference_endpoint(endpoint=None):
    raw = (endpoint if endpoint is not None else os.getenv("GASLUX_INFERENCE_ENDPOINT", DEFAULT_INFERENCE_ENDPOINT)).strip()
    if not raw:
        return None
    parsed = urlparse(raw)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return None
    return raw.rstrip("/")


def inference_available(endpoint=None):
    """Probe the live inference engine (/api/tags or /v1/models) and verify at least one model is ready."""
    base_url = _inference_endpoint(endpoint)
    if not base_url:
        return False
    opener = build_opener(ProxyHandler({}))
    for route, key in (("/api/tags", "models"), ("/v1/models", "data")):
        try:
            with opener.open(Request(base_url + route, headers={"Accept": "application/json"}), timeout=5) as resp:
                if resp.status != 200:
                    continue
                payload = json.loads(resp.read(262_144))
                items = payload.get(key)
                if isinstance(items, list) and len(items) > 0:
                    return True
        except (OSError, ValueError, HTTPError):
            continue
    return False


def discover_functional_gaps(live, *, fetch_live_bytes=None):
    """Dynamically discover unaddressed functional gaps in the live dev tree without hardcoded recipes."""
    gaps = []
    # 1. Missing distro/storage capabilities across the six target distributions
    capability_probes = (
        ("hop-shrink-integration", ["mint", "zorin", "cachyos", "popos", "q4os", "bazzite"],
         "assets/live/gaslux_hop_shrink_adapter.py", "assets/live/gaslux_backend_provisioning.py", "shrink"),
        ("cachyos-archiso-integration", ["cachyos"],
         "assets/live/gaslux_cachyos_archiso_adapter.py", "assets/live/gaslux_cachyos_preflight.py", "archiso"),
        ("q4os-calamares-integration", ["q4os"],
         "assets/live/gaslux_q4os_calamares_adapter.py", "assets/live/gaslux_q4os_preflight.py", "calamares"),
        ("mint-live-installer-integration", ["mint"],
         "assets/live/gaslux_mint_live_adapter.py", "assets/live/gaslux_distribution_capabilities.py", "live-installer"),
        ("zorin-live-installer-integration", ["zorin"],
         "assets/live/gaslux_zorin_live_adapter.py", "assets/live/gaslux_distribution_capabilities.py", "zorin"),
        ("popos-boot-integration", ["popos"],
         "assets/live/gaslux_popos_boot_adapter.py", "assets/live/gaslux_popos_distinst_adapter.py", "systemd-boot"),
        ("bazzite-rollback-integration", ["bazzite"],
         "assets/live/gaslux_bazzite_rollback_adapter.py", "assets/live/gaslux_bazzite_bootc_adapter.py", "bootc"),
        ("hop-installer-integration", ["mint", "zorin", "cachyos", "popos", "q4os", "bazzite"],
         "assets/live/gaslux_hop_installer_adapter.py", "assets/live/gaslux_hop_shrink_adapter.py", "hop"),
        ("observer-collector-integration", ["mint", "zorin", "cachyos", "popos", "q4os", "bazzite"],
         "assets/live/gaslux_observer_collector_adapter.py", "assets/live/gaslux_distribution_capabilities.py", "observer"),
    )
    for gap_id, roles, expected_mod, consumer_path, keyword in capability_probes:
        if expected_mod not in live:
            gaps.append({
                "id": gap_id,
                "kind": "missing_distro_capability",
                "roles": roles,
                "target_path": consumer_path if consumer_path in live else expected_mod,
                "expected_module": expected_mod,
                "test_path": f"auto_tests/tests/test_{expected_mod.removeprefix('assets/live/gaslux_')}",
                "keyword": keyword,
            })
    # 2. Any live Python product module missing a matching behavioral test
    for path in sorted(live):
        if path.startswith("assets/live/gaslux_") and path.endswith(".py"):
            stem = path.removeprefix("assets/live/gaslux_").removesuffix(".py")
            test_path = f"auto_tests/tests/test_{stem}.py"
            if test_path not in live:
                gaps.append({
                    "id": f"test-gap-{stem}".replace("_", "-"),
                    "kind": "missing_behavioral_test",
                    "roles": ["mint", "zorin", "cachyos", "popos", "q4os", "bazzite"],
                    "target_path": path,
                    "test_path": test_path,
                    "keyword": stem.replace("_", " "),
                })
    return gaps


def search_upstream_for_gap(gap, sources, *, get):
    """Search configured upstream/fork repositories for a license-verified source matching the gap."""
    roles = set(gap.get("roles", ()))
    keyword = str(gap.get("keyword", "")).casefold()
    ranked = sorted(
        sources,
        key=lambda s: (len(roles & set(s.get("roles", ()))) == 0,
                       bool(keyword and keyword not in s["repository"].casefold()),
                       s["repository"].casefold()),
    )
    for src in ranked:
        if not (roles & set(src.get("roles", ()))):
            continue
        repo, sha = src["repository"], src["sha"]
        try:
            lic = upstream_importer.verify_repo_license(repo, sha, get=get)
            tree_resp = get(repo, f"/git/trees/{sha}?recursive=1")
            if tree_resp.get("truncated"):
                continue
            if lic is None and not any(
                item.get("path", "").startswith("LICENSES/GPL-3.0-")
                for item in tree_resp.get("tree", [])
            ):
                continue
        except (HTTPError, OSError, ValueError):
            continue
        def source_rank(row):
            path = row.get("path", "").casefold()
            # Prefer relevant runtime files over repository-name matches, then
            # complete small sources over arbitrary truncated build scripts.
            runtime = path.startswith(("src/modules/", "engine/", "assets/live/", "installer/"))
            size = row.get("size", 6001)
            preferred = (gap.get("id") == "q4os-calamares-integration"
                         and repo.casefold() == "calamares/calamares"
                         and path == "src/modules/bootloader/main.py")
            return (not preferred, keyword not in path, not runtime, size > 6000, path)

        for item in sorted(tree_resp.get("tree", []), key=source_rank):
            if item.get("type") != "blob" or item.get("mode") != "100644":
                continue
            src_path = item.get("path", "")
            segments = src_path.casefold().split("/")
            if any(part in {"ci", ".github", "test", "tests", "docs", "locale", "build", "vm"}
                   for part in segments[:-1]):
                continue
            if repo.casefold() in {"arjun-ingole/hop", "leon-swains/hop"} and upstream_importer.HOP_FORBIDDEN_RE.search(src_path):
                continue
            if _UI_EXCLUDE_RE.search(src_path):
                continue
            if not src_path.endswith((".py", ".sh", ".ps1", ".psm1", ".rs")):
                continue
            if keyword and keyword not in src_path.casefold() and keyword not in repo.casefold():
                continue
            try:
                raw = upstream_importer._fetch_verified_blob(repo, sha, src_path, get=get)
            except (HTTPError, OSError, ValueError):
                continue
            if raw:
                selected_license = lic
                if selected_license is None:
                    try:
                        selected_license = upstream_importer.verify_reuse_file_license(
                            repo, sha, src_path, raw, tree_resp, get=get)
                    except (HTTPError, OSError, ValueError):
                        continue
                if selected_license is not None:
                    return {"repository": repo, "commit": sha, "license": selected_license,
                            "path": src_path, "bytes": raw[:6000]}
    return None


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
        if byte_updates(updates, live) == delta(live, tree(sha)):
            report(status="backlog_repair_no_effect", pr=number, head=sha, base=base)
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

def _fetch_live_bytes_fn(live):
    def fetch_live_bytes(path):
        entry = live.get(path)
        if not _is_blob_ref(entry):
            return None
        return blob_bytes(entry[2], api("GET", f"/git/blobs/{entry[2]}"))
    return fetch_live_bytes


@lru_cache(maxsize=64)
def _upstream_get(repo_name, route):
    reuse = upstream_importer.reuse
    if not reuse.REPOSITORY.fullmatch(repo_name) or (route and not route.startswith("/")):
        raise ValueError("Invalid upstream route")
    token = os.getenv("GASLUX_DEV_READ_TOKEN") or os.getenv("GH_TOKEN")
    if not token:
        return reuse.public_get(repo_name, route, use_proxy=True)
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
    opener = build_opener(reuse.NoRedirect())
    try:
        with opener.open(req, timeout=15) as resp:
            raw = resp.read(reuse.MAX_RESPONSE + 1)
    except HTTPError as error:
        if error.code not in (401, 403, 404):
            raise
        return reuse.public_get(repo_name, route, use_proxy=True)
    if len(raw) > reuse.MAX_RESPONSE:
        raise ValueError("Oversized upstream response")
    return json.loads(raw)


def generation_format(task_id):
    # One reviewed namespace migration for candidates generated before cloud/local
    # validation parity. Existing v1 refs remain immutable and cannot block v2.
    return "ruff-contract-v2" if task_id in functional.SPECS else GEN_FORMAT


def build_generated_plan(gap, base, upstream, updates, live, *, fetch_live_bytes, get, witness):
    updates = dict(updates)
    if upstream and gap["kind"] == "missing_distro_capability":
        notice = upstream_importer.license_notice(upstream["repository"], upstream["commit"],
                                                 upstream["license"], updates, get=get, require_file_spdx=False)
        if notice is None:
            return None
        notice_path, notice_bytes = notice
        if notice_path in live and fetch_live_bytes(notice_path) != notice_bytes:
            return None
        updates[notice_path] = notice_bytes
    row = functional.SPECS.get(gap["id"])
    if row and not registered_scope(row, updates, live):
        return None
    bound = bind_generated_updates(updates, live)
    if bound is None:
        return None
    source_sha = upstream["commit"] if upstream and gap["kind"] == "missing_distro_capability" else base
    commit_type = "feat" if gap["kind"] == "missing_distro_capability" else "test"
    return {
        "task_id": f"{gap['id']}-{generation_format(gap['id'])}-{source_sha[:12]}", "source_sha": source_sha, "updates_bytes": bound,
        "prefix": GEN_PREFIX, "commit_msg": f"{commit_type}(autonomy): {gap['id']} via OpenCode",
        "title": f"dev: {gap['id']} via OpenCode",
        "body": (f"OpenCode {witness['opencode_version']} used `{witness['provider']}/{witness['model']}` "
                 f"on `dev@{base}`. Isolated development and independent validation passed "
                 f"{witness['cases']} behavioral tests on revision `{witness['tested_sha256']}`."
                 + (f"\n\nUpstream `{upstream['repository']}@{upstream['commit']}` ({upstream['license']['spdx']})."
                    if upstream else "")),
    }


MAX_GENERATION_LANES = 3


def select_generation_lanes(gaps, *, published, run_number):
    """Bound independent lanes; reserve cloud quota to the first lane only."""
    if not gaps:
        return []
    offset = int(run_number) % len(gaps) if run_number.isdecimal() else 0
    rotated = gaps[offset:] + gaps[:offset]
    lanes = []
    used_paths = set()
    for gap in rotated:
        task_id = gap["id"]
        if not re.fullmatch(r"[a-z0-9-]{1,128}", task_id) or published(task_id):
            continue
        paths = {gap[key] for key in ("target_path", "test_path", "expected_module") if gap.get(key)}
        if not paths or used_paths & paths or any(lane["gap"] == task_id for lane in lanes):
            continue
        lanes.append({"gap": task_id, "lane": len(lanes), "cloud": not lanes})
        used_paths.update(paths)
        if len(lanes) == MAX_GENERATION_LANES:
            break
    return lanes


INVESTIGATION_DIAGNOSES = {
    "missing_import": "TEST_IMPORT",
    "syntax": "TEST_SYNTAX",
    "assertion": "TEST_ASSERTION",
    "unclassified": "TEST_UNCLASSIFIED",
}


def parse_backlog_investigation(raw, base):
    """Controller-defined metadata only, never raw logs or instructions."""
    if not raw or len(raw) > 2048:
        return None
    try:
        row = json.loads(raw)
    except (ValueError, TypeError, RecursionError):
        return None
    if (type(row) is not dict or set(row) != {"pr", "head", "base", "gap", "branch", "diagnosis"}
            or type(row["pr"]) is not int or row["pr"] <= 0
            or row["base"] != base or type(row["head"]) is not str or not SHA.fullmatch(row["head"])
            or type(row["gap"]) is not str or row["gap"] not in functional.SPECS
            or type(row["diagnosis"]) is not str or row["diagnosis"] not in INVESTIGATION_DIAGNOSES
            or type(row["branch"]) is not str
            or not re.fullmatch(r"bot/gaslux-gen-[a-z0-9-]{1,180}", row["branch"])
            or not row["branch"].startswith(GEN_PREFIX + row["gap"] + "-")):
        return None
    return row


def select_backlog_investigation(prs, base, live):
    """Route at most one exact registered failed candidate to isolated tests."""
    candidates = [p for p in prs if publisher_created(p)
                  and any(p["head"]["ref"].startswith(GEN_PREFIX + task + "-")
                          for task in functional.SPECS)]
    for pr in backlog_batch(candidates):
        try:
            current = api("GET", f"/pulls/{pr['number']}", cache=False)
            branch, head = current["head"]["ref"], current["head"]["sha"]
            row = functional.task_for_id(branch.removeprefix(GEN_PREFIX))
            if (row is None or current["state"] != "open" or current.get("draft") is not False
                    or not same_repo(current) or not publisher_created(current)
                    or current["base"]["ref"] != "dev" or current["base"]["sha"] != base
                    or head != pr["head"]["sha"] or not validate_published_gen_pr(current, base, live)
                    or any(_has_blocking_marker(v) for v in (branch, current.get("title"), current.get("body")))
                    or not additional_unobstructed(current)):
                continue
            reviews = api("GET", f"/pulls/{pr['number']}/reviews?per_page=100", cache=False)
            if reviews != []:
                continue
            failures = []
            if ci_state(current, failures) != "failed" or not failures:
                continue
            _, logs = repair_annotations(failures)
            diagnosis = backlog_failure_category(logs)
            target = {"pr": current["number"], "head": head, "base": base,
                      "gap": row["task"], "branch": branch, "diagnosis": diagnosis}
            if parse_backlog_investigation(json.dumps(target), base):
                report(status="backlog_investigation_routed", **target)
                return target
        except (RuntimeError, ValueError, OSError, KeyError, TypeError):
            report(status="backlog_investigation_unavailable", pr=pr["number"], head=pr["head"]["sha"])
    return None


def generation_matrix():
    """Plan after integration, using the exact current dev tree and no write credentials."""
    base = current_base()
    if not SHA.fullmatch(base):
        raise ValueError("Invalid generation base")
    gaps = discover_functional_gaps(tree(base))
    # Bound API probes, including scans of orphan refs, per planning run.
    checked = 0

    def published(task_id):
        nonlocal checked
        if checked >= 12:
            return True
        checked += 1
        refs = api("GET", f"/git/matching-refs/heads/{GEN_PREFIX}{task_id}-{generation_format(task_id)}-",
                   cache=False)
        return any(row["ref"].endswith("-" + base) for row in refs)

    if os.getenv("GASLUX_BACKLOG_OPEN") == "true":
        target = parse_backlog_investigation(os.getenv("GASLUX_BACKLOG_INVESTIGATION", ""), base)
        if target and any(gap["id"] == target["gap"] for gap in gaps):
            lanes = [{"gap": target["gap"], "lane": 0, "cloud": False,
                      "investigation": json.dumps(target, separators=(",", ":"))}]
        elif os.getenv("GASLUX_BACKLOG_ALL_BLOCKED") == "true" and not os.getenv("GASLUX_BACKLOG_INVESTIGATION"):
            lanes = select_generation_lanes(gaps, published=published,
                                            run_number=os.getenv("GITHUB_RUN_NUMBER", "0"))
        else:
            lanes = []
    else:
        lanes = select_generation_lanes(gaps, published=published,
                                        run_number=os.getenv("GITHUB_RUN_NUMBER", "0"))
    matrix = {"include": lanes or [{"gap": "", "lane": 0, "cloud": False}]}
    report(status="generation_matrix", base=base, lanes=lanes)
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as out:
        out.write(f"base={base}\n")
        out.write(f"has_work={'true' if lanes else 'false'}\n")
        out.write("matrix=" + json.dumps(matrix, separators=(",", ":")) + "\n")


def generation_artifacts(directory):
    """Only the fixed bounded lane artifact paths, in deterministic priority order."""
    root = Path(directory)
    if root.is_symlink() or not root.is_dir():
        return []
    paths = []
    for lane in range(MAX_GENERATION_LANES):
        parent = root / f"gaslux-dev-general-candidate-{lane}"
        path = parent / "gen-candidate.json"
        if parent.is_symlink() or path.is_symlink() or not path.is_file():
            continue
        if path.stat().st_size <= 4 * 1024 * 1024:
            paths.append(path)
    return paths


def generate_candidate_artifact(output_path, *, binary, repo, mode, evidence, ripgrep=None, selected_gap=None,
                                probe=False, expected_base=None):
    """Stage exact-dev, isolated OpenCode output for the existing Factory."""
    import gaslux_opencode_dev_generator as generator
    import gaslux_opencode_providers as providers

    started = time.monotonic()
    base = current_base()
    if expected_base and (not SHA.fullmatch(expected_base) or expected_base != base):
        raise ValueError("Generation base changed after planning")
    live = tree(base)
    fetch_live_bytes = _fetch_live_bytes_fn(live)
    gaps = discover_functional_gaps(live, fetch_live_bytes=fetch_live_bytes)
    payload = {"schema": "gaslux-gen-candidate-v1", "base": base, "status": "idle"}
    receipt = {"base": base, "mode": mode, "tasks": [], "status": "idle"}
    investigation = None
    original = None
    requested = os.getenv("GASLUX_BACKLOG_INVESTIGATION", "")
    if requested:
        target = parse_backlog_investigation(requested, base)
        if (target is None or probe or mode != "local" or target["gap"] != selected_gap
                or api("GET", "/git/ref/heads/" + target["branch"], cache=False)["object"]["sha"] != target["head"]
                or not generated_commit_scope(target["branch"], target["head"], base, live)):
            raise ValueError("Backlog investigation identity or scope rejected")
        row = functional.SPECS[target["gap"]]
        original = _fetch_blob_map(delta(live, tree(target["head"])))
        investigation = {"seeds": {path: original[path].decode("utf-8")
                                    for path in (row["adapter"], row["consumer"])},
                         "diagnosis": INVESTIGATION_DIAGNOSES[target["diagnosis"]]}
        receipt["investigation"] = target
        payload = {"schema": "gaslux-backlog-investigation-v1", "base": base,
                   "status": "idle", "target": target}
    if selected_gap:
        gaps = [gap for gap in gaps if gap["id"] == selected_gap]
    if probe:
        gaps = gaps[:1]
    elif gaps and os.getenv("GITHUB_EVENT_NAME") in {"schedule", "workflow_dispatch"}:
        run = os.getenv("GITHUB_RUN_NUMBER", "0")
        offset = int(run) % len(gaps) if run.isdecimal() else 0
        gaps = gaps[offset:] + gaps[:offset]
    if mode == "local" and not probe:
        # Prefer incomplete tasks with controller-accepted intermediate bytes.
        # This is only ordering; the generator independently revalidates the
        # exact binding and oracle before accepting any restored cache.
        cache = os.getenv("GASLUX_CHECKPOINT_DIR")
        if cache:
            def cache_rank(gap):
                task_id = gap["id"]
                if task_id not in functional.SPECS:
                    return 0
                root = Path(cache)
                return sum((root / (task_id + "-stage-%d.json" % stage)).is_file()
                           and not (root / (task_id + "-stage-%d.json" % stage)).is_symlink()
                           for stage in (1, 2))
            gaps.sort(key=cache_rank, reverse=True)
    router = providers.Router(providers.routes(mode))
    receipt["eligible_routes"] = [f"{route.provider}/{route.model}" for route in router.candidates]
    try_local = bool(gaps and not any(router.available()))
    if gaps and router.candidates and (mode != "local" or inference_available(DEFAULT_INFERENCE_ENDPOINT)):
        for gap in gaps[:3]:
            observation = {"id": gap["id"], "attempts": []}
            receipt["tasks"].append(observation)
            try:
                if not probe and investigation is None:
                    refs = api("GET", f"/git/matching-refs/heads/{GEN_PREFIX}{gap['id']}-{generation_format(gap['id'])}-", cache=False)
                    if any(row["ref"].endswith("-" + base) for row in refs):
                        observation["status"] = "already_published_on_base"
                        continue
                upstream = None
                notice_get = _upstream_get
                if gap["kind"] == "missing_distro_capability" and investigation is None:
                    if gap["id"] == "q4os-calamares-integration":
                        try:
                            upstream, notice_get = upstream_importer.pinned_q4os_evidence(configured_sources())
                        except (OSError, ValueError):
                            observation["status"] = "pinned_upstream_rejected"
                            continue
                    elif gap["id"] == "mint-live-installer-integration":
                        try:
                            upstream, notice_get = upstream_importer.pinned_mint_evidence(configured_sources())
                        except (OSError, ValueError):
                            observation["status"] = "pinned_upstream_rejected"
                            continue
                    else:
                        upstream = search_upstream_for_gap(gap, configured_sources(), get=_upstream_get)
                    if upstream is None:
                        observation["upstream_status"] = "none_found_proceeding_from_live_repo"
                    else:
                        observation["upstream"] = {
                            "repository": upstream["repository"], "commit": upstream["commit"],
                            "path": upstream["path"], "spdx": upstream["license"]["spdx"],
                            "origin": upstream.get("evidence_origin", "live_verified"),
                        }
                accepted, observation["attempts"] = generator.generate(
                    binary, ripgrep, repo, base, gap, upstream, router, mode=mode, start_time=started, compare=probe,
                    **({"investigation": investigation} if investigation is not None else {}),
                )
                try_local |= any(row.get("failure_detail") not in {
                    "BWRAP_NAMESPACE_DENIED", "BWRAP_UNAVAILABLE", "BWRAP_OPTION_UNSUPPORTED",
                    "SKILL_RIPGREP_MISSING", "LANDLOCK_UNAVAILABLE",
                } for row in observation["attempts"])
                if accepted is None:
                    continue
                updates, witness = accepted
                if investigation is not None:
                    row = functional.SPECS[gap["id"]]
                    same_product = all(updates.get(path) == original[path] for path in
                                       (row["adapter"], row["consumer"]))
                    changed_test = updates.get(row["test"]) != original[row["test"]]
                    receipt["investigation_result"] = {
                        "same_product": same_product, "changed_test": changed_test,
                        "cases": witness["cases"], "publication_authorized": False,
                    }
                    payload["status"] = "proposal" if same_product and changed_test else "no_effect_or_scope_drift"
                    if payload["status"] == "proposal":
                        payload["test_path"] = row["test"]
                        payload["test_b64"] = base64.b64encode(updates[row["test"]]).decode("ascii")
                    break
                plan = build_generated_plan(gap, base, upstream, updates, live, fetch_live_bytes=fetch_live_bytes,
                                            get=notice_get, witness=witness)
                if plan is None:
                    observation["status"] = "generated_plan_rejected"
            except (HTTPError, OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as exc:
                observation["error"] = type(exc).__name__
                continue
            if plan is not None:
                payload = {
                    "schema": "gaslux-gen-candidate-v1",
                    "base": base,
                    "status": "ready",
                    "task_id": plan["task_id"],
                    "source_sha": plan["source_sha"],
                    "prefix": plan["prefix"],
                    "commit_msg": plan["commit_msg"],
                    "title": plan["title"],
                    "body": plan["body"],
                    "updates_b64": {
                        p: base64.b64encode(raw).decode("ascii")
                        for p, raw in sorted(plan["updates_bytes"].items())
                    },
                }
                break
    receipt["status"] = payload["status"]
    receipt["try_local"] = mode == "cloud" and try_local and (probe or payload["status"] != "ready")
    receipt["elapsed_seconds"] = round(time.monotonic() - started, 2)
    evidence.parent.mkdir(parents=True, exist_ok=True)
    evidence.write_text(json.dumps(receipt, sort_keys=True) + "\n", encoding="utf-8")
    report(status="general_opencode_evidence", **{k: v for k, v in receipt.items() if k != "status"})
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(payload, sort_keys=True), encoding="utf-8")
    report(status="general_candidate_artifact", base=base, candidate_status=payload["status"])
    return payload


def load_and_validate_candidate(candidate_path, base, live):
    """Statically re-validate a dev_generator artifact before authenticated publishing (no code execution)."""
    p = Path(candidate_path)
    if not p.is_file() or p.is_symlink():
        return None
    data = json.loads(p.read_text(encoding="utf-8"))
    if (
        type(data) is not dict
        or data.get("schema") != "gaslux-gen-candidate-v1"
        or data.get("status") != "ready"
        or data.get("base") != base
        or data.get("prefix") != GEN_PREFIX
        or not SHA.fullmatch(str(data.get("source_sha", "")))
        or not isinstance(data.get("updates_b64"), dict)
    ):
        return None
    raw_updates = {}
    for path, b64 in data["updates_b64"].items():
        if not isinstance(path, str) or not isinstance(b64, str) or not resolver.is_allowed_path(path):
            return None
        raw = base64.b64decode(b64, validate=True)
        resolver._validate_merged_bytes(path, raw)
        raw_updates[path] = raw
    row = functional.task_for_id(str(data["task_id"]))
    if row and not registered_scope(row, raw_updates, live):
        return None
    bound = bind_generated_updates(raw_updates, live)
    if bound is None:
        return None
    return {
        "task_id": str(data["task_id"]),
        "source_sha": data["source_sha"],
        "updates_bytes": bound,
        "prefix": GEN_PREFIX,
        "commit_msg": str(data["commit_msg"])[:120],
        "title": str(data["title"])[:160],
        "body": str(data["body"])[:4000],
    }


def validate_published_gen_pr(pr, base, live):
    """Validate an already-published bot/gaslux-gen- PR without running inference or Ollama."""
    if not publisher_created(pr) or not same_repo(pr):
        return False
    branch = (pr.get("head") or {}).get("ref", "")
    head = (pr.get("head") or {}).get("sha", "")
    if not branch.startswith(GEN_PREFIX) or not SHA.fullmatch(head):
        return False
    return generated_commit_scope(branch, head, base, live)


def generated_commit_scope(branch, head, base, live):
    if not branch.startswith(GEN_PREFIX) or not SHA.fullmatch(head):
        return False
    parents = api("GET", f"/git/commits/{head}")["parents"]
    parent_ids = [parent["sha"] for parent in parents]
    if parent_ids != [base]:
        return False
    return generated_tree_scope(branch, head, base, live)


def generated_tree_scope(branch, head, base, live):
    pr_delta = delta(tree(base), tree(head))
    if not pr_delta or any(entry is None for entry in pr_delta.values()):
        return False
    if any(not resolver.is_allowed_path(path) for path in pr_delta):
        return False
    try:
        pr_bytes = _fetch_blob_map(pr_delta)
        for path, raw in pr_bytes.items():
            resolver._validate_merged_bytes(path, raw)
    except (ValueError, KeyError, OSError, resolver.ConflictResolutionError):
        return False
    row = functional.task_for_id(branch.removeprefix(GEN_PREFIX))
    if row and not registered_scope(row, pr_bytes, live):
        return False
    return bind_generated_updates(pr_bytes, live) is not None


def registered_test_repair_bytes(row, raw):
    """Only deterministic import binding and AST-preserving formatting repairs."""
    if type(raw) is not bytes or len(raw) > 65536:
        return None
    try:
        text = raw.decode("utf-8")
        expected = ast.parse(text)
        module = Path(row["adapter"]).stem
        imports = [node for node in expected.body if isinstance(node, ast.ImportFrom)
                   and node.level == 0 and len(node.names) == 1
                   and node.names[0].name == row["helper"] and node.names[0].asname is None]
        if len(imports) != 1:
            return None
        node = imports[0]
        if node.module != module:
            if (not node.module or not re.fullmatch(r"(?:assets\.live\.)?gaslux_[a-z0-9_]+", node.module)
                    or node.lineno != node.end_lineno):
                return None
            lines = text.splitlines(keepends=True)
            index = node.lineno - 1
            old = "from " + node.module + " import " + row["helper"]
            if lines[index].rstrip("\r\n") != old:
                return None
            lines[index] = "from " + module + " import " + row["helper"] + "\n"
            text = "".join(lines)
            node.module = module
        repaired = ci_repair._clean_python_format(text.encode("utf-8"))
        if repaired == raw or ast.dump(ast.parse(repaired)) != ast.dump(expected):
            return None
        resolver._validate_merged_bytes(row["test"], repaired)
        return repaired
    except (ValueError, SyntaxError, UnicodeError, RecursionError, resolver.ConflictResolutionError):
        return None


def exact_registered_test_repair(row, previous, head, base, live, branch):
    """Recompute the sole permitted append-only repair from immutable bytes."""
    if not SHA.fullmatch(previous or "") or previous in (head, base):
        return False
    if [p["sha"] for p in api("GET", f"/git/commits/{previous}")["parents"]] != [base]:
        return False
    before, after = tree(previous), tree(head)
    path = row["test"]
    if (set(delta(before, after)) != {path} or path not in before or path not in after
            or before[path][:2] != ("100644", "blob") or after[path][:2] != ("100644", "blob")
            or path in live or not generated_tree_scope(branch, previous, base, live)):
        return False
    old = _fetch_blob_map({path: before[path]})[path]
    repaired = registered_test_repair_bytes(row, old)
    return repaired is not None and upstream_importer.git_blob_sha(repaired) == after[path][2]


def native_ref_update_preflight(branch):
    """Read effective native rules; absence of a restriction is not a grant.

    The Publisher contract authorizes creation of immutable candidates, not
    updating an existing candidate ref. Rules may be hidden or change after
    a GET. There is deliberately no affirmative result or write fallback.
    """
    if not re.fullmatch(r"bot/gaslux-[a-z0-9-]{1,220}", branch or ""):
        return "invalid_candidate_ref"
    try:
        rules = api("GET", "/rules/branches/" + quote(branch, safe=""), cache=False)
        if (type(rules) is not list or any(type(r) is not dict
                or type(r.get("type")) is not str for r in rules)):
            return "native_rules_unverified"
        if any(r["type"] == "update" for r in rules):
            return "native_update_restricted"
        return "native_update_authority_unproven"
    except (RuntimeError, ValueError, OSError, TypeError, KeyError):
        return "native_rules_unverified"


def immutable_recovery_recommendation(pr, base, kind, expected_delta):
    """Evidence for a separately reviewed immutable replacement, never a writer."""
    branch, head = pr["head"]["ref"], pr["head"]["sha"]
    verdict = native_ref_update_preflight(branch)
    report(status="backlog_native_ref_preflight", pr=pr["number"], head=head,
           base=base, verdict=verdict, existing_ref_update_authorized=False)
    report(status="backlog_immutable_recovery_review_required", pr=pr["number"],
           head=head, base=base, kind=kind, expected_delta=expected_delta,
           original_preserved=True, publication_authorized=False,
           new_pr=False, requires_fresh_ci_and_safety=True)
    # This is not progress or a completed repair. Existing exact new-source
    # publication may continue under its original admission contract.
    return False


def repair_registered_backlog_candidate(pr, base, live):
    """Compute an exact deterministic repair for review, without updating refs."""
    branch, head = pr["head"]["ref"], pr["head"]["sha"]
    row = functional.task_for_id(branch.removeprefix(GEN_PREFIX))
    if (row is None or not branch.startswith(GEN_PREFIX) or not branch.endswith("-" + base)
            or not re.fullmatch(r"bot/gaslux-gen-[a-z0-9-]{1,180}", branch)
            or not publisher_created(pr) or not same_repo(pr) or pr.get("state") != "open"
            or pr.get("draft") is not False or pr["base"]["ref"] != "dev"
            or pr["base"]["sha"] != base or not SHA.fullmatch(head or "")
            or any(_has_blocking_marker(v) for v in (branch, pr.get("title"), pr.get("body")))):
        return False
    if ([p["sha"] for p in api("GET", f"/git/commits/{head}")["parents"]] != [base]
            or not validate_published_gen_pr(pr, base, live) or ci_state(pr) != "failed"):
        return False
    path = row["test"]
    previous = tree(head)
    if path in live or previous.get(path, ())[:2] != ("100644", "blob"):
        return False
    old = _fetch_blob_map({path: previous[path]})[path]
    repaired = registered_test_repair_bytes(row, old)
    if repaired is None:
        return False

    def unchanged_target():
        current = api("GET", f"/pulls/{pr['number']}", cache=False)
        return (current["state"] == "open" and current.get("draft") is False
                and publisher_created(current) and same_repo(current)
                and current["head"]["sha"] == head and current["head"]["ref"] == branch
                and current["base"]["ref"] == "dev" and current["base"]["sha"] == base
                and not any(_has_blocking_marker(v) for v in (branch, current.get("title"), current.get("body")))
                and additional_unobstructed(current)
                and api("GET", f"/pulls/{pr['number']}/reviews?per_page=100", cache=False) == []
                and not any(p["base"]["ref"] == branch for p in pull_requests())
                and current_base() == base and ci_state(current) == "failed")

    if not unchanged_target():
        return False
    expected_delta = delta(live, previous)
    expected_delta[path] = ("100644", "blob", upstream_importer.git_blob_sha(repaired))
    return immutable_recovery_recommendation(pr, base, "test_repair", expected_delta)


MAX_BACKLOG_ADVANCES = 3


def historical_pending_delta(origin, changes, live):
    """No omission except a byte/mode-identical change already present on dev."""
    pending = {}
    for path, blob in changes.items():
        if live.get(path) == blob:
            continue
        if live.get(path) != origin.get(path):
            return None
        pending[path] = blob
    return pending


def compatible_backlog_delta(old_base, old_head, base):
    """Prove forward-only base movement and exact preimages, no conflict resolver."""
    if old_base == base or not backlog_ancestor(old_base, base):
        return None
    original, live = tree(old_base), tree(base)
    changes = delta(original, tree(old_head))
    if (not changes or original.get("LICENSE") is None
            or original.get("LICENSE") != live.get("LICENSE")
            or any(blob is None or blob[:2] != ("100644", "blob") for blob in changes.values())
            or any(original.get(path) != live.get(path) for path in changes)
            or any(not resolver.is_allowed_path(path) for path in changes)):
        return None
    return changes


def backlog_advance_proof(head, base, pinned):
    """Verify each advance against immutable trees and its exact two parents.

    An advance is not a new acceptance route. Callers must still independently
    verify the current registered or historical scope, CI and Safety.
    """
    if not all(SHA.fullmatch(value or "") for value in (head, base, pinned)):
        return False
    visited = set()
    for _ in range(MAX_BACKLOG_ADVANCES + 1):
        if head in visited:
            return False
        visited.add(head)
        parents = [p.get("sha") for p in api("GET", f"/git/commits/{head}")["parents"]]
        if parents == [base]:
            return base == pinned
        if (len(parents) != 2 or parents[1] != base
                or not SHA.fullmatch(parents[0] or "") or parents[0] in (head, base)):
            return False
        previous = parents[0]
        prior = [p.get("sha") for p in api("GET", f"/git/commits/{previous}")["parents"]]
        if len(prior) not in (1, 2):
            return False
        old_base = prior[-1]
        if not SHA.fullmatch(old_base or ""):
            return False
        expected = compatible_backlog_delta(old_base, previous, base)
        if expected is None or delta(tree(base), tree(head)) != expected:
            return False
        head, base = previous, old_base
    return False


def advance_backlog_candidate(pr, base, live, inventory):
    """Compute an exact forward-base replacement for review, without ref updates."""
    branch, head = pr["head"]["ref"], pr["head"]["sha"]
    historical = re.fullmatch(r"bot/gaslux-reuse-pr-([1-9][0-9]*)-([0-9a-f]{40})-([0-9a-f]{40})", branch)
    row = functional.task_for_id(branch.removeprefix(GEN_PREFIX)) if branch.startswith(GEN_PREFIX) else None
    if (not (historical or row) or not re.fullmatch(r"bot/gaslux-[a-z0-9-]{1,220}", branch)
            or not publisher_created(pr) or not same_repo(pr) or pr.get("state") != "open"
            or pr.get("draft") is not False or pr["base"]["ref"] != "dev"
            or pr["base"]["sha"] != base or not SHA.fullmatch(head or "")
            or any(_has_blocking_marker(v) for v in (branch, pr.get("title"), pr.get("body")))):
        return False
    pinned = branch.rsplit("-", 1)[-1]
    parents = [p.get("sha") for p in api("GET", f"/git/commits/{head}")["parents"]]
    if len(parents) not in (1, 2) or not SHA.fullmatch(pinned) or not SHA.fullmatch(parents[-1] or ""):
        return False
    old_base = parents[-1]
    if old_base == base:
        return False
    if not backlog_advance_proof(head, old_base, pinned):
        return False
    changes = compatible_backlog_delta(old_base, head, base)
    if changes is None:
        return False
    sources = _fetch_blob_map(changes)
    if row:
        if not generated_tree_scope(branch, head, old_base, tree(old_base)):
            return False
        if not registered_scope(row, sources, live) or bind_generated_updates(sources, live) is None:
            return False
    else:
        fixture = offline_fixture(changes)
        if not fixture or any(path in live for path in changes) or _source_pr_rejected(branch):
            return False
        tool = next(path for path in changes if path != fixture)
        if not all(offline_python(path, raw, tool) for path, raw in sources.items()):
            return False
        source = api("GET", f"/pulls/{historical[1]}", cache=False)
        if source["head"]["sha"] != historical[2]:
            return False
        status, checked = exact_historical_source(source, base, inventory=inventory, live=live)
        if (status != "source_verified" or checked is None
                or checked[2].get("LICENSE") != live.get("LICENSE")
                or any(path in checked[2] for path in changes)
                or historical_pending_delta(checked[2], checked[3], live) != changes):
            return False
    def unchanged_target():
        current = api("GET", f"/pulls/{pr['number']}", cache=False)
        return (current["state"] == "open" and current.get("draft") is False
                and publisher_created(current) and same_repo(current)
                and current["head"]["sha"] == head and current["head"]["ref"] == branch
                and current["base"]["ref"] == "dev" and current["base"]["sha"] == base
                and not any(_has_blocking_marker(v) for v in (branch, current.get("title"), current.get("body")))
                and additional_unobstructed(current)
                and api("GET", f"/pulls/{pr['number']}/reviews?per_page=100", cache=False) == []
                and not any(p["base"]["ref"] == branch for p in pull_requests())
                and current_base() == base)
    if required_ci_bytes(live) is None or not unchanged_target():
        return False
    return immutable_recovery_recommendation(pr, base, "base_advance", changes)


BACKLOG_BATCH = 6


def backlog_batch(prs):
    """Bound investigation; rotate across the entire queue, not just recent PRs."""
    ordered = pending_dev_backlog(prs)
    run = os.getenv("GITHUB_RUN_NUMBER", "0")
    count = max(1, (len(ordered) + BACKLOG_BATCH - 1) // BACKLOG_BATCH)
    slot = int(run) % count if run.isdecimal() else 0
    return ordered[slot * BACKLOG_BATCH:(slot + 1) * BACKLOG_BATCH]


def backlog_recovery_order(prs):
    """Order the complete bounded dependency chain, including replay sources."""
    batch = backlog_batch(prs)
    heads, numbers = {}, {}
    for pr in prs:
        heads.setdefault(pr["head"]["ref"], []).append(pr)
        numbers[pr["number"]] = pr
    selected, seen = [], set()
    for pr in batch:
        chain, visited = [pr], {pr["number"]}
        # Replay branches bind both the historical PR number and its exact HEAD.
        replay = re.fullmatch(r"bot/gaslux-reuse-pr-([1-9][0-9]*)-([0-9a-f]{40})-([0-9a-f]{40})",
                              pr["head"]["ref"]) if publisher_created(pr) else None
        if replay:
            source = numbers.get(int(replay[1]))
            if (source is not None and same_repo(source)
                    and (source.get("base") or {}).get("ref") != "main"
                    and source["head"]["sha"] == replay[2] and source["number"] not in visited):
                chain.append(source)
                visited.add(source["number"])
        for _ in range(8):
            target = chain[-1].get("base") or {}
            if target.get("ref") in ("dev", "main"):
                break
            matches = heads.get(target.get("ref"), [])
            if len(matches) != 1:
                break
            parent = matches[0]
            if (parent["number"] in visited or parent["head"]["sha"] != target.get("sha")
                    or not SHA.fullmatch(parent["head"]["sha"] or "")):
                chain = [pr]
                break
            visited.add(parent["number"])
            chain.append(parent)
        else:
            chain = [pr]
        for candidate in reversed(chain):
            if candidate["number"] not in seen:
                selected.append(candidate)
                seen.add(candidate["number"])
                if len(selected) >= 3 * BACKLOG_BATCH:
                    return selected
    return selected


def existing_source_replay(prs, number, head):
    """One outstanding exact-source replay, even across different dev bases."""
    if type(number) is not int or number <= 0 or not SHA.fullmatch(head or ""):
        return None
    prefix = f"{PREFIX}pr-{number}-{head}-"
    return next((pr for pr in sorted(prs, key=lambda row: row["number"])
                 if publisher_created(pr) and same_repo(pr) and pr.get("state") == "open"
                 and pr["base"]["ref"] == "dev"
                 and pr["head"]["ref"].startswith(prefix)
                 and SHA.fullmatch(pr["head"]["ref"].removeprefix(prefix))), None)


def duplicate_replay_identity(pr):
    """Compare entire Git trees and parent identities, never partial patches."""
    head, target = pr.get("head") or {}, pr.get("base") or {}
    branch, sha = head.get("ref", ""), head.get("sha", "")
    if (pr.get("state") != "open" or not publisher_created(pr) or not same_repo(pr)
            or target.get("ref") != "dev" or (target.get("repo") or {}).get("full_name") != REPO
            or not branch.startswith((PREFIX, ci_repair.REPAIR_PREFIX, GEN_PREFIX, upstream_importer.IMPORT_PREFIX))
            or not SHA.fullmatch(sha or "") or not SHA.fullmatch(target.get("sha") or "")
            or any(_has_blocking_marker(v) for v in (branch, pr.get("title"), pr.get("body")))):
        return None
    commit = api("GET", f"/git/commits/{sha}")
    parent = [p.get("sha") for p in commit.get("parents", [])]
    tree_sha = (commit.get("tree") or {}).get("sha")
    if len(parent) != 1 or not SHA.fullmatch(parent[0] or "") or not SHA.fullmatch(tree_sha or ""):
        return None
    return (target["sha"], parent[0], tree_sha)


def closure_observation(expected, base):
    """Observe external closure or drift, never infer authority from a readback."""
    try:
        current = api("GET", f"/pulls/{expected['number']}", cache=False)
        same = (current.get("number") == expected["number"] and same_repo(current)
                and current["head"]["sha"] == expected["head"]["sha"]
                and current["head"]["ref"] == expected["head"]["ref"]
                and current["base"]["sha"] == expected["base"]["sha"]
                and current["base"]["ref"] == expected["base"]["ref"]
                and current_base() == base)
        if not same:
            return "observed_drift"
        if current.get("state") == "closed" and current.get("merged") is False:
            return "observed_closed_exact"
        if (current.get("state") == "open" and current.get("comments") == 0
                and current.get("review_comments") == 0
                and not current.get("requested_reviewers") and not current.get("requested_teams")
                and not any(_has_blocking_marker(v) for v in
                            (current.get("title"), current.get("body"), current["head"]["ref"]))
                and additional_unobstructed(current)
                and api("GET", f"/pulls/{expected['number']}/reviews?per_page=100", cache=False) == []
                and not any(p["base"]["ref"] == current["head"]["ref"] for p in pull_requests())):
            return "open_review_only"
        return "observed_drift"
    except (RuntimeError, ValueError, OSError, TypeError, KeyError):
        return "ambiguous_readback"


def recommend_backlog_closure(pr, base, reason, **evidence):
    """No provider CAS covers HEAD, holds, reviews, dependents and base.

    GitHub Update a pull request has state, but no composite precondition.
    Keep the recommendation non-authoritative even on a clean observation.
    An observed external close is not proof of authorized automatic closure.
    """
    observation = closure_observation(pr, base)
    report(status="backlog_closure_observation", pr=pr["number"],
           head=pr["head"]["sha"], base=base, observation=observation,
           attribution="unverified", mutation_attempted=False)
    if observation == "open_review_only":
        report(status="backlog_closure_review_required", pr=pr["number"],
               head=pr["head"]["sha"], base=base, reason=reason,
               closure_authorized=False, refs_deleted=False, **evidence)
    return False


def close_exact_backlog_duplicate(prs, base):
    """Recommend exact duplicates for review; never close automatically."""
    groups = {}
    for pr in sorted(prs, key=lambda row: row["number"]):
        identity = duplicate_replay_identity(pr)
        if identity is not None:
            groups.setdefault(identity, []).append(pr)
    for identity, rows in groups.items():
        if len(rows) < 2:
            continue
        canonical = rows[0]
        for duplicate in rows[1:]:
            a = api("GET", f"/pulls/{canonical['number']}", cache=False)
            b = api("GET", f"/pulls/{duplicate['number']}", cache=False)
            if (a["head"]["sha"] != canonical["head"]["sha"]
                    or b["head"]["sha"] != duplicate["head"]["sha"]
                    or a["head"]["ref"] == b["head"]["ref"]
                    or duplicate_replay_identity(a) != identity
                    or duplicate_replay_identity(b) != identity
                    or b.get("comments") != 0 or b.get("review_comments") != 0
                    or b.get("requested_reviewers") or b.get("requested_teams")
                    or not additional_unobstructed(a) or not additional_unobstructed(b)):
                continue
            ra = api("GET", f"/pulls/{a['number']}/reviews?per_page=100", cache=False)
            rb = api("GET", f"/pulls/{b['number']}/reviews?per_page=100", cache=False)
            if (not isinstance(ra, list) or len(ra) >= 100
                    or any(r.get("state") == "CHANGES_REQUESTED" for r in ra) or rb != []):
                continue
            fresh = list(pull_requests())
            if (not any(p["number"] == a["number"] and p["head"]["sha"] == a["head"]["sha"] for p in fresh)
                    or not any(p["number"] == b["number"] and p["head"]["sha"] == b["head"]["sha"] for p in fresh)
                    or any((p.get("base") or {}).get("ref") == b["head"]["ref"] for p in fresh)
                    or current_base() != base):
                continue
            recommend_backlog_closure(b, base, "exact_duplicate",
                                      canonical_pr=a["number"], canonical_head=a["head"]["sha"],
                                      tree=identity[2], original_parent=identity[1])
    return False


def replay_audit(pr, base, live):
    """Read-only classification of an existing replay's complete Git delta."""
    branch, head = pr["head"]["ref"], pr["head"]["sha"]
    if (not publisher_created(pr) or not same_repo(pr) or pr.get("state") != "open"
            or pr["base"]["ref"] != "dev" or pr["base"]["sha"] != base
            or not branch.startswith((PREFIX, GEN_PREFIX, ci_repair.REPAIR_PREFIX,
                                      upstream_importer.IMPORT_PREFIX))
            or not SHA.fullmatch(head or "")):
        return None
    pin = branch.rsplit("-", 1)[-1]
    if not SHA.fullmatch(pin) or not backlog_ancestor(pin, base):
        return None
    parents = [p.get("sha") for p in api("GET", f"/git/commits/{head}")["parents"]]
    if parents != [pin]:
        # Only the existing immutable advance proof can explain a newer base.
        if len(parents) != 2 or not backlog_advance_proof(head, parents[-1], pin):
            return None
        pin = parents[-1]
    if not backlog_ancestor(pin, base):
        return None
    original = tree(pin)
    changes = delta(original, tree(head))
    if not changes:
        return None
    paths = []
    for path, target in sorted(changes.items()):
        current = live.get(path)
        status = ("present" if current == target else
                  "pending" if current == original.get(path) else "diverged")
        paths.append({"path": path, "state": status})
    return {"pr": pr["number"], "head": head, "origin": pin, "base": base,
            "paths": paths, "all_present": all(p["state"] == "present" for p in paths),
            "authorization": "evidence_only"}


def reconcile_landed_backlog(prs, base, live):
    """Recommend fully landed replays for review, with no automatic closure."""
    for pr in sorted(prs, key=lambda row: row["number"]):
        evidence = replay_audit(pr, base, live)
        if evidence is None:
            continue
        report(status="backlog_replay_audit", **evidence)
        if not evidence["all_present"]:
            continue
        number, head = pr["number"], pr["head"]["sha"]
        current = api("GET", f"/pulls/{number}", cache=False)
        if (current.get("state") != "open" or not publisher_created(current)
                or not same_repo(current) or current["base"]["ref"] != "dev"
                or current["base"]["sha"] != base or current["head"] != pr["head"]
                or current.get("comments") != 0 or current.get("review_comments") != 0
                or current.get("requested_reviewers") or current.get("requested_teams")
                or any(_has_blocking_marker(v) for v in (current.get("title"), current.get("body"),
                                                       current["head"]["ref"]))
                or not additional_unobstructed(current)
                or api("GET", f"/pulls/{number}/reviews?per_page=100", cache=False) != []):
            continue
        inventory = list(pull_requests())
        if (any(p["base"]["ref"] == current["head"]["ref"] for p in inventory)
                or not any(p["number"] == number and p["head"]["sha"] == head for p in inventory)
                or current_base() != base or replay_audit(current, base, live) != evidence):
            continue
        recommend_backlog_closure(current, base, "landed_replay",
                                  origin=evidence["origin"], paths=evidence["paths"])
    return False


def backlog_ancestor(parent, base):
    if not all(SHA.fullmatch(s or "") for s in (parent, base)):
        return False
    if parent == base:
        return True
    relation = api("GET", f"/compare/{parent}...{base}")
    return (relation.get("base_commit", {}).get("sha") == parent
            and relation.get("merge_base_commit", {}).get("sha") == parent
            and relation.get("status") in ("ahead", "identical")
            and type(relation.get("behind_by")) is int and relation["behind_by"] == 0)


MAX_HISTORICAL_COMMITS = 250


def historical_linear_origin(head, target):
    """Prove a complete bounded linear interval, not a comparison file summary."""
    if not all(isinstance(s, str) and SHA.fullmatch(s) for s in (head, target)):
        return None
    comparison = api("GET", f"/compare/{target}...{head}")
    origin = (comparison.get("merge_base_commit") or {}).get("sha")
    count = comparison.get("ahead_by")
    commits = comparison.get("commits")
    if ((comparison.get("base_commit") or {}).get("sha") != target
            or not isinstance(origin, str) or not SHA.fullmatch(origin)
            or comparison.get("status") not in ("ahead", "diverged")
            or type(count) is not int or not 1 <= count <= MAX_HISTORICAL_COMMITS
            or comparison.get("total_commits") != count
            or not isinstance(commits, list) or len(commits) != count):
        return None
    previous = origin
    seen = {origin}
    for commit in commits:
        sha = commit.get("sha")
        if (not isinstance(sha, str) or not SHA.fullmatch(sha) or sha in seen
                or [p.get("sha") for p in commit.get("parents", [])] != [previous]):
            return None
        seen.add(sha)
        previous = sha
    if previous != head or not backlog_ancestor(origin, target):
        return None
    return origin


def exact_historical_source(pr, base, *, inventory=(), live=None, visited=()):
    """Return full source delta for a verified bounded linear historical PR.

    This is recovery selection, not an alternative to additional_candidate,
    CI, or independent Safety. No workflow paths are stripped.
    """
    number = pr["number"]
    if number in visited or len(visited) >= 8:
        return "dependency_cycle_or_limit", None
    current = api("GET", f"/pulls/{number}", cache=False)
    head, target = current.get("head") or {}, current.get("base") or {}
    if (current.get("state") != "open" or not same_repo(current)
            or (target.get("repo") or {}).get("full_name") != REPO
            or head.get("sha") != pr["head"]["sha"]
            or target.get("ref") != pr["base"]["ref"]
            or target.get("ref") in ("main", None)
            or (current.get("user") or {}).get("id") != OWNER_ID
            or any(_has_blocking_marker(v) for v in
                   (current.get("title"), current.get("body"), head.get("ref")))
            or not SHA.fullmatch(head.get("sha") or "")):
        return "source_unverified", None
    if not additional_unobstructed(current):
        return "source_hold", None
    reviews = api("GET", f"/pulls/{number}/reviews?per_page=100", cache=False)
    if (not isinstance(reviews, list) or len(reviews) >= 100
            or any(r.get("state") == "CHANGES_REQUESTED" for r in reviews)):
        return "source_review_blocked", None
    parents = api("GET", f"/git/commits/{head['sha']}")["parents"]
    if len(parents) != 1:
        return "nonlinear_history", None
    immediate = parents[0]["sha"]
    if not SHA.fullmatch(immediate):
        return "source_unverified", None
    # A single parent does not establish a single-commit PR. If its direct
    # predecessor is not the integrated root or the exact stacked base,
    # verify the entire source interval before considering any delta.
    if target["ref"] == "dev":
        parent = immediate if backlog_ancestor(immediate, base) else historical_linear_origin(head["sha"], base)
    else:
        expected = target.get("sha")
        parent = immediate if immediate == expected else historical_linear_origin(head["sha"], expected)
    if parent is None:
        return "historical_range_unverified", None
    if target["ref"] != "dev" and target.get("sha") != parent:
        return "parent_head_drift", None
    if not backlog_ancestor(parent, base):
        # The existing closed-parent resolver proves squash/rebase containment.
        # Its result is only a dependency hint; all source bytes still undergo
        # exact replay selection and the existing independent admission.
        if target["ref"] == "dev":
            return "parent_not_integrated", None
        candidates = [row for row in inventory
                      if row["head"]["ref"] == target["ref"]]
        if len(candidates) > 1:
            return "ambiguous_parent", None
        if candidates:
            predecessor = candidates[0]
            if predecessor["head"]["sha"] != parent:
                return "parent_head_drift", None
            if live is None:
                return "parent_not_integrated", None
            parent_status, checked = exact_historical_source(
                predecessor, base, inventory=inventory, live=live, visited=(*visited, number))
            if (parent_status != "source_verified" or checked is None
                    or checked[2]["LICENSE"] != live.get("LICENSE")
                    or not all(live.get(path) == blob for path, blob in checked[3].items())):
                return "parent_requires_recovery", None
        else:
            from gaslux_agent_reconcile import historical_merged_parent

            proof = historical_merged_parent(target["ref"], parent, {"dev": base})
            if (proof.get("dependency_state") != "MERGED_PARENT_REPLAY_REQUIRED"
                    or proof.get("root_sha") != base):
                return proof.get("dependency_state", "parent_not_integrated"), None
    origin, source = tree(parent), tree(head["sha"])
    changes = delta(origin, source)
    if (not changes or origin.get("LICENSE") != source.get("LICENSE")
            or not origin.get("LICENSE")):
        return "empty_or_license_changed", None
    return "source_verified", (current, reviews, origin, changes)


def backlog_failure_category(logs):
    return ("missing_import" if "ModuleNotFoundError" in logs or "ImportError" in logs
            else "syntax" if "SyntaxError" in logs
            else "assertion" if "AssertionError" in logs
            else "unclassified")


def investigate_backlog_failure(pr, base):
    """Read exact-head CI evidence; never forward raw logs or execute their text."""
    failures = []
    verdict = ci_state(pr, failures)
    if verdict != "failed":
        report(status="backlog_candidate_state", pr=pr["number"], head=pr["head"]["sha"],
               base=base, ci=verdict)
        return
    jobs, logs = repair_annotations(failures)
    # Fixed categories only. Exact run/attempt is the investigation locator.
    diagnosis = backlog_failure_category(logs)
    report(status="backlog_failure_investigation", pr=pr["number"], head=pr["head"]["sha"],
           base=base, runs=failures, jobs=sorted(set(jobs) & CHECKS),
           diagnosis=diagnosis, next_action="investigate_existing_candidate",
           automatic_repair_verified=False)


def recover_backlog(role, prs, base, live):
    """Recover only work admitted by the unchanged exact historical contract."""
    for pr in backlog_recovery_order(prs):
        number, head = pr["number"], pr["head"]["sha"]
        if publisher_created(pr):
            if role == "factory" and pr["base"]["ref"] == "dev":
                try:
                    investigate_backlog_failure(pr, base)
                except (RuntimeError, ValueError, OSError, KeyError, TypeError):
                    report(status="backlog_investigation_unavailable", pr=number, head=head)
                # Both recovery planners are evidence-only under existing
                # ref restrictions; neither publishes a replacement.
                repair_registered_backlog_candidate(pr, base, live)
                advance_backlog_candidate(pr, base, live, prs)
            continue
        if (pr.get("user") or {}).get("id") != OWNER_ID:
            continue
        mutation_started = False
        try:
            status, source = exact_historical_source(pr, base, inventory=prs, live=live)
            if source is None:
                report(status="backlog_blocked", pr=number, head=head, reason=status)
                continue
            current, reviews, origin, changes = source
            if origin["LICENSE"] != live.get("LICENSE"):
                report(status="backlog_blocked", pr=number, head=head, reason="license_drift")
                continue
            if all(live.get(path) == blob for path, blob in changes.items()):
                if role != "integrator":
                    continue
                # Preserve discussion and open dependent branches. Re-read the
                # source and inventory before closure; the complete delta must
                # be present, including workflow files, not a filtered subset.
                if (reviews or current.get("comments") != 0
                        or current.get("review_comments") != 0
                        or current.get("requested_reviewers") or current.get("requested_teams")):
                    report(status="backlog_blocked", pr=number, head=head, reason="discussion")
                    continue
                all_open = list(pull_requests())
                fresh = [row for row in all_open if same_repo(row)]
                if any(row["base"]["ref"] == current["head"]["ref"] for row in all_open):
                    report(status="backlog_blocked", pr=number, head=head, reason="open_dependents")
                    continue
                fresh_status, checked = exact_historical_source(pr, base, inventory=fresh, live=live)
                if (fresh_status != "source_verified" or checked is None
                        or checked[1] or checked[0].get("comments") != 0
                        or checked[0].get("review_comments") != 0
                        or checked[0].get("requested_reviewers") or checked[0].get("requested_teams")
                        or checked[3] != changes or current_base() != base):
                    continue
                recommend_backlog_closure(checked[0], base, "historical_source_landed",
                                          exact_delta=changes)
                continue
            if role != "factory":
                continue
            pending = historical_pending_delta(origin, changes, live)
            if pending is None:
                report(status="backlog_blocked", pr=number, head=head, reason="historical_preimage_drift")
                continue
            fixture = offline_fixture(pending)
            if (not fixture or any(path in origin or path in live for path in pending)
                    or any(entry is None or entry[:2] != ("100644", "blob")
                           for entry in pending.values())):
                report(status="backlog_blocked", pr=number, head=head,
                       reason="independent_recovery_scope_missing")
                continue
            sources = _fetch_blob_map(pending)
            tool = next(path for path in pending if path != fixture)
            if not all(resolver.is_allowed_path(path) and offline_python(path, raw, tool)
                       for path, raw in sources.items()):
                report(status="backlog_blocked", pr=number, head=head, reason="offline_scope_rejected")
                continue
            task = (f"pr-{number}-{head}", number, head)
            # Recover a previous replay instead of multiplying the same
            # historical source across advancing dev bases.
            existing = existing_source_replay(prs, number, head)
            if existing is not None:
                report(status="backlog_existing_candidate", pr=number, head=head,
                       existing_pr=existing["number"])
                continue
            if required_ci_bytes(live) is None or current_base() != base:
                continue
            fresh = [row for row in pull_requests() if same_repo(row)]
            if existing_source_replay(fresh, number, head) is not None:
                continue
            status, checked = exact_historical_source(pr, base, inventory=fresh, live=live)
            if status != "source_verified" or checked is None or checked[3] != changes:
                continue
            if current_base() != base:
                return False
            mutation_started = True
            return publish(task, base, pending)
        except (RuntimeError, ValueError, OSError, KeyError, TypeError, SyntaxError, RecursionError):
            if mutation_started:
                # A failed response may follow a successful server write.
                # Stop the cycle and let the next live inventory reconcile it.
                raise
            report(status="backlog_investigation_unavailable", pr=number, head=head)
    return False


def tick(role, *, candidate_path=None, candidate_dir=None, generated_only=False, snapshot_sink=None):
    # A CI wake-up cannot run inference. The Integrator inventories the live
    # PRs itself; do not repeat that API-heavy scan just to admit its job.
    if role == "lifecycle" and os.getenv("GITHUB_EVENT_NAME") == "workflow_run":
        report(status="lifecycle_inventory_deferred_to_integrator")
        return
    base = current_base()
    live = tree(base)
    if role != "lifecycle" and not policy_ready():
        raise RuntimeError("dev does not have the authorized technical-check-only ruleset")
    # Both operational roles need the full inventory for dependency-safe
    # recovery. The existing merge admission still targets exact dev only.
    pr_inventory = list(pull_requests())
    all_prs = [pr for pr in pr_inventory if same_repo(pr)]
    if role == "integrator" and generated_only:
        snapshot = backlog_snapshot(pr_inventory)
        if snapshot_sink is not None:
            snapshot_sink.append(snapshot)
        gh_out = os.getenv("GITHUB_OUTPUT")
        if gh_out:
            with open(gh_out, "a", encoding="utf-8") as out_f:
                out_f.write("backlog_snapshot=" + json.dumps(snapshot, separators=(",", ":")) + "\n")
    prs = [pr for pr in all_prs if (pr.get("base") or {}).get("ref") == "dev"]
    open_branches = {pr["head"]["ref"]: pr for pr in prs}
    if role == "factory":
        if generated_only:
            backlog = pending_dev_backlog(all_prs)
            if backlog:
                # New features remain blocked; recovery uses the already
                # admitted exact offline diagnostic contract only.
                report(status="backlog_first", open_count=len(backlog),
                       oldest=backlog[0]["number"], prs=[pr["number"] for pr in backlog],
                       new_feature_publication=False)
                recovered = recover_backlog("factory", all_prs, base, live)
                if recovered or os.getenv("GASLUX_BACKLOG_ALL_BLOCKED") != "true":
                    return
        candidates = ([candidate_path] if candidate_path else [])
        if candidate_dir:
            candidates.extend(generation_artifacts(candidate_dir))
        for path in candidates:
            try:
                plan = load_and_validate_candidate(path, base, live)
            except (OSError, ValueError, TypeError, KeyError, SyntaxError, RecursionError):
                report(status="generation_artifact_rejected")
                continue
            if plan is not None:
                branch = f"{plan['prefix']}{plan['task_id']}-{base}"
                # Only one publication per base/cycle; no stale parallel PR queue.
                if branch not in open_branches and publish_updates(base=base, live=live, **plan):
                    return
    if role == "integrator":
        if generated_only:
            close_stale_bot_test_prs(prs, base)
        if generated_only and len(prs) >= 2:
            close_exact_backlog_duplicate(prs, base)
        if generated_only:
            reconcile_landed_backlog(prs, base, live)
        else:
            close_superseded_generated(prs, base, live)
        for pr in sorted(prs, key=lambda row: row["number"]):
            if validate_published_gen_pr(pr, base, live) and integrate(pr, base):
                return
            if generated_only:
                extra = additional_candidate(pr, base, live)
                if extra and integrate(pr, base, extra=extra):
                    return
                if integrate_app_approved_test_pr(pr, base):
                    return
    if generated_only:
        if role == "integrator" and pending_dev_backlog(all_prs):
            if recover_backlog("integrator", all_prs, base, live):
                return
            gh_out = os.getenv("GITHUB_OUTPUT")
            if gh_out and os.getenv("GITHUB_EVENT_NAME") in {"schedule", "workflow_dispatch"}:
                target = select_backlog_investigation(prs, base, live)
                if target:
                    with open(gh_out, "a", encoding="utf-8") as out:
                        out.write("investigation=" + json.dumps(target, separators=(",", ":")) + "\n")
                else:
                    with open(gh_out, "a", encoding="utf-8") as out:
                        out.write("backlog_all_blocked=true\n")
        return
    non_main_prs = [pr for pr in all_prs if (pr.get("base") or {}).get("ref") != "main"]
    tasks = discover(base, live, non_main_prs, api, tree)
    if role == "lifecycle":
        backlog = pending_dev_backlog(all_prs)
        report(status="backlog_inventory", open_count=len(backlog),
               oldest=backlog[0]["number"] if backlog else None,
               prs=[pr["number"] for pr in backlog],
               new_feature_generation=not backlog)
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
        gaps = discover_functional_gaps(live)
        local_inf_ok = inference_available()
        cloud_inf_enabled = os.getenv("GASLUX_CLOUD_INFERENCE_ENABLED", "").strip().lower() == "true"
        report(status="general_gaps", count=len(gaps), top_gap=gaps[0]["id"] if gaps else None,
               inference_available=(local_inf_ok or cloud_inf_enabled),
               local_inference_available=local_inf_ok,
               cloud_inference_enabled=cloud_inf_enabled)
        gh_out = os.getenv("GITHUB_OUTPUT")
        if gh_out:
            with open(gh_out, "a", encoding="utf-8") as out_f:
                out_f.write(f"general_gap={'true' if gaps else 'false'}\n")
                out_f.write(f"backlog_open={'true' if backlog else 'false'}\n")
                out_f.write(f"cloud_inference_enabled={'true' if cloud_inf_enabled else 'false'}\n")
                out_f.write("backlog_snapshot=" + json.dumps(
                    backlog_snapshot(pr_inventory), separators=(",", ":")) + "\n")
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

    generated = any(branch.startswith((ci_repair.REPAIR_PREFIX, upstream_importer.IMPORT_PREFIX, GEN_PREFIX))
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
    parser.add_argument("role", choices=("lifecycle", "plan", "generate", "probe", "factory", "integrator", "safety", "safety-check"))
    parser.add_argument("--output", default="evidence/gen-candidate.json")
    parser.add_argument("--candidate", default=None)
    parser.add_argument("--candidate-dir", default=None)
    parser.add_argument("--expected-base", default=None)
    parser.add_argument("--generated-only", action="store_true")
    parser.add_argument("--opencode", type=Path)
    parser.add_argument("--ripgrep", type=Path)
    parser.add_argument("--dev-checkout", type=Path)
    parser.add_argument("--providers", choices=("cloud", "local"), default="cloud")
    parser.add_argument("--evidence", type=Path, default=Path("evidence/gen-report.json"))
    parser.add_argument("--gap", help="Run only this discovered task for a same-task comparison")
    args = parser.parse_args()
    if args.generated_only and args.role not in {"factory", "integrator"}:
        parser.error("--generated-only applies to the Factory and Integrator")
    if args.role != "probe" and (
        os.environ.get("GITHUB_REPOSITORY") != REPO
        or os.environ.get("GITHUB_REF") != "refs/heads/main"
        or os.environ.get("GASLUX_DEV_AUTONOMY_ENABLED") != "true"
        or os.environ.get("GASLUX_PRODUCTION_MERGE_ENABLED") != "false"
    ):
        parser.error("Experimental autonomy requires trusted main and a disabled production merge flag")
    if args.role in ("generate", "probe"):
        if args.opencode is None or args.dev_checkout is None:
            parser.error("OpenCode and the exact dev checkout are required")
        generate_candidate_artifact(args.output, binary=args.opencode.resolve(strict=True),
                                    repo=args.dev_checkout.resolve(strict=True), ripgrep=args.ripgrep,
                                    mode=args.providers, evidence=args.evidence, selected_gap=args.gap,
                                    probe=args.role == "probe", expected_base=args.expected_base)
    elif args.role == "plan":
        generation_matrix()
    elif args.role == "safety-check":
        if args.dev_checkout is None:
            parser.error("The exact dev checkout is required for Safety validation")
        checkout = args.dev_checkout.resolve(strict=True)
        if not independently_check_q4os(checkout):
            independently_check_registered(checkout)
    elif args.role == "safety":
        from gaslux_supervised_admission import review_app_actor

        review_generated_candidate(review_app_actor("safety"))
    else:
        start_snapshot = []
        try:
            tick(args.role, candidate_path=args.candidate, candidate_dir=args.candidate_dir,
                 generated_only=args.generated_only, snapshot_sink=start_snapshot)
        finally:
            if args.role in {"factory", "integrator"} and args.generated_only:
                scope = "cycle" if args.role == "factory" else "integrator_interval"
                try:
                    record_backlog_delta(start_snapshot[0] if start_snapshot else None, scope=scope)
                except (RuntimeError, ValueError, OSError, KeyError, TypeError):
                    report(status="backlog_metrics_unavailable", reason="end_snapshot_failed", scope=scope)


if __name__ == "__main__":
    main()
