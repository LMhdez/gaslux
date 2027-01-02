#!/usr/bin/env python3
"""Opt-in emitter for the gaslux-main/infrastructure-v1 commit status.

Emits a commit status for an exact open PR targeting main or stable using the
dedicated main-infrastructure GitHub App (5952630 / actor 361970320). Never
merges PRs, never mutates branches or rulesets, and fails closed on any drift.
"""
from __future__ import annotations

import json
import os
import re
import sys
from urllib.error import HTTPError
from urllib.request import Request, urlopen

REPO = "LMhdez/gaslux"
EXPECTED_APP_ID = 5952630
EXPECTED_ACTOR_ID = 361970320
FORBIDDEN_APP_IDS = frozenset({15368, 5936904, 5936940, 5950656, 5955361})
STATUS_CONTEXT = "gaslux-main/infrastructure-v1"
REQUIRED_CHECK_NAME = "adversarial_contracts"
REQUIRED_CHECK_APP_ID = 15368
ALLOWED_BASE_REFS = frozenset({"main", "stable"})
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
INT_RE = re.compile(r"^[1-9][0-9]{0,15}$")


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def api_request(method: str, path: str, body: dict | None = None):
    token = os.getenv("GH_TOKEN", "").strip()
    require(bool(token), "Missing GH_TOKEN")
    url = f"https://api.github.com/repos/{REPO}{path}"
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "gaslux-main-infra-status",
    }
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = Request(url, data=data, headers=headers, method=method)
    try:
        with urlopen(req, timeout=30) as resp:
            raw = resp.read().decode("utf-8")
            return json.loads(raw) if raw else None
    except HTTPError as exc:
        raise RuntimeError(f"GitHub API {method} {path} failed: HTTP {exc.code}") from exc


def parse_positive_int(raw: str, label: str) -> int:
    value = raw.strip()
    require(bool(INT_RE.fullmatch(value)), f"Invalid {label}")
    return int(value)


def validate_sha(raw: str, label: str) -> str:
    value = raw.strip()
    require(bool(SHA_RE.fullmatch(value)), f"Invalid {label}")
    return value


def validate_context() -> dict:
    require(os.getenv("GITHUB_REPOSITORY") == REPO, "Wrong repository")
    require(os.getenv("GITHUB_REF") == "refs/heads/main", "Trusted main ref required")
    require(os.getenv("GITHUB_EVENT_NAME") == "workflow_dispatch", "Explicit workflow_dispatch required")
    require(os.getenv("GASLUX_MAIN_INFRA_EMIT", "").strip().lower() == "true", "Explicit opt-in required")

    app_id = parse_positive_int(os.getenv("GASLUX_MAIN_INFRA_APP_ID", ""), "GASLUX_MAIN_INFRA_APP_ID")
    actor_id = parse_positive_int(os.getenv("GASLUX_MAIN_INFRA_ACTOR_ID", ""), "GASLUX_MAIN_INFRA_ACTOR_ID")
    require(app_id == EXPECTED_APP_ID, "Unexpected main-infra App ID")
    require(app_id not in FORBIDDEN_APP_IDS, "Forbidden App ID")
    require(actor_id == EXPECTED_ACTOR_ID, "Unexpected main-infra actor ID")

    pr_number = parse_positive_int(os.getenv("GASLUX_MAIN_INFRA_PR", ""), "GASLUX_MAIN_INFRA_PR")
    head_sha = validate_sha(os.getenv("GASLUX_MAIN_INFRA_HEAD", ""), "GASLUX_MAIN_INFRA_HEAD")
    base_sha = validate_sha(os.getenv("GASLUX_MAIN_INFRA_BASE", ""), "GASLUX_MAIN_INFRA_BASE")
    return {
        "app_id": app_id,
        "actor_id": actor_id,
        "pr_number": pr_number,
        "head_sha": head_sha,
        "base_sha": base_sha,
    }


def verify_pr_and_checks(cfg: dict, *, api=api_request) -> dict:
    pr = api("GET", f"/pulls/{cfg['pr_number']}")
    require(isinstance(pr, dict), "Malformed PR payload")
    require(pr.get("number") == cfg["pr_number"], "PR number mismatch")
    require(pr.get("state") == "open" and pr.get("merged") is False, "PR must be open and unmerged")
    base = pr.get("base") or {}
    head = pr.get("head") or {}
    require(base.get("ref") in ALLOWED_BASE_REFS, "PR must target main or stable")
    require((base.get("repo") or {}).get("full_name") == REPO, "Wrong base repository")
    require((head.get("repo") or {}).get("full_name") == REPO, "Fork PRs not eligible")
    require(base.get("sha") == cfg["base_sha"], "PR base SHA mismatch")
    require(head.get("sha") == cfg["head_sha"], "PR head SHA mismatch")

    check_payload = api("GET", f"/commits/{cfg['head_sha']}/check-runs?per_page=100")
    runs = (check_payload or {}).get("check_runs")
    require(isinstance(runs, list), "Malformed check-runs payload")
    matching = [
        r for r in runs
        if isinstance(r, dict)
        and r.get("name") == REQUIRED_CHECK_NAME
        and (r.get("app") or {}).get("id") == REQUIRED_CHECK_APP_ID
        and r.get("conclusion") != "skipped"
    ]
    require(bool(matching), f"Missing {REQUIRED_CHECK_NAME} check run from App {REQUIRED_CHECK_APP_ID}")
    latest = max(matching, key=lambda r: (str(r.get("completed_at") or ""), int(r.get("id") or 0)))
    require(
        latest.get("status") == "completed" and latest.get("conclusion") == "success",
        f"{REQUIRED_CHECK_NAME} check run not successful",
    )
    return {
        "base_ref": base["ref"],
        "check_run_id": latest.get("id"),
    }


def _resolve_creator(row: dict, cfg: dict, *, api, history_cache: list | None) -> tuple[dict | None, list | None]:
    creator = row.get("creator")
    if isinstance(creator, dict):
        return creator, history_cache
    if history_cache is None:
        raw = api("GET", f"/commits/{cfg['head_sha']}/statuses?per_page=100")
        history_cache = raw if isinstance(raw, list) else []
    matched = [
        item for item in history_cache
        if isinstance(item, dict) and item.get("id") == row.get("id")
    ]
    if len(matched) == 1 and isinstance(matched[0].get("creator"), dict):
        return matched[0]["creator"], history_cache
    return None, history_cache


def _reconcile_effective_status(
    statuses: list,
    cfg: dict,
    description: str,
    *,
    api,
    expected_status_id: int | None = None,
) -> dict | None:
    """Validate effective status rows for STATUS_CONTEXT.

    Returns the canonical matching row when every row for STATUS_CONTEXT is an
    identical success status from the authorized Bot, or None when no row exists.
    Raises ValueError on any foreign actor, conflicting state, or mismatched
    PR/base description.
    """
    matching = [s for s in statuses if isinstance(s, dict) and s.get("context") == STATUS_CONTEXT]
    if not matching:
        return None
    history_cache: list | None = None
    verified_rows: list[tuple[dict, dict]] = []
    for row in matching:
        if expected_status_id is not None and row.get("id") == expected_status_id:
            require(
                row.get("state") == "success" and row.get("description") == description,
                "Effective status readback mismatch",
            )
            verified_rows.append((row, {"id": cfg["actor_id"], "type": "Bot"}))
            continue
        require(
            row.get("state") == "success" and row.get("description") == description,
            "Effective status readback mismatch",
        )
        creator, history_cache = _resolve_creator(row, cfg, api=api, history_cache=history_cache)
        require(
            isinstance(creator, dict)
            and creator.get("id") == cfg["actor_id"]
            and creator.get("type") == "Bot",
            "Effective status readback mismatch",
        )
        verified_rows.append((row, creator))
    canonical_row, canonical_creator = max(verified_rows, key=lambda pair: int(pair[0].get("id") or 0))
    return {"row": canonical_row, "creator": canonical_creator, "count": len(verified_rows)}


def emit_and_verify(cfg: dict, *, api=api_request) -> dict:
    verified = verify_pr_and_checks(cfg, api=api)
    description = f"GASLUX main infra PR={cfg['pr_number']} base={cfg['base_sha'][:12]}"

    # True idempotency: check effective status BEFORE issuing POST.
    pre_combined = api("GET", f"/commits/{cfg['head_sha']}/status?per_page=100")
    pre_statuses = (pre_combined or {}).get("statuses")
    require(isinstance(pre_statuses, list), "Malformed combined status payload")
    existing = _reconcile_effective_status(pre_statuses, cfg, description, api=api)
    if existing is not None:
        return {
            "schema": "gaslux-main-infra-status-v1",
            "context": STATUS_CONTEXT,
            "state": "success",
            "status_id": int(existing["row"]["id"]),
            "idempotent_reused": True,
            "idempotent_reconciled": True,
            "effective_status_count": existing["count"],
            "actor_id": existing["creator"]["id"],
            "actor_login": existing["creator"].get("login"),
            "pr": cfg["pr_number"],
            "base_ref": verified["base_ref"],
            "base_sha": cfg["base_sha"],
            "head_sha": cfg["head_sha"],
            "check_run_id": verified["check_run_id"],
            "merge_authorized": False,
        }

    created = api(
        "POST",
        f"/statuses/{cfg['head_sha']}",
        {
            "state": "success",
            "context": STATUS_CONTEXT,
            "description": description,
        },
    )
    require(isinstance(created, dict) and isinstance(created.get("id"), int), "Status creation returned invalid ID")
    status_id = created["id"]

    creator = created.get("creator") or {}
    require(creator.get("id") == cfg["actor_id"], "Created status actor mismatch")
    require(creator.get("type") == "Bot", "Created status actor must be a Bot")

    combined = api("GET", f"/commits/{cfg['head_sha']}/status?per_page=100")
    statuses = (combined or {}).get("statuses")
    require(isinstance(statuses, list), "Malformed combined status payload")
    reconciled = _reconcile_effective_status(
        statuses,
        cfg,
        description,
        api=api,
        expected_status_id=status_id,
    )
    require(reconciled is not None, "Effective status readback mismatch")

    return {
        "schema": "gaslux-main-infra-status-v1",
        "context": STATUS_CONTEXT,
        "state": "success",
        "status_id": int(reconciled["row"]["id"]),
        "idempotent_reused": False,
        "idempotent_reconciled": reconciled["row"].get("id") != status_id or reconciled["count"] > 1,
        "effective_status_count": reconciled["count"],
        "actor_id": creator["id"],
        "actor_login": creator.get("login"),
        "pr": cfg["pr_number"],
        "base_ref": verified["base_ref"],
        "base_sha": cfg["base_sha"],
        "head_sha": cfg["head_sha"],
        "check_run_id": verified["check_run_id"],
        "merge_authorized": False,
    }


def main(argv: list[str] | None = None) -> int:
    _ = argv
    cfg = validate_context()
    receipt = emit_and_verify(cfg)
    print(json.dumps(receipt, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
# trigger
