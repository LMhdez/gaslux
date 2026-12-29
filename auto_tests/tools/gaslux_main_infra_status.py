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


def emit_and_verify(cfg: dict, *, api=api_request) -> dict:
    verified = verify_pr_and_checks(cfg, api=api)
    description = f"GASLUX main infra PR={cfg['pr_number']} base={cfg['base_sha'][:12]}"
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
    effective = [s for s in statuses if isinstance(s, dict) and s.get("context") == STATUS_CONTEXT]
    require(len(effective) == 1, "Expected single effective status for context")
    row = effective[0]
    idempotent_reconciled = False
    if (
        row.get("id") != status_id
        and row.get("state") == "success"
        and row.get("description") == description
    ):
        row_creator = row.get("creator")
        if not isinstance(row_creator, dict):
            history = api("GET", f"/commits/{cfg['head_sha']}/statuses?per_page=100")
            if isinstance(history, list):
                matched = [
                    item for item in history
                    if isinstance(item, dict) and item.get("id") == row.get("id")
                ]
                if len(matched) == 1 and isinstance(matched[0].get("creator"), dict):
                    row_creator = matched[0]["creator"]
        require(
            isinstance(row_creator, dict)
            and row_creator.get("id") == cfg["actor_id"]
            and row_creator.get("type") == "Bot",
            "Effective status readback mismatch",
        )
        status_id = int(row["id"])
        idempotent_reconciled = True
    else:
        require(
            row.get("id") == status_id
            and row.get("state") == "success"
            and row.get("description") == description,
            "Effective status readback mismatch",
        )

    return {
        "schema": "gaslux-main-infra-status-v1",
        "context": STATUS_CONTEXT,
        "state": "success",
        "status_id": status_id,
        "idempotent_reconciled": idempotent_reconciled,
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
